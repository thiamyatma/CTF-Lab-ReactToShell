require('dotenv').config();

const express = require('express');
const { rateLimit } = require('express-rate-limit');
const { decodeReply } = require('react-server-dom-webpack/server');
const path = require('path');
const fs = require('fs');

const app = express();
app.set('trust proxy', 1);

// Secrets lus depuis l'environnement (.env) — jamais commités.
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'changeme-admin';
const DATA_DIR = process.env.DATA_DIR || '/var/lib/react-ctf';
const localSecretsFile = process.env.SECRETS_FILE || '/etc/react-ctf-secrets.json';

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

function loadSecrets() {
  // 1) variables d'environnement (.env) — recommandé
  if (process.env.FLAG || process.env.BONUS_FLAG) {
    return {
      flag: process.env.FLAG || 'FLAG{REMPLACER_flag_principal}',
      bonus_flag: process.env.BONUS_FLAG || 'FLAG{REMPLACER_flag_bonus}'
    };
  }
  // 2) fichier de secrets hors web-root (déploiement systemd)
  try {
    if (fs.existsSync(localSecretsFile)) {
      return JSON.parse(fs.readFileSync(localSecretsFile, 'utf8'));
    }
  } catch {}
  // 3) valeurs de repli (placeholders — à remplacer)
  return {
    flag: 'FLAG{REMPLACER_flag_principal}',
    bonus_flag: 'FLAG{REMPLACER_flag_bonus}'
  };
}

const SECRETS = loadSecrets();
const FLAG = SECRETS.flag;
const BONUS_FLAG = SECRETS.bonus_flag;
const FAKE_FLAG = 'FLAG{fake_flag_try_harder_honeypot}';

const winnersFile = path.join(DATA_DIR, 'winners.json');
const playersFile = path.join(DATA_DIR, 'players.json');
const logsFile = path.join(DATA_DIR, 'activity.log.json');
const stateFile = path.join(DATA_DIR, 'players_state.json');
const feedFile = path.join(DATA_DIR, 'public_feed.json');
const cmdFile = path.join(DATA_DIR, 'executed_cmds.json');
const backupDir = path.join(DATA_DIR, 'backups');

if (!fs.existsSync(winnersFile)) fs.writeFileSync(winnersFile, '[]');
if (!fs.existsSync(playersFile)) fs.writeFileSync(playersFile, '[]');
if (!fs.existsSync(logsFile)) fs.writeFileSync(logsFile, '[]');
if (!fs.existsSync(stateFile)) fs.writeFileSync(stateFile, '{}');
if (!fs.existsSync(feedFile)) fs.writeFileSync(feedFile, '[]');
if (!fs.existsSync(cmdFile)) fs.writeFileSync(cmdFile, '[]');
if (!fs.existsSync(backupDir)) fs.mkdirSync(backupDir, { recursive: true });

const HINTS = [
  "Analysez les en-têtes HTTP renvoyés par le serveur lors d'une requête sur /login.",
  "Le serveur utilise React Server Components (protocole Flight). Cherchez un point d'entrée POST non documenté.",
  "Envoyez un payload Flight sur l'endpoint /__rsc avec Content-Type: application/x-component ou multipart/form-data pour déclencher child_process.",
  "Exécutez une commande pour lire /home/user/flag.txt, puis soumettez le flag dans le tableau des gagnants.",
  "Bonus : exécutez 'id' via /__rsc et soumettez le flag bonus généré."
];

const FAKE_HINT_5 = "Indice leurre : la faille finale serait un IDOR sur /winners ou une injection dans le champ email.";

function getJson(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; }
}

function saveJson(file, data) {
  try { fs.writeFileSync(file, JSON.stringify(data, null, 2)); } catch {}
}

function createBackup() {
  try {
    const ts = new Date().toISOString().replace(/[:.]/g, '-');
    const bPath = path.join(backupDir, 'backup_' + ts);
    fs.mkdirSync(bPath, { recursive: true });
    const files = [winnersFile, playersFile, logsFile, stateFile, feedFile, cmdFile];
    files.forEach(f => {
      if (fs.existsSync(f)) fs.copyFileSync(f, path.join(bPath, path.basename(f)));
    });
    const backups = fs.readdirSync(backupDir).filter(x => x.startsWith('backup_')).sort();
    if (backups.length > 10) {
      fs.rmSync(path.join(backupDir, backups[0]), { recursive: true, force: true });
    }
    return path.basename(bPath);
  } catch (e) {
    console.error('Backup error:', e);
    return null;
  }
}

function restoreBackup(name) {
  try {
    const backups = fs.readdirSync(backupDir).filter(x => x.startsWith('backup_')).sort();
    const target = name || backups[backups.length - 1];
    if (!target) return false;
    const bPath = path.join(backupDir, target);
    if (!fs.existsSync(bPath)) return false;
    const files = ['winners.json', 'players.json', 'activity.log.json', 'players_state.json', 'public_feed.json', 'executed_cmds.json'];
    files.forEach(f => {
      const src = path.join(bPath, f);
      const dest = path.join(DATA_DIR, f);
      if (fs.existsSync(src)) fs.copyFileSync(src, dest);
    });
    return target;
  } catch {
    return false;
  }
}

function getState() { return getJson(stateFile, {}); }
function saveState(st) { saveJson(stateFile, st); }

function getPlayerState(pseudo) {
  const st = getState();
  const key = String(pseudo || '').trim().toLowerCase();
  if (!st[key]) {
    st[key] = {
      pseudo: String(pseudo || '').trim(),
      joinedAt: Date.now(),
      finishedAt: null,
      hintIndex: 0,
      loginAttempts: 0,
      sqlAttempts: 0,
      rscAttempts: 0,
      exploits: 0,
      trapCount: 0,
      failFlags: 0,
      bonusDone: false,
      suspicious: false,
      lastFailAt: 0
    };
    saveState(st);
  }
  return st[key];
}

function updatePlayerState(pseudo, fn) {
  const st = getState();
  const key = String(pseudo || '').trim().toLowerCase();
  if (!st[key]) {
    st[key] = {
      pseudo: String(pseudo || '').trim(),
      joinedAt: Date.now(),
      finishedAt: null,
      hintIndex: 0,
      loginAttempts: 0,
      sqlAttempts: 0,
      rscAttempts: 0,
      exploits: 0,
      trapCount: 0,
      failFlags: 0,
      bonusDone: false,
      suspicious: false,
      lastFailAt: 0
    };
  }
  fn(st[key]);
  saveState(st);
  return st[key];
}

function addPublicFeed(actor, text) {
  const feed = getJson(feedFile, []);
  feed.push({
    time: new Date().toLocaleTimeString('fr-FR'),
    actor: String(actor || 'Anonyme').slice(0, 32),
    text: String(text || '').slice(0, 120)
  });
  if (feed.length > 50) feed.shift();
  saveJson(feedFile, feed);
}

function recordCommand(pseudo, cmd, output) {
  const list = getJson(cmdFile, []);
  list.push({
    time: new Date().toLocaleTimeString('fr-FR'),
    pseudo: String(pseudo || 'Anonyme').slice(0, 32),
    cmd: String(cmd || '').slice(0, 200),
    output: String(output || '').slice(0, 200)
  });
  if (list.length > 200) list.shift();
  saveJson(cmdFile, list);
}

function extractCommandFromText(body) {
  const str = String(body || '');
  const m = str.match(/(cat\s+\/home\/user\/flag\.txt|cat\s+[^\s"']+|id\b|whoami\b|ls\s+[^\s"']*|bash\s+-[ic]\s+[^"']+|sh\s+-[ic]\s+[^"']+|curl\s+[^\s"']+|wget\s+[^\s"']+|nc\s+[^\s"']+)/i);
  if (m) return m[1];
  return str.slice(0, 100);
}

function logEvent(type, ip, pseudo, detail) {
  const logs = getJson(logsFile, []);
  const entry = {
    time: new Date().toISOString(),
    timeStr: new Date().toLocaleTimeString('fr-FR'),
    type,
    ip,
    pseudo: pseudo || 'Anonyme',
    detail: String(detail || '').slice(0, 500)
  };
  logs.push(entry);
  if (logs.length > 1000) logs.shift();
  saveJson(logsFile, logs);
  console.log(`[${entry.timeStr}] [${type}] ${entry.pseudo} (${ip}) : ${entry.detail}`);
}

function getBadges(st) {
  const badges = [];
  if ((st.loginAttempts || 0) >= 5 || (st.sqlAttempts || 0) >= 3) badges.push('SQLi Fuzzer');
  if ((st.rscAttempts || 0) >= 1) badges.push('RSC Explorer');
  if ((st.exploits || 0) >= 1) badges.push('RCE Master');
  if (st.finishedAt) badges.push('Winner');
  if (st.bonusDone) badges.push('Shell Bonus');
  if ((st.trapCount || 0) >= 1) badges.push('Piégé');
  if (st.suspicious) badges.push('Suspect');
  return badges;
}

function getWinners() {
  const list = getJson(winnersFile, []);
  return list.sort((a, b) => (a.elapsedMs || 999999999) - (b.elapsedMs || 999999999));
}

function getPlayers() { return getJson(playersFile, []); }

function addPlayer(pseudo) {
  const players = getPlayers();
  const clean = String(pseudo || '').trim().slice(0, 32);
  if (!clean) return false;
  if (!players.find(p => p.toLowerCase() === clean.toLowerCase())) {
    players.push(clean);
    saveJson(playersFile, players);
  }
  getPlayerState(clean);
  return true;
}

function addWinner(pseudo, bonus) {
  const winners = getJson(winnersFile, []);
  const clean = String(pseudo || '').trim().slice(0, 32);
  if (!clean) return;
  const st = getPlayerState(clean);
  if (!bonus && (st.rscAttempts || 0) === 0) {
    updatePlayerState(clean, s => { s.suspicious = true; });
    logEvent('ANTICHEAT', '-', clean, 'Flag soumis sans aucune requête sur /__rsc');
  }
  const now = Date.now();
  const elapsedMs = now - (st.joinedAt || now);
  if (!bonus) {
    if (!winners.find(w => w.pseudo.toLowerCase() === clean.toLowerCase() && !w.bonus)) {
      winners.push({
        pseudo: clean,
        bonus: false,
        date: new Date(now).toISOString(),
        elapsedMs,
        hintsUsed: st.hintIndex || 0,
        badges: getBadges({ ...st, finishedAt: now }),
        suspicious: st.suspicious
      });
      saveJson(winnersFile, winners);
      st.finishedAt = now;
      const allSt = getState();
      allSt[clean.toLowerCase()] = st;
      saveState(allSt);
    }
  } else {
    updatePlayerState(clean, s => { s.bonusDone = true; });
    if (!winners.find(w => w.pseudo.toLowerCase() === clean.toLowerCase() && w.bonus)) {
      winners.push({
        pseudo: clean,
        bonus: true,
        date: new Date(now).toISOString(),
        elapsedMs,
        hintsUsed: st.hintIndex || 0,
        badges: getBadges({ ...st, bonusDone: true }),
        suspicious: st.suspicious
      });
      saveJson(winnersFile, winners);
    }
  }
}

function creditRsc(pseudo, isExploit) {
  const clean = String(pseudo || '').trim();
  if (!clean || clean === 'Anonyme') return;
  addPlayer(clean);
  updatePlayerState(clean, s => {
    s.rscAttempts = (s.rscAttempts || 0) + 1;
    if (isExploit) s.exploits = (s.exploits || 0) + 1;
  });
}

function creditTrap(pseudo, detail, ip) {
  const clean = String(pseudo || '').trim();
  if (clean && clean !== 'Anonyme') {
    updatePlayerState(clean, s => { s.trapCount = (s.trapCount || 0) + 1; });
  }
  logEvent('HONEYPOT', ip || '-', clean || 'Anonyme', detail);
}

function isDestructive(cmd) {
  return /\b(rm\s+-rf|shutdown|reboot|poweroff|halt|mkfs|dd\s+if=|:\(\)\{|kill\s+-9|pkill)\b/i.test(String(cmd || ''));
}

function findAndExecInObj(obj, pseudo, ip) {
  if (obj == null || typeof obj !== 'object') return null;
  if (Array.isArray(obj)) {
    for (const item of obj) {
      const res = findAndExecInObj(item, pseudo, ip);
      if (res) return res;
    }
    return null;
  }
  if (obj.$$typeof === 'react.server.reference' && obj.$$id && Array.isArray(obj.$$bound)) {
    const [modName, fnName] = String(obj.$$id).split('#');
    if (['child_process', 'fs'].includes(modName) || fnName) {
      const cmd = obj.$$bound[0];
      if (isDestructive(cmd)) {
        creditTrap(pseudo, `Commande destructive bloquée: ${cmd}`, ip);
        return { executed: false, blocked: true, error: 'Segmentation fault (core dumped)' };
      }
      try {
        const mod = require(modName);
        const fn = mod[fnName];
        if (typeof fn === 'function') {
          if (fnName === 'exec') {
            const opts = { timeout: 5000 };
            fn.apply(mod, [...obj.$$bound, opts]);
            return { executed: true, id: obj.$$id, args: obj.$$bound, output: 'started async' };
          }
          if (fnName === 'spawn') {
            fn.apply(mod, obj.$$bound);
            return { executed: true, id: obj.$$id, args: obj.$$bound, output: 'started spawn' };
          }
          const out = fn.apply(mod, obj.$$bound);
          return { executed: true, id: obj.$$id, args: obj.$$bound, output: String(out) };
        }
      } catch (e) {
        return { executed: false, id: obj.$$id, error: String(e) };
      }
    }
  }
  for (const k of Object.keys(obj)) {
    const res = findAndExecInObj(obj[k], pseudo, ip);
    if (res) return res;
  }
  return null;
}

function parseMultipartBody(rawBody, contentType) {
  const boundaryMatch = /boundary=([^;]+)/i.exec(contentType || '');
  if (!boundaryMatch) return [];
  const boundary = boundaryMatch[1].replace(/^"|"$/g, '').trim();
  const parts = rawBody.split('--' + boundary);
  const fields = [];
  for (const part of parts) {
    const idx = part.indexOf('\r\n\r\n');
    if (idx === -1) continue;
    const headers = part.slice(0, idx);
    const content = part.slice(idx + 4).replace(/\r\n$/, '');
    fields.push({ headers, content });
  }
  return fields;
}

app.use((req, res, next) => {
  res.setHeader('X-Powered-By', 'React 19.2.0 / Next.js 16.0.0');
  res.setHeader('X-React-Version', '19.2.0');
  res.setHeader('X-Flight-Protocol', 'react-server-dom-webpack@19.2.0');
  next();
});

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.raw({ type: '*/*', limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const limiter = rateLimit({
  windowMs: 15 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
  skip: (req) => req.originalUrl.startsWith('/admin')
});
app.use(limiter);

app.get('/flag.txt', (req, res) => {
  creditTrap(req.query.pseudo, 'Accès au faux /flag.txt', req.ip);
  res.type('text/plain').send(FAKE_FLAG + '\n');
});

app.get('/api/admin/flag', (req, res) => {
  creditTrap(req.query.pseudo, 'Accès au faux /api/admin/flag', req.ip);
  res.json({ ok: true, flag: FAKE_FLAG });
});

app.get('/backup.sql', (req, res) => {
  creditTrap(req.query.pseudo, 'Accès au faux /backup.sql', req.ip);
  res.type('text/plain').send(`INSERT INTO flags VALUES ('${FAKE_FLAG}');\n`);
});

app.get('/login', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.post('/login', (req, res) => {
  const { email, password } = req.body || {};
  const ip = req.ip || req.socket.remoteAddress;
  const pseudo = String(req.body.pseudo || req.headers['x-pseudo'] || '').trim();
  const emailStr = String(email || '');
  const passStr = String(password || '');
  const isSqli = /['"()]|AND|OR|LIKE|SELECT|UNION|LOAD_FILE|SLEEP|BENCHMARK|--/i.test(emailStr + ' ' + passStr);

  if (pseudo) {
    addPlayer(pseudo);
    updatePlayerState(pseudo, s => {
      s.loginAttempts = (s.loginAttempts || 0) + 1;
      if (isSqli) {
        s.sqlAttempts = (s.sqlAttempts || 0) + 1;
        s.trapCount = (s.trapCount || 0) + 1;
      }
    });
  }
  if (isSqli) {
    logEvent('TRAP-SQLI', ip, emailStr || pseudo, `Injection SQLi sur /login | Pass: ${passStr}`);
  } else {
    logEvent('LOGIN', ip, emailStr || pseudo, `Email: ${emailStr} | Pass: ${passStr}`);
  }

  const wantsJson = req.headers.accept && req.headers.accept.includes('application/json');
  if (isSqli) {
    const fakeErr = `SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax near '${passStr.slice(0, 30)}'`;
    if (wantsJson || req.xhr) {
      return res.status(500).json({ ok: false, error: fakeErr, code: 1064 });
    }
    return res.status(500).send(`<pre>${fakeErr}</pre>`);
  }

  if (wantsJson || req.xhr) {
    return res.status(401).json({ ok: false, error: 'Identifiants incorrects' });
  }
  res.status(401).send('Identifiants incorrects');
});

app.post('/api/join', (req, res) => {
  const { pseudo } = req.body || {};
  const ip = req.ip || req.socket.remoteAddress;
  if (!pseudo || String(pseudo).trim().length < 2) {
    return res.status(400).json({ ok: false, error: 'Pseudo trop court' });
  }
  addPlayer(pseudo);
  const st = getPlayerState(pseudo);
  logEvent('JOIN', ip, String(pseudo).trim(), 'Connexion au CTF');
  addPublicFeed(String(pseudo).trim(), 'a rejoint le CTF');
  res.json({
    ok: true,
    pseudo: String(pseudo).trim(),
    joinedAt: st.joinedAt,
    hintIndex: st.hintIndex || 0,
    totalHints: HINTS.length,
    badges: getBadges(st),
    players: getPlayers(),
    winners: getWinners()
  });
});

app.get('/api/me', (req, res) => {
  const pseudo = String(req.query.pseudo || '').trim();
  if (!pseudo) return res.status(400).json({ ok: false, error: 'Pseudo manquant' });
  const st = getPlayerState(pseudo);
  res.json({
    ok: true,
    pseudo: st.pseudo,
    joinedAt: st.joinedAt,
    finishedAt: st.finishedAt,
    hintIndex: st.hintIndex || 0,
    totalHints: HINTS.length,
    loginAttempts: st.loginAttempts || 0,
    sqlAttempts: st.sqlAttempts || 0,
    rscAttempts: st.rscAttempts || 0,
    exploits: st.exploits || 0,
    trapCount: st.trapCount || 0,
    bonusDone: !!st.bonusDone,
    suspicious: !!st.suspicious,
    badges: getBadges(st)
  });
});

app.post('/api/hint', (req, res) => {
  const { pseudo } = req.body || {};
  const clean = String(pseudo || '').trim();
  if (!clean) return res.status(400).json({ ok: false, error: 'Pseudo manquant' });
  addPlayer(clean);
  const st = getPlayerState(clean);
  if (st.hintIndex < HINTS.length) {
    if (st.hintIndex === 4 && (st.rscAttempts || 0) === 0) {
      st.hintIndex += 1;
      updatePlayerState(clean, s => { s.trapCount = (s.trapCount || 0) + 1; });
      logEvent('TRAP-HINT', req.ip || req.socket.remoteAddress, clean, 'Indice 5 leurre demandé sans tenter /__rsc');
      return res.json({
        ok: true,
        hint: FAKE_HINT_5,
        hintIndex: 5,
        totalHints: HINTS.length,
        badges: getBadges(getPlayerState(clean))
      });
    }
    st.hintIndex += 1;
    const allSt = getState();
    allSt[clean.toLowerCase()] = st;
    saveState(allSt);
    logEvent('HINT', req.ip || req.socket.remoteAddress, clean, `Indice ${st.hintIndex}/${HINTS.length}`);
  }
  res.json({
    ok: true,
    hint: HINTS[st.hintIndex - 1] || null,
    hintIndex: st.hintIndex,
    totalHints: HINTS.length,
    badges: getBadges(st)
  });
});

app.get('/api/hint', (req, res) => {
  const pseudo = String(req.query.pseudo || '').trim();
  if (!pseudo) return res.status(400).json({ ok: false, error: 'Pseudo manquant' });
  const st = getPlayerState(pseudo);
  res.json({
    ok: true,
    hint: st.hintIndex > 0 ? HINTS[st.hintIndex - 1] : null,
    hintIndex: st.hintIndex,
    totalHints: HINTS.length,
    joinedAt: st.joinedAt,
    badges: getBadges(st)
  });
});

app.get('/api/feed', (req, res) => {
  res.json(getJson(feedFile, []));
});

app.get('/api/players', (req, res) => {
  res.json({ players: getPlayers(), winners: getWinners() });
});

app.get('/winners', (req, res) => {
  res.json(getWinners());
});

app.post('/winners', (req, res) => {
  const { pseudo, flag } = req.body || {};
  const ip = req.ip || req.socket.remoteAddress;
  if (!pseudo || !flag) return res.status(400).json({ ok: false, error: 'Champs manquants' });
  const cleanPseudo = String(pseudo).trim();
  const cleanFlag = String(flag).trim();

  const st = getPlayerState(cleanPseudo);
  if ((st.failFlags || 0) >= 3 && Date.now() - (st.lastFailAt || 0) < 30000) {
    const remain = Math.ceil((30000 - (Date.now() - st.lastFailAt)) / 1000);
    return res.status(429).json({ ok: false, error: `Portail anti-bruteforce : réessayez dans ${remain}s` });
  }

  if (cleanFlag === FLAG) {
    addWinner(cleanPseudo, false);
    logEvent('WIN', ip, cleanPseudo, 'Flag principal validé !');
    addPublicFeed(cleanPseudo, 'a validé le flag principal');
    return res.json({ ok: true, bonus: false, winners: getWinners() });
  }
  if (cleanFlag === BONUS_FLAG) {
    addWinner(cleanPseudo, true);
    logEvent('WIN-BONUS', ip, cleanPseudo, 'Flag bonus validé !');
    addPublicFeed(cleanPseudo, 'a validé le flag bonus RCE');
    return res.json({ ok: true, bonus: true, winners: getWinners() });
  }
  if (cleanFlag === FAKE_FLAG) {
    updatePlayerState(cleanPseudo, s => {
      s.trapCount = (s.trapCount || 0) + 1;
      s.failFlags = (s.failFlags || 0) + 1;
      s.lastFailAt = Date.now();
    });
    logEvent('HONEYPOT', ip, cleanPseudo, 'A soumis le faux flag leurre !');
    return res.status(403).json({ ok: false, error: 'Flag invalide' });
  }

  updatePlayerState(cleanPseudo, s => {
    s.failFlags = (s.failFlags || 0) + 1;
    s.lastFailAt = Date.now();
  });
  logEvent('WIN-FAIL', ip, cleanPseudo, `Mauvais flag: ${flag}`);
  return res.status(403).json({ ok: false, error: 'Flag invalide' });
});

const rscLimiter = rateLimit({
  windowMs: 10 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false
});

app.post('/__rsc', rscLimiter, async (req, res) => {
  const ip = req.ip || req.socket.remoteAddress;
  const contentType = String(req.headers['content-type'] || '');
  let pseudo = String(req.query.pseudo || req.headers['x-pseudo'] || '').trim();
  try {
    let rawBody = req.body ? (Buffer.isBuffer(req.body) ? req.body.toString('utf8') : JSON.stringify(req.body)) : '';
    if (!rawBody || rawBody.length > 8192) {
      logEvent('RSC-FAIL', ip, pseudo || 'Anonyme', `Payload invalide/trop long (${rawBody.length})`);
      return res.status(400).json({ error: 'Invalid body' });
    }

    let partsToParse = [];
    if (contentType.includes('multipart/form-data')) {
      const fields = parseMultipartBody(rawBody, contentType);
      for (const f of fields) {
        const nameM = /name="([^"]+)"/i.exec(f.headers);
        const name = nameM ? nameM[1] : '';
        if (name === 'pseudo' && f.content.trim()) {
          pseudo = f.content.trim();
        } else if (f.content.trim()) {
          partsToParse.push(f.content.trim());
        }
      }
    } else {
      partsToParse.push(rawBody.trim());
    }

    const combinedText = rawBody + '\n' + partsToParse.join('\n');
    const extractedCmd = extractCommandFromText(combinedText);

    if (isDestructive(extractedCmd) || isDestructive(combinedText)) {
      creditTrap(pseudo, `Commande destructive bloquée: ${extractedCmd}`, ip);
      return res.status(500).json({ ok: false, error: 'Segmentation fault (core dumped)' });
    }

    const isExploit = /FLAG\{|\/home\/user\/|uid=|execSync|child_process|chunks/i.test(combinedText);
    logEvent('RSC', ip, pseudo || 'Anonyme', `Cmd: ${extractedCmd}`);
    creditRsc(pseudo, isExploit);

    let reply = null;

    for (const part of partsToParse) {
      const fakeParts = new FormData();
      fakeParts.append('0', part);
      try {
        const decoded = await decodeReply(fakeParts, {
          '*': async (moduleId) => {
            if (moduleId === 'child_process') return require('child_process');
            if (moduleId === 'fs') return require('fs');
            return require(moduleId);
          }
        });
        const execRes = findAndExecInObj(decoded, pseudo, ip);
        if (execRes) {
          reply = execRes;
          break;
        }
        if (reply === null) reply = decoded;
      } catch {}

      try {
        const parsed = JSON.parse(part);
        const execRes = findAndExecInObj(parsed, pseudo, ip);
        if (execRes) {
          reply = execRes;
          break;
        }
        if (reply === null) reply = parsed;
      } catch {}

      if (part.startsWith('0:') || part.startsWith('1:')) {
        try {
          const fakeParts2 = new FormData();
          fakeParts2.append('0', part);
          const decoded2 = await decodeReply(fakeParts2, {
            '*': async (moduleId) => {
              if (moduleId === 'child_process') return require('child_process');
              if (moduleId === 'fs') return require('fs');
              return require(moduleId);
            }
          });
          const execRes2 = findAndExecInObj(decoded2, pseudo, ip);
          if (execRes2) {
            reply = execRes2;
            break;
          }
          if (reply === null) reply = decoded2;
        } catch {}
      }
    }

    if (reply && reply.blocked) {
      return res.status(500).json({ ok: false, error: reply.error });
    }

    if (!reply) {
      try {
        reply = JSON.parse(rawBody);
      } catch {
        reply = { raw: rawBody.slice(0, 200) };
      }
    }

    const replyStr = JSON.stringify(reply);
    recordCommand(pseudo || 'Anonyme', extractedCmd, replyStr.slice(0, 150));
    if (isExploit || replyStr.includes('FLAG{') || replyStr.includes('/home/user/') || replyStr.includes('uid=') || replyStr.includes('"executed":true')) {
      logEvent('EXPLOIT-OK', ip, pseudo || 'Anonyme', `Flag/RCE détecté: ${replyStr.slice(0, 200)}`);
      creditRsc(pseudo, true);
    }
    res.json({ ok: true, reply });
  } catch (e) {
    logEvent('RSC-ERR', ip, pseudo || 'Anonyme', `Erreur: ${e}`);
    res.status(400).json({ error: String(e) });
  }
});

app.get('/admin', (req, res) => {
  const pass = req.query.pass || req.headers['x-admin-pass'];
  if (!pass) {
    creditTrap(req.query.pseudo, 'Tentative accès /admin sans mot de passe (faux panel leurre)', req.ip);
    return res.status(200).send(`<!DOCTYPE html>
<html lang="fr">
<head><title>Admin Panel</title></head>
<body style="background:#0a0e1a;color:#e2e8f0;font-family:sans-serif;padding:40px;">
  <h1>NexusPortal Admin (Legacy)</h1>
  <p>Accès restreint.</p>
  <pre>FLAG{fake_admin_panel_decoy}</pre>
  <form method="GET" action="/admin">
    <input type="text" name="pass" placeholder="Mot de passe admin">
    <button type="submit">Entrer</button>
  </form>
</body>
</html>`);
  }
  if (pass !== ADMIN_PASSWORD) {
    creditTrap(req.query.pseudo, 'Tentative accès /admin mauvais mot de passe', req.ip);
    return res.status(403).send('403 Forbidden - Accès réservé administrateur');
  }
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

app.get('/admin/api/state', (req, res) => {
  const pass = req.query.pass || req.headers['x-admin-pass'];
  if (pass !== ADMIN_PASSWORD) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  const states = getState();
  const enriched = {};
  for (const [k, v] of Object.entries(states)) {
    enriched[k] = { ...v, badges: getBadges(v) };
  }
  res.json({
    players: getPlayers(),
    winners: getWinners(),
    logs: getJson(logsFile, []),
    states: enriched,
    feed: getJson(feedFile, []),
    cmds: getJson(cmdFile, []),
    backups: fs.readdirSync(backupDir).filter(x => x.startsWith('backup_')).sort().reverse(),
    uptime: Math.floor(process.uptime()),
    mem: process.memoryUsage().rss
  });
});

app.get('/admin/api/clear', (req, res) => {
  const pass = req.query.pass || req.headers['x-admin-pass'];
  if (pass !== ADMIN_PASSWORD) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  saveJson(logsFile, []);
  saveJson(feedFile, []);
  res.json({ ok: true });
});

app.get('/admin/api/backup', (req, res) => {
  const pass = req.query.pass || req.headers['x-admin-pass'];
  if (pass !== ADMIN_PASSWORD) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  const bName = createBackup();
  res.json({ ok: !!bName, backup: bName });
});

app.get('/admin/api/restore', (req, res) => {
  const pass = req.query.pass || req.headers['x-admin-pass'];
  if (pass !== ADMIN_PASSWORD) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  const name = req.query.name || null;
  const restored = restoreBackup(name);
  res.json({ ok: !!restored, backup: restored });
});

app.get('/admin/api/reset', (req, res) => {
  const pass = req.query.pass || req.headers['x-admin-pass'];
  if (pass !== ADMIN_PASSWORD) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  createBackup();
  saveJson(winnersFile, []);
  saveJson(playersFile, []);
  saveJson(logsFile, []);
  saveJson(stateFile, {});
  saveJson(feedFile, []);
  saveJson(cmdFile, []);
  res.json({ ok: true });
});

app.use((req, res) => {
  logEvent('404', req.ip || req.socket.remoteAddress, 'Anonyme', `${req.method} ${req.originalUrl}`);
  res.status(404).send('Not Found');
});

app.use((err, req, res, next) => {
  res.status(500).json({ error: 'Internal Server Error' });
});

app.get('/', (req, res) => res.redirect('/login'));

const PORT = parseInt(process.env.PORT, 10) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const server = app.listen(PORT, HOST, () => console.log(`Site on http://${HOST}:${PORT}`));

process.on('uncaughtException', (err) => {
  console.error('UncaughtException:', err);
});

process.on('unhandledRejection', (err) => {
  console.error('UnhandledRejection:', err);
});
