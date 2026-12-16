# NexusPortal — Lab CTF « React2Shell » (CVE-2025-55182)

![Node](https://img.shields.io/badge/Node.js-%E2%89%A518-339933?logo=node.js&logoColor=white)
![React](https://img.shields.io/badge/React-19.2.0-61dafb?logo=react&logoColor=black)
![Catégorie](https://img.shields.io/badge/CTF-Web%20%C2%B7%20RCE-red)
![Licence](https://img.shields.io/badge/licence-MIT-blue)

Laboratoire web **volontairement vulnérable** reproduisant la faille **React2Shell**
(`CVE-2025-55182`) : une désérialisation du protocole **React Flight** sur l'endpoint
non documenté `/__rsc` qui permet d'obtenir une **exécution de commandes à distance (RCE)**,
puis un **reverse shell**. Pensé pour l'entraînement CTF et l'apprentissage des RSC
(React Server Components).

> ⚠️ **Cadre légal.** Système conçu pour être attaqué, sur une infrastructure que
> **vous** contrôlez. Ne l'exposez jamais sur un réseau de production. Les techniques
> montrées ici ne doivent être employées que sur ce lab ou avec autorisation écrite.
> L'auteur décline toute responsabilité en cas d'usage hors de ce cadre.

---

## Sommaire

- [Pile technique](#pile-technique)
- [Structure](#structure)
- [Installation (local)](#installation-local)
- [Configuration (.env)](#configuration-env)
- [La vulnérabilité](#la-vulnérabilité)
- [Exploitation (résumé)](#exploitation-résumé)
- [Déploiement durci (prod lab)](#déploiement-durci-prod-lab)
- [Administration](#administration)
- [Sécurité & secrets](#sécurité--secrets)
- [Licence](#licence)

## Pile technique

Node.js · Express · React 19.2.0 · `react-server-dom-webpack` (protocole Flight) ·
`express-rate-limit`. Front servi en statique (`public/`), page de login, dashboard
admin temps réel, système d'indices, anti-triche et honeypots.

## Structure

```
.
├── server.js            # serveur Express + endpoint vulnérable /__rsc
├── package.json
├── .env.example         # modèle de configuration (à copier en .env)
├── setup_server.sh      # provisioning rapide (apt, npm, user "user", flag)
├── app/
│   ├── actions.js       # server action (login)
│   ├── layout.jsx
│   ├── page.jsx
│   ├── flag.txt         # placeholder — flag réel fourni via .env
│   └── login/page.jsx
└── public/
    ├── index.html       # login + règles du challenge
    ├── style.css
    └── admin.html       # dashboard admin
```

## Installation (local)

```bash
git clone <url-du-repo> CTF-Lab-ReactToShell
cd CTF-Lab-ReactToShell

npm install

cp .env.example .env      # puis éditez vos valeurs (voir ci-dessous)

npm start                 # = node --conditions react-server server.js
# → Site on http://0.0.0.0:3000
```

Le flag `--conditions react-server` est **indispensable** : il charge l'export
serveur de `react-server-dom-webpack`, qui expose `decodeReply` (le cœur de la faille).

## Configuration (.env)

Tous les secrets sont lus depuis l'environnement — **rien n'est codé en dur**.

| Variable         | Rôle                                   | Défaut             |
|------------------|----------------------------------------|--------------------|
| `ADMIN_PASSWORD` | Accès au dashboard `/admin?pass=...`   | `changeme-admin`   |
| `FLAG`           | Flag principal (format `FLAG{...}`)    | placeholder        |
| `BONUS_FLAG`     | Flag bonus (RCE `id`)                  | placeholder        |
| `PORT` / `HOST`  | Écoute HTTP                            | `3000` / `0.0.0.0` |
| `DATA_DIR`       | Dossier d'état runtime                 | `/var/lib/react-ctf` |
| `SECRETS_FILE`   | Secrets hors web-root (déploiement)    | `/etc/react-ctf-secrets.json` |

Ordre de résolution des flags : **`.env`** → fichier `SECRETS_FILE` → placeholder.

## La vulnérabilité

Le serveur traite les requêtes `POST /__rsc` comme un flux **React Flight** et appelle
`decodeReply()` sur le corps. Un payload forgé injecte une fausse *server reference*
pointant vers un module Node arbitraire (`child_process`), que la désérialisation
résout et **exécute** :

```json
{"0":{"$$typeof":"react.server.reference","$$id":"child_process#execSync","$$bound":["id"]}}
```

→ exécution de `id` côté serveur. En remplaçant `$$bound` on obtient une RCE complète
(lecture de fichiers, reverse shell, etc.). `execSync` = synchrone, `exec` = asynchrone
(utilisé pour le reverse shell).

## Exploitation (résumé)

1. **Recon** — en-têtes sur `/login`, repérer l'usage des RSC, trouver `/__rsc`.
2. **RCE** — `POST /__rsc` avec `Content-Type: application/x-component` et le payload Flight.
3. **Flag** — `cat /home/user/flag.txt` via la RCE, puis soumission.
4. **Reverse shell** — payload `child_process#exec` vers un listener `nc -lvnp 4444`,
   stabilisation TTY (`python3 -c 'import pty; pty.spawn("/bin/bash")'`).
5. **Bonus** — exécuter `id` et valider le flag bonus.

> Le writeup pas-à-pas détaillé (commandes, payloads, captures) **n'est pas inclus
> dans ce dépôt** car il contient les flags réels et les URLs d'exposition.

## Déploiement durci (prod lab)

Pour héberger le lab de façon isolée (utilisateur dédié, secrets hors web-root,
quotas) :

- Utilisateur `ctf` + groupe `ctfdata`, données dans `/var/lib/react-ctf`.
- Flags dans `SECRETS_FILE` (ex. `/etc/react-ctf-secrets.json`, `chmod 440 root:ctfdata`).
- Flag cible `/home/user/flag.txt` lisible seulement par `root:ctfdata`.
- Service **systemd** avec `NoNewPrivileges=true`, `PrivateTmp=true`,
  `MemoryMax`, `CPUQuota`, `Restart=always`.

Exemple d'unité systemd :

```ini
[Unit]
Description=NexusPortal React2Shell CTF Lab
After=network.target

[Service]
User=ctf
Group=ctfdata
WorkingDirectory=/home/ctf/react-login-lab
ExecStart=/usr/bin/node --max-old-space-size=256 --conditions react-server server.js
Restart=always
RestartSec=3
MemoryMax=300M
CPUQuota=50%
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

Exposition publique via ngrok / cloudflared selon besoin (tunnel sortant uniquement).

## Administration

Dashboard temps réel (joueurs, logs, commandes RCE, classement) :

```
/admin?pass=<ADMIN_PASSWORD>
```

Endpoints : `/admin/api/state`, `/admin/api/clear`, `/admin/api/backup`,
`/admin/api/restore`, `/admin/api/reset`.

## Sécurité & secrets

- `.env` et `/etc/react-ctf-secrets.json` sont **git-ignorés** — ne jamais les commiter.
- Les flags/mot de passe par défaut du code sont des **placeholders**.
- `app/flag.txt` versionné est un placeholder ; le flag réel vient de `.env`.
- Avant tout `git push`, vérifier :
  ```bash
  git grep -nE "FLAG\{[0-9a-f]{8,}" ; git grep -n "YatusAdmin"
  ```
  (doit ne rien remonter d'autre que des placeholders).

## Licence

MIT — voir `LICENSE`. Fourni « tel quel », à des fins éducatives.
