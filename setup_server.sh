#!/bin/bash
set -e

sudo apt update
sudo apt install -y nodejs npm openssh-server curl

cd ~/react-login-lab
npm install

sudo useradd -m -s /bin/bash user 2>/dev/null || true
sudo cp ~/react-login-lab/app/flag.txt /home/user/flag.txt
sudo chown user:user /home/user/flag.txt
sudo chmod 400 /home/user/flag.txt

sudo systemctl enable ssh
sudo systemctl start ssh

nohup node server.js > /tmp/react-lab.log 2>&1 &
echo "Lab running on http://0.0.0.0:3000"
