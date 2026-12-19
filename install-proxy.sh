#!/usr/bin/env bash
# Installs the Clytonic Tech private proxy as a systemd service. Run as root on Ubuntu/Debian.
#   sudo ./proxy/install-proxy.sh            (run from the clytonic-tech folder)
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run as root"; exit 1; }
APP_DIR="$(cd "$(dirname "$0")/.." && pwd)"
PORT="${PROXY_PORT:-8888}"
USER_NAME="${PROXY_USER:-clytonic}"
PASS="${PROXY_PASS:-$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)}"

if ! command -v node >/dev/null || [ "$(node -p 'process.versions.node.split(".")[0]')" -lt 18 ]; then
  apt-get update -y && apt-get install -y curl ca-certificates
  curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
  apt-get install -y nodejs
fi
ENV_FILE=/etc/clytonic-proxy.env
umask 077
cat > "$ENV_FILE" <<ENV
PROXY_PORT=$PORT
PROXY_USER=$USER_NAME
PROXY_PASS=$PASS
ENV
cat > /etc/systemd/system/clytonic-proxy.service <<UNIT
[Unit]
Description=Clytonic Tech private proxy
After=network-online.target
[Service]
EnvironmentFile=$ENV_FILE
ExecStart=$(command -v node) $APP_DIR/proxy/clytonic-proxy.js
Restart=always
RestartSec=3
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload && systemctl enable --now clytonic-proxy
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then ufw allow "$PORT"/tcp; fi
IP=$(curl -4 -s --max-time 8 https://api.ipify.org || hostname -I | awk '{print $1}')
echo
echo "Clytonic proxy is running."
echo "  Server:   $IP"
echo "  Port:     $PORT  (open TCP $PORT in your provider firewall)"
echo "  Username: $USER_NAME"
echo "  Password: $PASS"
echo "  Test:     curl -x http://$USER_NAME:$PASS@$IP:$PORT https://api.ipify.org"
