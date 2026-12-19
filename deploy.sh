#!/usr/bin/env bash
# Upload Clytonic Tech to your VPS and install the private proxy (and optionally the WireGuard VPN).
#   PROXY_USER=clytonic PROXY_PASS='your-password' ./deploy/deploy.sh root@YOUR_VPS_IP [path/to/ssh-key] [--vpn]
# Oracle Cloud Ubuntu images use the user "ubuntu" instead of root: ./deploy/deploy.sh ubuntu@IP key.pem --vpn
set -euo pipefail
TARGET="${1:-}"; [ -n "$TARGET" ] || { sed -n '2,5p' "$0"; exit 1; }
KEY=""; VPN=0
for a in "${@:2}"; do case "$a" in --vpn) VPN=1;; *) KEY="$a";; esac; done
: "${PROXY_USER:?Set PROXY_USER}"; : "${PROXY_PASS:?Set PROXY_PASS (8+ characters)}"
SSH_OPTS=(-o StrictHostKeyChecking=accept-new); [ -n "$KEY" ] && SSH_OPTS+=(-i "$KEY")
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
echo "Uploading..."
tar -C "$(dirname "$ROOT")" --exclude=node_modules -czf - "$(basename "$ROOT")" | ssh "${SSH_OPTS[@]}" "$TARGET" 'rm -rf ~/clytonic-tech && tar -xzf - -C ~'
echo "Installing proxy..."
ssh "${SSH_OPTS[@]}" "$TARGET" "cd ~/clytonic-tech && sudo PROXY_USER='$PROXY_USER' PROXY_PASS='$PROXY_PASS' ./proxy/install-proxy.sh"
if [ "$VPN" = 1 ]; then
  echo "Installing WireGuard VPN..."
  ssh "${SSH_OPTS[@]}" "$TARGET" "cd ~/clytonic-tech && sudo ./vpn/clytonic-vpn.sh install && sudo clytonic-vpn add phone"
fi
echo "Done. Remember to open TCP 8888 (proxy) and UDP 51820 (VPN) in your provider's firewall."
