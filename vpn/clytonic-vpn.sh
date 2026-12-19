#!/usr/bin/env bash
# Clytonic Tech VPN: WireGuard server manager for a Linux VPS (Ubuntu 20.04+/Debian 11+).
#   sudo ./clytonic-vpn.sh install            set up the server
#   sudo ./clytonic-vpn.sh add <name>         create a client, print config and QR code
#   sudo ./clytonic-vpn.sh list               list clients
#   sudo ./clytonic-vpn.sh remove <name>      revoke a client
#   sudo ./clytonic-vpn.sh status             show live connections
#   sudo ./clytonic-vpn.sh uninstall          remove the VPN
set -euo pipefail

WG_DIR=/etc/wireguard
CLIENT_DIR=$WG_DIR/clients
CONF=$WG_DIR/wg0.conf
ENV_FILE=$WG_DIR/clytonic.env
WG_PORT="${WG_PORT:-51820}"
WG_SUBNET="${WG_SUBNET:-10.66.66}"
CLIENT_DNS="${CLIENT_DNS:-1.1.1.1, 1.0.0.1}"

need_root() { [ "$(id -u)" -eq 0 ] || { echo "Run as root: sudo $0 $*"; exit 1; }; }
load_env() { [ -f "$ENV_FILE" ] && . "$ENV_FILE" || { echo "Not installed. Run: sudo $0 install"; exit 1; }; }

install_server() {
  apt-get update -y
  DEBIAN_FRONTEND=noninteractive apt-get install -y wireguard qrencode iptables curl
  local iface pubip
  iface=$(ip -4 route show default | awk '{print $5; exit}')
  pubip=$(curl -4 -s --max-time 8 https://api.ipify.org || hostname -I | awk '{print $1}')
  [ -n "$iface" ] && [ -n "$pubip" ] || { echo "Could not detect network interface or public IP"; exit 1; }
  mkdir -p "$CLIENT_DIR"; chmod 700 "$WG_DIR"; umask 077
  [ -f "$WG_DIR/server.key" ] || wg genkey | tee "$WG_DIR/server.key" | wg pubkey > "$WG_DIR/server.pub"
  cat > "$ENV_FILE" <<ENV
SERVER_IFACE=$iface
SERVER_ENDPOINT=$pubip
WG_PORT=$WG_PORT
WG_SUBNET=$WG_SUBNET
CLIENT_DNS="$CLIENT_DNS"
ENV
  cat > "$CONF" <<WG
[Interface]
Address = $WG_SUBNET.1/24
ListenPort = $WG_PORT
PrivateKey = $(cat "$WG_DIR/server.key")
PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -o $iface -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -o $iface -j MASQUERADE
WG
  echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-clytonic-vpn.conf
  sysctl -p /etc/sysctl.d/99-clytonic-vpn.conf >/dev/null
  if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then ufw allow "$WG_PORT"/udp; fi
  systemctl enable --now wg-quick@wg0
  cp "$0" /usr/local/bin/clytonic-vpn 2>/dev/null && chmod +x /usr/local/bin/clytonic-vpn || true
  echo
  echo "Clytonic VPN is running on $pubip:$WG_PORT (UDP)."
  echo "Open UDP $WG_PORT in your provider's firewall or security group if it has one."
  echo "Create your first client:  sudo clytonic-vpn add phone"
}

next_ip() {
  local used n
  used=$(grep -h "^Address" "$CLIENT_DIR"/*.conf 2>/dev/null | sed -E 's/.*\.([0-9]+)\/32.*/\1/' | sort -n || true)
  for n in $(seq 2 254); do echo "$used" | grep -qx "$n" || { echo "$WG_SUBNET.$n"; return; }; done
  echo "Subnet full" >&2; exit 1
}

add_client() {
  local name="${1:-}"; [[ "$name" =~ ^[A-Za-z0-9_-]{1,32}$ ]] || { echo "Usage: $0 add <name>  (letters, numbers, - and _)"; exit 1; }
  [ -f "$CLIENT_DIR/$name.conf" ] && { echo "Client $name already exists"; exit 1; }
  umask 077
  local ip priv pub psk
  ip=$(next_ip); priv=$(wg genkey); pub=$(echo "$priv" | wg pubkey); psk=$(wg genpsk)
  cat > "$CLIENT_DIR/$name.conf" <<CL
[Interface]
PrivateKey = $priv
Address = $ip/32
DNS = $CLIENT_DNS

[Peer]
PublicKey = $(cat "$WG_DIR/server.pub")
PresharedKey = $psk
Endpoint = $SERVER_ENDPOINT:$WG_PORT
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
CL
  cat >> "$CONF" <<PEER

# client: $name
[Peer]
PublicKey = $pub
PresharedKey = $psk
AllowedIPs = $ip/32
PEER
  wg syncconf wg0 <(wg-quick strip wg0)
  echo "Client '$name' created: $CLIENT_DIR/$name.conf"
  echo; qrencode -t ansiutf8 < "$CLIENT_DIR/$name.conf"
  echo; echo "Scan the QR code in the WireGuard app, or copy the file below:"; echo; cat "$CLIENT_DIR/$name.conf"
}

remove_client() {
  local name="${1:-}"; [ -f "$CLIENT_DIR/$name.conf" ] || { echo "No client named '$name'"; exit 1; }
  python3 - "$CONF" "$name" <<'PY'
import re, sys
path, name = sys.argv[1], sys.argv[2]
txt = open(path).read()
txt = re.sub(r"\n# client: %s\n\[Peer\]\n(?:[^\n\[]*\n?)*" % re.escape(name), "\n", txt)
open(path, "w").write(txt)
PY
  rm -f "$CLIENT_DIR/$name.conf"
  wg syncconf wg0 <(wg-quick strip wg0)
  echo "Client '$name' removed."
}

case "${1:-}" in
  install)   need_root "$@"; install_server ;;
  add)       need_root "$@"; load_env; add_client "${2:-}" ;;
  remove)    need_root "$@"; load_env; remove_client "${2:-}" ;;
  list)      need_root "$@"; ls -1 "$CLIENT_DIR" 2>/dev/null | sed 's/\.conf$//' || true ;;
  status)    need_root "$@"; wg show ;;
  uninstall) need_root "$@"; systemctl disable --now wg-quick@wg0 || true; rm -rf "$WG_DIR" /etc/sysctl.d/99-clytonic-vpn.conf /usr/local/bin/clytonic-vpn; echo "Removed." ;;
  *) sed -n '2,9p' "$0" ;;
esac
