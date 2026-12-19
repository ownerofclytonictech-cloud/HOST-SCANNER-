# Clytonic private proxy

A password-protected HTTP/HTTPS proxy for your own VPS. It will not start without a username and a password of 8+ characters,
locks out an IP after repeated wrong passwords, only allows ports 80, 443, 8080 and 8443, and cannot reach private networks.

## Install on the VPS (Ubuntu or Debian, as root)
    scp -r clytonic-tech root@YOUR_VPS_IP:/root/
    ssh root@YOUR_VPS_IP
    cd clytonic-tech && ./proxy/install-proxy.sh

The script prints the server, port, username and a generated password. Open TCP 8888 in your provider firewall.
Choose your own login with `PROXY_USER=me PROXY_PASS=longpassword ./proxy/install-proxy.sh`.

## Use it
- Android: Wi-Fi settings > your network > Proxy > Manual, host and port. Browsers and apps that ignore system proxies need their own setting.
- Windows / macOS: Network settings > Proxy > manual HTTP and HTTPS proxy.
- Firefox / Telegram / most apps have a proxy field with username and password.
- Terminal: `curl -x http://USER:PASS@IP:8888 https://api.ipify.org` should print your VPS IP.

An HTTP proxy only carries apps that support proxies. For the whole phone or laptop (every app, UDP, DNS), use the WireGuard VPN in `../vpn`.
Credentials are sent in clear text to the proxy itself, so use a password you use nowhere else, or prefer WireGuard.

Manage it: `systemctl status clytonic-proxy`, `journalctl -u clytonic-proxy -f`, edit `/etc/clytonic-proxy.env` then `systemctl restart clytonic-proxy`.
