# Clytonic VPN (WireGuard on a VPS)

A VPN needs a real server that can forward traffic over UDP. Render web services cannot do that, so the VPN runs on a VPS
(Hetzner, DigitalOcean, Vultr, Contabo, Oracle Free Tier, etc.) with Ubuntu 20.04+ or Debian 11+ and a public IPv4.

    scp vpn/clytonic-vpn.sh root@YOUR_VPS_IP:/root/
    ssh root@YOUR_VPS_IP
    chmod +x clytonic-vpn.sh && ./clytonic-vpn.sh install
    clytonic-vpn add phone        # prints a QR code and the config

Then install the WireGuard app (Android, iOS, Windows, macOS, Linux), scan the QR code, and switch the tunnel on.
Check it worked by opening the Clytonic Tech app: the Redirects tool or any IP-lookup site should show your VPS IP.

Open UDP 51820 in your provider's firewall. Change it with `WG_PORT=443 ./clytonic-vpn.sh install` if a network blocks 51820.
Other commands: `list`, `remove <name>`, `status`, `uninstall`.

Each client gets its own key and preshared key. Revoke a lost phone with `remove`. Only run this on a server you own or administer.
