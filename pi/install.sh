#!/bin/bash
# Pi Router installer. Run on the Pi WHILE IT STILL HAS INTERNET (home Wi-Fi):
#   sudo bash install.sh
# It installs everything first and only switches the Wi-Fi to access-point mode at the very end,
# so a failed install never leaves the Pi unreachable.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

echo "== packages"
apt-get update
apt-get install -y usbmuxd libimobiledevice-utils libusbmuxd-tools iw python3 curl ca-certificates openssl nftables

echo "== sing-box"
if ! command -v sing-box >/dev/null; then
  TAG=$(curl -fsSL https://api.github.com/repos/SagerNet/sing-box/releases/latest | python3 -c 'import sys,json;print(json.load(sys.stdin)["tag_name"])')
  VER=${TAG#v}
  TMP=$(mktemp -d)
  curl -fsSL -o "$TMP/sb.tgz" "https://github.com/SagerNet/sing-box/releases/download/$TAG/sing-box-$VER-linux-arm64.tar.gz"
  tar -xzf "$TMP/sb.tgz" -C "$TMP"
  install -m 755 "$TMP/sing-box-$VER-linux-arm64/sing-box" /usr/local/bin/sing-box
  rm -rf "$TMP"
fi
sing-box version | head -1

echo "== files"
install -d -m 755 /opt/pirouter /opt/pirouter/portal
install -d -m 700 /etc/pirouter
install -m 755 "$HERE/router.py" /opt/pirouter/router.py
cp -r "$HERE/portal/." /opt/pirouter/portal/
install -m 644 "$HERE/sing-box.json" /etc/pirouter/sing-box.json
sing-box check -c /etc/pirouter/sing-box.json
[ -f /etc/pirouter/config.json ] || install -m 600 "$HERE/config.json" /etc/pirouter/config.json

# Self-signed certificate for the admin page (https://10.42.0.1). Browsers warn once; the
# connection is still encrypted, so passwords and the login cookie never cross the air in clear.
if [ ! -f /etc/pirouter/cert.pem ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=Pi Router" \
    -addext "subjectAltName=IP:10.42.0.1" \
    -keyout /etc/pirouter/key.pem -out /etc/pirouter/cert.pem 2>/dev/null
  chmod 600 /etc/pirouter/key.pem
fi
openssl x509 -in /etc/pirouter/cert.pem -noout -fingerprint -sha256

# First admin password (random, shown once). Change it in the iPhone app or on the admin page.
python3 /opt/pirouter/router.py --init-admin

# Hotspot clients get DNS from the Pi; the Pi forwards it to 1.1.1.1, which sing-box catches and
# answers through the phone. Without this, DNS would depend on a home network that isn't there.
install -d /etc/NetworkManager/dnsmasq-shared.d
cat > /etc/NetworkManager/dnsmasq-shared.d/pirouter.conf <<'EOF'
no-resolv
server=1.1.1.1
EOF

# Wi-Fi country (needed for 5 GHz access point channels).
COUNTRY=$(python3 -c 'import json;print(json.load(open("/etc/pirouter/config.json")).get("country","US"))')
iw reg set "$COUNTRY" || true
if command -v raspi-config >/dev/null; then raspi-config nonint do_wifi_country "$COUNTRY" || true; fi

echo "== services"
cat > /etc/systemd/system/pirouter-singbox.service <<'EOF'
[Unit]
Description=Pi Router: route traffic through the iPhone
After=network-online.target usbmuxd.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/sing-box run -c /etc/pirouter/sing-box.json
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/pirouter.service <<'EOF'
[Unit]
Description=Pi Router: Wi-Fi access point, iPhone link, admin page and welcome page
After=NetworkManager.service usbmuxd.service nftables.service
Wants=NetworkManager.service

[Service]
ExecStart=/usr/bin/python3 /opt/pirouter/router.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable pirouter-singbox.service pirouter.service

echo
echo "Installed. On next boot (or: sudo systemctl start pirouter-singbox pirouter) the Pi stops"
echo "using home Wi-Fi and broadcasts its own network instead."
