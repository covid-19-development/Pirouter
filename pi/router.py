#!/usr/bin/env python3
"""Pi Router control service (runs as root on the Pi).

What it does
- Wi-Fi access point: keeps NetworkManager connection "pirouter" matching config.json.
- iPhone over USB: pairs, keeps iproxy tunnels up
    127.0.0.1:12334 -> phone:<hiddify port>   (sing-box sends all client traffic here)
    127.0.0.1:12451 -> phone:12450            (iPhone control app, while it's open)
- Admin page:  https://10.42.0.1/   (login required; self-signed certificate)
- Portal page: http://10.42.0.1/    (optional "Wi-Fi login" page with a game; no admin access)

Standard library only.
"""
import base64
import email.parser
import email.policy
import hashlib
import hmac
import html
import io
import json
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CONFIG_DIR = "/etc/pirouter"
CONFIG = os.path.join(CONFIG_DIR, "config.json")
CERT = os.path.join(CONFIG_DIR, "cert.pem")
KEY = os.path.join(CONFIG_DIR, "key.pem")
APP_DIR = os.path.dirname(os.path.abspath(__file__))
PORTAL_BUILTIN = os.path.join(APP_DIR, "portal")
PORTAL_CUSTOM = os.path.join(CONFIG_DIR, "portal-custom")
CON = "pirouter"
AP_IP = "10.42.0.1"
AP_NET = "10.42.0.0/24"
PROXY_PORT = 12334
APP_PHONE_PORT = 12450
APP_LOCAL_PORT = 12451
ADMIN_PORT = 443
PORTAL_PORT = 80
MAX_UPLOAD = 25 * 1024 * 1024

DEFAULTS = {"ssid": "Pi Router", "password": "changeme123", "band": "bg", "channel": 6, "hidden": False,
            "country": "US", "hiddify_port": PROXY_PORT, "version": 0,
            "admin_salt": "", "admin_hash": "",
            "portal_enabled": False, "portal_site": "builtin", "portal_hours": 12, "portal_bar": True}

state = {"phone": None, "phone_paired": False, "proxy_ok": False, "app_seen": 0.0,
         "clients": [], "message": "", "started": time.time()}
lock = threading.Lock()
cfg_lock = threading.Lock()


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


def run(cmd, timeout=20, input_text=None):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input_text)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as e:  # noqa: BLE001
        return 1, str(e)


# ======================================================================= config

def load_config():
    cfg = dict(DEFAULTS)
    try:
        with open(CONFIG) as f:
            cfg.update(json.load(f))
    except Exception:  # noqa: BLE001
        pass
    return cfg


def save_config(cfg):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    tmp = CONFIG + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(cfg, f, indent=2)
    os.replace(tmp, CONFIG)


def validate(cfg):
    ssid = str(cfg.get("ssid", "")).strip()
    pw = str(cfg.get("password", ""))
    if not 1 <= len(ssid.encode()) <= 32:
        return "Network name must be 1-32 characters."
    if not 8 <= len(pw) <= 63:
        return "Wi-Fi password must be 8-63 characters."
    if cfg.get("band") not in ("bg", "a"):
        return "Band must be 2.4 GHz or 5 GHz."
    try:
        if not 1 <= int(cfg.get("hiddify_port")) <= 65535:
            return "Phone proxy port must be 1-65535."
        if not 1 <= int(cfg.get("portal_hours")) <= 720:
            return "Portal time must be 1-720 hours."
    except (TypeError, ValueError):
        return "Ports and hours must be numbers."
    return None


# ======================================================================= admin password

PBKDF2_ROUNDS = 310000


def hash_password(pw, salt_b64=None):
    salt = base64.b64decode(salt_b64) if salt_b64 else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, PBKDF2_ROUNDS)
    return base64.b64encode(salt).decode(), base64.b64encode(digest).decode()


def check_password(pw):
    cfg = load_config()
    if not cfg.get("admin_hash"):
        return False
    _, h = hash_password(pw, cfg["admin_salt"])
    return hmac.compare_digest(h, cfg["admin_hash"])


def admin_password_problem(pw):
    if len(pw) < 8:
        return "Admin password must be at least 8 characters."
    if len(pw) > 128:
        return "Admin password is too long."
    return None


def set_admin_password(pw):
    err = admin_password_problem(pw)
    if err:
        return err
    with cfg_lock:
        cfg = load_config()
        cfg["admin_salt"], cfg["admin_hash"] = hash_password(pw)
        save_config(cfg)
    Sessions.clear()   # everyone has to log in again
    log("admin password changed")
    return None


# ======================================================================= Wi-Fi access point

def apply_ap(cfg):
    band = cfg["band"]
    channel = int(cfg.get("channel") or (36 if band == "a" else 6))
    if band == "a" and channel < 36:
        channel = 36
    if band == "bg" and channel > 13:
        channel = 6
    settings = ["802-11-wireless.ssid", cfg["ssid"],
                "802-11-wireless.mode", "ap",
                "802-11-wireless.band", band,
                "802-11-wireless.channel", str(channel),
                "802-11-wireless.hidden", "yes" if cfg.get("hidden") else "no",
                "wifi-sec.key-mgmt", "wpa-psk",
                "wifi-sec.psk", cfg["password"],
                "wifi-sec.proto", "rsn", "wifi-sec.pairwise", "ccmp", "wifi-sec.group", "ccmp",
                "ipv4.method", "shared", "ipv4.addresses", AP_IP + "/24",
                "ipv6.method", "disabled",
                "connection.autoconnect", "yes", "connection.autoconnect-priority", "100"]
    rc, _ = run(["nmcli", "-t", "-f", "NAME", "connection", "show", CON])
    if rc != 0:
        rc, out = run(["nmcli", "connection", "add", "type", "wifi", "ifname", "wlan0", "con-name", CON] + settings)
    else:
        rc, out = run(["nmcli", "connection", "modify", CON] + settings)
    if rc != 0:
        return "Couldn't save Wi-Fi settings: " + out.strip()
    rc, out = run(["nmcli", "connection", "up", CON], timeout=45)
    if rc != 0:
        return "Wi-Fi didn't start: " + out.strip()
    log("access point up:", cfg["ssid"], band, channel)
    apply_portal(cfg)   # re-assert firewall rules after the interface came back
    return None


AP_KEYS = ("ssid", "password", "band", "channel", "hidden")
OTHER_KEYS = ("hiddify_port", "portal_enabled", "portal_site", "portal_hours", "portal_bar")


def update_settings(new, source, version=None):
    """Merge, validate, persist, apply. Returns an error string or None.

    `version` comes from the iPhone app (its clock); it's stored as-is so the app can tell its
    change landed. Changes from the admin page bump the version past whatever is stored, so the
    Pi's own clock (no RTC, often wrong before it's online) never matters.
    """
    with cfg_lock:
        cfg = load_config()
        before = dict(cfg)
        for k in AP_KEYS + OTHER_KEYS:
            if k in new and new[k] is not None:
                cfg[k] = new[k]
        err = validate(cfg)
        if err:
            if version:
                c = dict(before)
                c["version"] = max(int(before.get("version", 0)), int(version))
                save_config(c)   # don't retry a rejected change forever
            return err
        changed = [k for k in AP_KEYS + OTHER_KEYS if cfg.get(k) != before.get(k)]
        old_version = int(before.get("version", 0))
        cfg["version"] = max(old_version, int(version)) if version else max(old_version + 1, int(time.time()))
        if not changed:
            if cfg["version"] != old_version:
                save_config(cfg)
            return None
        save_config(cfg)
    log("settings changed by", source, changed)
    if any(k in AP_KEYS for k in changed):
        return apply_ap(cfg)
    if any(k.startswith("portal") for k in changed):
        apply_portal(cfg)
    return None


# ======================================================================= captive portal firewall

NFT_TABLE = "pirouter_portal"


def apply_portal(cfg):
    """Unapproved Wi-Fi clients: web (port 80) goes to the portal, everything else blocked."""
    run(["nft", "delete", "table", "inet", NFT_TABLE])
    if not cfg.get("portal_enabled"):
        return
    rules = """
table inet %(t)s {
  set allowed { type ipv4_addr; flags timeout; }
  chain pre {
    type nat hook prerouting priority dstnat - 5; policy accept;
    iifname "wlan0" ip saddr != @allowed ip daddr != %(ip)s tcp dport 80 redirect to :%(pp)d
  }
  chain fwd {
    type filter hook forward priority filter - 5; policy accept;
    iifname "wlan0" ip saddr != @allowed drop
  }
}
""" % {"t": NFT_TABLE, "ip": AP_IP, "pp": PORTAL_PORT}
    rc, out = run(["nft", "-f", "-"], input_text=rules)
    if rc != 0:
        log("portal firewall failed:", out.strip())


def allow_client(ip, hours):
    rc, out = run(["nft", "add", "element", "inet", NFT_TABLE, "allowed", "{ %s timeout %dh }" % (ip, int(hours))])
    if rc != 0:
        log("allow failed:", out.strip())
    return rc == 0


# ======================================================================= iPhone over USB

class Tunnels:
    def __init__(self):
        self.procs = {}

    def ensure(self, local, remote):
        key = (local, remote)
        for k, p in list(self.procs.items()):
            if k[0] == local and k != key and p.poll() is None:
                p.terminate()          # port mapping changed
                del self.procs[k]
        p = self.procs.get(key)
        if p and p.poll() is None:
            return
        self.procs[key] = subprocess.Popen(["iproxy", "%d:%d" % (local, remote)],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def stop(self):
        for p in self.procs.values():
            if p.poll() is None:
                p.terminate()
        self.procs.clear()


def socks_check(port, host="1.1.1.1", dport=443, timeout=6):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
            s.sendall(b"\x05\x01\x00")
            if s.recv(2) != b"\x05\x00":
                return False
            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + dport.to_bytes(2, "big"))
            reply = s.recv(10)
            return len(reply) >= 2 and reply[1] == 0
    except Exception:  # noqa: BLE001
        return False


def app_request(method, path, body=None, timeout=3):
    data = json.dumps(body).encode() if body is not None else b""
    try:
        with socket.create_connection(("127.0.0.1", APP_LOCAL_PORT), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(("%s %s HTTP/1.1\r\nHost: pirouter\r\nContent-Type: application/json\r\n"
                       "Content-Length: %d\r\nConnection: close\r\n\r\n" % (method, path, len(data))).encode() + data)
            chunks = []
            while True:
                c = s.recv(65536)
                if not c:
                    break
                chunks.append(c)
        head, _, payload = b"".join(chunks).partition(b"\r\n\r\n")
        if b" 200" not in head.split(b"\r\n", 1)[0]:
            return None
        return json.loads(payload.decode() or "null")
    except Exception:  # noqa: BLE001
        return None


def connected_clients():
    rc, txt = run(["iw", "dev", "wlan0", "station", "dump"], timeout=5)
    macs = [l.split()[1] for l in txt.splitlines() if l.startswith("Station ")] if rc == 0 else []
    leases = {}
    try:
        with open("/var/lib/NetworkManager/dnsmasq-wlan0.leases") as f:
            for line in f:
                p = line.split()
                if len(p) >= 4:
                    leases[p[1].lower()] = (p[2], "" if p[3] == "*" else p[3])
    except Exception:  # noqa: BLE001
        pass
    return [{"mac": m, "ip": leases.get(m.lower(), ("", ""))[0], "name": leases.get(m.lower(), ("", ""))[1]} for m in macs]


def status_payload():
    cfg = load_config()
    with lock:
        return {"ssid": cfg["ssid"], "band": cfg["band"], "channel": cfg.get("channel"), "hidden": cfg.get("hidden", False),
                "version": cfg["version"], "phone": state["phone"], "proxy_ok": state["proxy_ok"],
                "clients": state["clients"], "uptime": int(time.time() - state["started"]),
                "portal_enabled": cfg.get("portal_enabled", False), "portal_hours": cfg.get("portal_hours", 12),
                "hiddify_port": cfg.get("hiddify_port"), "admin_set": bool(cfg.get("admin_hash")),
                "admin_version": int(cfg.get("admin_version", 0)), "message": state["message"]}


def app_status_payload():
    """Status for the iPhone app over USB: also includes the Wi-Fi password so the app can show it."""
    st = status_payload()
    st["password"] = load_config()["password"]
    return st


def phone_loop():
    tunnels = Tunnels()
    last_check = 0.0
    while True:
        try:
            phone_step(tunnels, last_check)
            if time.time() - last_check > 10:
                last_check = time.time()
        except Exception as e:  # noqa: BLE001
            log("phone loop error:", e)
        with lock:
            state["clients"] = connected_clients()
        time.sleep(3)


def phone_step(tunnels, last_check):
    rc, out = run(["idevice_id", "-l"], timeout=8)
    udids = [l.strip() for l in out.splitlines() if l.strip()] if rc == 0 else []
    udid = udids[0] if udids else None
    if udid is None:
        if state["phone"]:
            log("iPhone unplugged")
        tunnels.stop()
        with lock:
            state.update(phone=None, proxy_ok=False, phone_paired=False)
        return
    if not state["phone_paired"]:
        rc, _ = run(["idevicepair", "-u", udid, "validate"], timeout=10)
        if rc != 0:
            run(["idevicepair", "-u", udid, "pair"], timeout=15)
            with lock:
                state["message"] = "Unlock the iPhone and tap Trust."
            return
        with lock:
            state.update(phone=udid, phone_paired=True, message="")
        log("iPhone connected", udid)
    cfg = load_config()
    tunnels.ensure(PROXY_PORT, int(cfg.get("hiddify_port") or PROXY_PORT))
    tunnels.ensure(APP_LOCAL_PORT, APP_PHONE_PORT)
    if time.time() - last_check > 10:
        ok = socks_check(PROXY_PORT)
        with lock:
            if ok != state["proxy_ok"]:
                log("phone proxy reachable" if ok else "phone proxy not answering")
            state["proxy_ok"] = ok
            state["message"] = "" if ok else "iPhone found, but its 5G proxy isn't answering. Open the Pi Router app (or Hiddify) on the phone."

    # Settings from the iPhone app (it only answers while open). The USB link to a phone that
    # trusted this Pi is the authority here, so the app can also set the admin password.
    wanted = app_request("GET", "/wanted")
    if isinstance(wanted, dict):
        with lock:
            state["app_seen"] = time.time()
        msg = None
        pw = wanted.get("admin_password")
        if pw and int(wanted.get("admin_version", 0)) > int(cfg.get("admin_version", 0)):
            msg = set_admin_password(pw)
            if not msg:
                with cfg_lock:
                    c = load_config()
                    c["admin_version"] = int(wanted["admin_version"])
                    save_config(c)
        wv = int(wanted.get("version", 0))
        if wv > int(load_config().get("version", 0)):
            msg = update_settings(wanted, "iPhone app", version=wv) or msg
        with lock:
            state["message"] = msg or state["message"]
        app_request("POST", "/status", app_status_payload())


# ======================================================================= admin sessions / lockout

class Sessions:
    TTL = 12 * 3600
    _s = {}
    _l = threading.Lock()

    @classmethod
    def create(cls):
        sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        with cls._l:
            cls._s[sid] = {"csrf": csrf, "exp": time.time() + cls.TTL}
        return sid

    @classmethod
    def get(cls, sid):
        if not sid:
            return None
        with cls._l:
            s = cls._s.get(sid)
            if s and s["exp"] > time.time():
                return s
            cls._s.pop(sid, None)
        return None

    @classmethod
    def drop(cls, sid):
        with cls._l:
            cls._s.pop(sid, None)

    @classmethod
    def clear(cls):
        with cls._l:
            cls._s.clear()


class Lockout:
    """5 wrong passwords from one address -> locked 15 minutes; all failures are slowed down."""
    _f = {}
    _l = threading.Lock()

    @classmethod
    def locked_for(cls, ip):
        with cls._l:
            e = cls._f.get(ip)
            if e and e["until"] > time.time():
                return int(e["until"] - time.time())
        return 0

    @classmethod
    def fail(cls, ip):
        with cls._l:
            e = cls._f.setdefault(ip, {"n": 0, "until": 0})
            e["n"] += 1
            if e["n"] >= 5:
                e["until"] = time.time() + 900
                e["n"] = 0
        time.sleep(1.0)

    @classmethod
    def ok(cls, ip):
        with cls._l:
            cls._f.pop(ip, None)


# ======================================================================= admin web (HTTPS)

STYLE = """<style>
body{font-family:-apple-system,Segoe UI,sans-serif;background:#0f1115;color:#eceef1;max-width:560px;margin:auto;padding:20px}
.card{background:#181b22;border:1px solid #262a33;border-radius:12px;padding:16px 18px;margin:14px 0}
h2{margin:6px 0}h3{margin:0 0 6px}
label{display:block;color:#9ba1ab;font-size:14px;margin:12px 0 4px}
input,select{width:100%;box-sizing:border-box;padding:10px;border-radius:8px;border:1px solid #262a33;background:#252a34;color:#eceef1;font-size:16px}
input[type=checkbox]{width:auto;margin-right:8px}
button{margin-top:14px;width:100%;padding:12px;border:0;border-radius:8px;background:#3b8bff;color:#fff;font-size:16px;font-weight:600}
button.sec{background:#252a34}
.dot{display:inline-block;width:10px;height:10px;border-radius:5px;margin-right:8px}
.ok{background:#30c75a}.bad{background:#f5b040}.dim{color:#9ba1ab;font-size:14px}.err{color:#ff5a52}.good{color:#30c75a}
.row{display:flex;justify-content:space-between;align-items:center}
</style>"""


def page(title, body):
    return ("<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            "<title>%s</title>%s</head><body>%s</body></html>" % (html.escape(title), STYLE, body))


class Admin(BaseHTTPRequestHandler):
    server_version = "PiRouter"
    sys_version = ""
    timeout = 20          # drop connections that stall (including half-done TLS handshakes)

    def log_message(self, *a):
        pass

    # ---- helpers
    def ip(self):
        return self.client_address[0]

    def session(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "sid":
                return v, Sessions.get(v)
        return None, None

    def send(self, code, body, ctype="text/html; charset=utf-8", headers=()):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
        self.send_header("Strict-Transport-Security", "max-age=31536000")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def redirect(self, where, headers=()):
        self.send_response(303)
        self.send_header("Location", where)
        self.send_header("Content-Length", "0")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()

    def same_origin(self):
        origin = self.headers.get("Origin")
        if origin is None:
            return True     # some browsers omit it on same-origin form posts; CSRF token still checked
        host = self.headers.get("Host", "")
        return origin in ("https://" + host, "https://" + AP_IP)

    def read_body(self, limit):
        n = int(self.headers.get("Content-Length") or 0)
        if n > limit:
            return None
        return self.rfile.read(n)

    # ---- pages
    def login_page(self, msg=""):
        wait = Lockout.locked_for(self.ip())
        if wait:
            msg = "Too many wrong passwords. Try again in %d minutes." % (wait // 60 + 1)
        cfg = load_config()
        if not cfg.get("admin_hash"):
            msg = "No admin password is set yet. Set one in the iPhone app."
        body = ("<h2>Pi Router admin</h2><form class=card method=post action=/login>"
                "<label>Admin password</label><input type=password name=pw autofocus autocomplete=current-password>"
                "<button>Log in</button>%s</form>" % (("<p class=err>%s</p>" % html.escape(msg)) if msg else ""))
        self.send(200, page("Pi Router admin", body))

    def settings_page(self, s, msg="", ok=""):
        cfg = load_config()
        st = status_payload()
        e = html.escape
        csrf = "<input type=hidden name=csrf value='%s'>" % s["csrf"]
        clients = "".join("<div class=dim>%s %s</div>" % (e(c["name"] or "device"), e(c["ip"])) for c in st["clients"])
        body = """
<div class=row><h2>Pi Router</h2><form method=post action=/logout>%(csrf)s<button class=sec style="width:auto;padding:8px 14px;margin:0">Log out</button></form></div>
%(note)s
<div class=card><h3>Status</h3>
<div><span class="dot %(pc)s"></span>%(pt)s</div>
<div style="margin-top:6px"><span class="dot %(xc)s"></span>%(xt)s</div>
<div class=dim style="margin-top:6px">%(n)d device(s) connected</div>%(clients)s%(smsg)s</div>

<form class=card method=post action=/save/wifi>%(csrf)s<h3>Wi-Fi</h3>
<label>Network name</label><input name=ssid value="%(ssid)s" maxlength=32>
<label>Wi-Fi password</label><input name=password value="%(wpw)s" minlength=8 maxlength=63>
<label>Band</label><select name=band><option value=bg %(bg)s>2.4 GHz (reaches further)</option><option value=a %(a)s>5 GHz (faster, shorter range)</option></select>
<label><input type=checkbox name=hidden %(hid)s>Hide the network name</label>
<label>Phone proxy port (Pi Router app or Hiddify)</label><input name=hiddify_port value="%(port)s" inputmode=numeric>
<button>Save Wi-Fi</button><p class=dim>Saving restarts the Wi-Fi; reconnect with the new name/password.</p></form>

<form class=card method=post action=/save/portal>%(csrf)s<h3>Welcome page</h3>
<p class=dim>Shown when someone joins, like a hotel Wi-Fi login. They tap Continue to get online.</p>
<label><input type=checkbox name=portal_enabled %(pe)s>Show the welcome page to new devices</label>
<label>Page</label><select name=portal_site><option value=builtin %(pb)s>Built-in game</option><option value=custom %(pcu)s %(pcd)s>My uploaded site</option></select>
<label><input type=checkbox name=portal_bar %(bar)s>Add a "Continue to the internet" bar to my uploaded site</label>
<label>Let devices online for (hours)</label><input name=portal_hours value="%(hours)s" inputmode=numeric>
<button>Save welcome page</button></form>

<form class=card method=post action=/upload enctype=multipart/form-data>%(csrf)s<h3>Upload your own welcome site</h3>
<p class=dim>A .zip with an index.html (plus any images, scripts, styles). Up to 25 MB. Replaces the previous upload.</p>
<input type=file name=site accept=.zip><button>Upload</button></form>

<form class=card method=post action=/save/admin>%(csrf)s<h3>Admin password</h3>
<label>Current password</label><input type=password name=current autocomplete=current-password>
<label>New password</label><input type=password name=new minlength=8 autocomplete=new-password>
<label>New password again</label><input type=password name=new2 minlength=8 autocomplete=new-password>
<button>Change admin password</button></form>
""" % {"csrf": csrf,
       "note": ("<p class=err>%s</p>" % e(msg)) if msg else (("<p class=good>%s</p>" % e(ok)) if ok else ""),
       "pc": "ok" if st["phone"] else "bad", "pt": "iPhone connected" if st["phone"] else "No iPhone on USB",
       "xc": "ok" if st["proxy_ok"] else "bad",
       "xt": "Internet through iPhone working" if st["proxy_ok"] else "No internet from the iPhone yet",
       "n": len(st["clients"]), "clients": clients,
       "smsg": ("<p class=err>%s</p>" % e(st["message"])) if st["message"] else "",
       "ssid": e(cfg["ssid"]), "wpw": e(cfg["password"]),
       "bg": "selected" if cfg["band"] == "bg" else "", "a": "selected" if cfg["band"] == "a" else "",
       "hid": "checked" if cfg.get("hidden") else "", "port": cfg.get("hiddify_port", PROXY_PORT),
       "pe": "checked" if cfg.get("portal_enabled") else "",
       "pb": "selected" if cfg.get("portal_site") != "custom" else "",
       "pcu": "selected" if cfg.get("portal_site") == "custom" else "",
       "pcd": "" if os.path.isfile(os.path.join(PORTAL_CUSTOM, "index.html")) else "disabled",
       "bar": "checked" if cfg.get("portal_bar", True) else "", "hours": cfg.get("portal_hours", 12)}
        self.send(200, page("Pi Router", body))

    # ---- routing
    def do_GET(self):
        sid, s = self.session()
        if self.path == "/api/status" and s:
            return self.send(200, json.dumps(status_payload()), "application/json")
        if s:
            return self.settings_page(s)
        return self.login_page()

    def do_POST(self):
        sid, s = self.session()
        if self.path == "/login":
            return self.handle_login()
        if not s:
            return self.redirect("/")
        if not self.same_origin():
            return self.send(403, "Forbidden")
        if self.path == "/upload":
            return self.handle_upload(s)
        raw = self.read_body(65536)
        if raw is None:
            return self.send(413, "Too large")
        f = {k: v[0] for k, v in urllib.parse.parse_qs(raw.decode(errors="replace"), keep_blank_values=True).items()}
        if not hmac.compare_digest(f.get("csrf", ""), s["csrf"]):
            return self.send(403, "Forbidden")
        if self.path == "/logout":
            Sessions.drop(sid)
            return self.redirect("/", [("Set-Cookie", "sid=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict")])
        if self.path == "/save/wifi":
            new = {"ssid": f.get("ssid", "").strip(), "password": f.get("password", ""),
                   "band": f.get("band", "bg"), "hidden": "hidden" in f}
            try:
                new["hiddify_port"] = int(f.get("hiddify_port") or PROXY_PORT)
            except ValueError:
                return self.settings_page(s, "Phone proxy port must be a number.")
            cfg = load_config()
            cfg.update(new)
            err = validate(cfg)
            if err:
                return self.settings_page(s, err)
            # Reply before applying: applying restarts the Wi-Fi this browser is on.
            self.send(200, page("Saved", "<div class=card>Saved. The Wi-Fi is restarting. Reconnect in a few seconds, "
                                         "then reopen this page.</div>"))
            threading.Thread(target=update_settings, args=(new, "admin page"), daemon=True).start()
            return
        if self.path == "/save/portal":
            new = {"portal_enabled": "portal_enabled" in f, "portal_bar": "portal_bar" in f,
                   "portal_site": "custom" if f.get("portal_site") == "custom" else "builtin"}
            try:
                new["portal_hours"] = int(f.get("portal_hours") or 12)
            except ValueError:
                return self.settings_page(s, "Hours must be a number.")
            err = update_settings(new, "admin page")
            return self.settings_page(s, err or "", "" if err else "Welcome page saved.")
        if self.path == "/save/admin":
            if Lockout.locked_for(self.ip()):
                return self.settings_page(s, "Too many wrong passwords. Wait a few minutes.")
            if not check_password(f.get("current", "")):
                Lockout.fail(self.ip())
                return self.settings_page(s, "Current password is wrong.")
            if f.get("new", "") != f.get("new2", ""):
                return self.settings_page(s, "The new passwords don't match.")
            err = set_admin_password(f.get("new", ""))
            if err:
                return self.settings_page(s, err)
            return self.redirect("/", [("Set-Cookie", "sid=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict")])
        self.send(404, "Not found")

    def handle_login(self):
        ip = self.ip()
        if Lockout.locked_for(ip):
            return self.login_page()
        raw = self.read_body(4096)
        if raw is None or not self.same_origin():
            return self.send(400, "Bad request")
        pw = urllib.parse.parse_qs(raw.decode(errors="replace")).get("pw", [""])[0]
        if not check_password(pw):
            Lockout.fail(ip)
            log("failed admin login from", ip)
            return self.login_page("Wrong password.")
        Lockout.ok(ip)
        sid = Sessions.create()
        self.redirect("/", [("Set-Cookie", "sid=%s; Path=/; Max-Age=%d; Secure; HttpOnly; SameSite=Strict" % (sid, Sessions.TTL))])

    def handle_upload(self, s):
        ctype = self.headers.get("Content-Type", "")
        raw = self.read_body(MAX_UPLOAD + 65536)
        if raw is None:
            return self.settings_page(s, "That file is over 25 MB.")
        msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(
            b"Content-Type: " + ctype.encode() + b"\r\nMIME-Version: 1.0\r\n\r\n" + raw)
        fields, data = {}, None
        for part in msg.iter_parts():
            name = part.get_param("name", header="content-disposition")
            if name == "site":
                data = part.get_payload(decode=True)
            elif name:
                fields[name] = part.get_content().strip()
        if not hmac.compare_digest(fields.get("csrf", ""), s["csrf"]):
            return self.send(403, "Forbidden")
        if not data:
            return self.settings_page(s, "Choose a .zip file first.")
        err = install_site(data)
        if err:
            return self.settings_page(s, err)
        update_settings({"portal_site": "custom"}, "upload")
        self.settings_page(s, "", "Site uploaded and selected.")


def install_site(data):
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return "That isn't a valid .zip file."
    infos = [i for i in z.infolist() if not i.is_dir()]
    if len(infos) > 3000 or sum(i.file_size for i in infos) > 200 * 1024 * 1024:
        return "That zip is too big once unpacked."
    names = [i.filename for i in infos]
    # Allow a single top folder (site/index.html) as well as index.html at the root.
    prefix = ""
    if "index.html" not in names:
        tops = {n.split("/", 1)[0] for n in names}
        if len(tops) == 1 and (next(iter(tops)) + "/index.html") in names:
            prefix = next(iter(tops)) + "/"
        else:
            return "The zip needs an index.html."
    tmp = PORTAL_CUSTOM + ".new"
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp)
    root = os.path.realpath(tmp)
    for i in infos:
        rel = i.filename[len(prefix):] if i.filename.startswith(prefix) else None
        if not rel:
            continue
        dest = os.path.realpath(os.path.join(tmp, rel))
        if not dest.startswith(root + os.sep):
            continue            # skip anything trying to escape the folder
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with z.open(i) as src, open(dest, "wb") as out:
            shutil.copyfileobj(src, out)
    shutil.rmtree(PORTAL_CUSTOM, ignore_errors=True)
    os.replace(tmp, PORTAL_CUSTOM)
    return None


# ======================================================================= portal web (HTTP)

MIME = {".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8", ".css": "text/css",
        ".js": "text/javascript", ".json": "application/json", ".png": "image/png", ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg", ".gif": "image/gif", ".svg": "image/svg+xml", ".webp": "image/webp",
        ".ico": "image/x-icon", ".mp3": "audio/mpeg", ".ogg": "audio/ogg", ".wav": "audio/wav",
        ".woff": "font/woff", ".woff2": "font/woff2", ".txt": "text/plain"}

BAR = b"""<div id="pirouter-bar" style="position:fixed;left:0;right:0;bottom:0;z-index:2147483647;background:#0f1115;padding:10px;text-align:center;font-family:sans-serif">
<form method="post" action="/__pirouter/continue" style="margin:0"><button style="padding:12px 22px;border:0;border-radius:10px;background:#30c75a;color:#fff;font-size:17px;font-weight:600">Continue to the internet</button></form></div>"""


class Portal(BaseHTTPRequestHandler):
    server_version = "PiRouter"
    sys_version = ""
    timeout = 20

    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def site_root(self, cfg):
        if cfg.get("portal_site") == "custom" and os.path.isfile(os.path.join(PORTAL_CUSTOM, "index.html")):
            return PORTAL_CUSTOM, True
        return PORTAL_BUILTIN, False

    def do_GET(self):
        cfg = load_config()
        root, custom = self.site_root(cfg)
        path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
        target = os.path.realpath(os.path.join(root, path.lstrip("/")))
        base = os.path.realpath(root)
        # Anything unknown (including phones' captive-portal checks) gets the welcome page.
        if not target.startswith(base + os.sep) or not os.path.isfile(target):
            target = os.path.join(base, "index.html")
        ext = os.path.splitext(target)[1].lower()
        try:
            with open(target, "rb") as f:
                body = f.read()
        except OSError:
            return self.send(404, b"Not found", "text/plain")
        if custom and ext in (".html", ".htm") and cfg.get("portal_bar", True):
            i = body.lower().rfind(b"</body>")
            body = body[:i] + BAR + body[i:] if i >= 0 else body + BAR
        self.send(200, body, MIME.get(ext, "application/octet-stream"))

    def do_POST(self):
        if urllib.parse.urlsplit(self.path).path == "/__pirouter/continue":
            n = int(self.headers.get("Content-Length") or 0)
            if n:
                self.rfile.read(min(n, 4096))
            cfg = load_config()
            ip = self.client_address[0]
            if ip.startswith("10.42.0.") and cfg.get("portal_enabled"):
                allow_client(ip, cfg.get("portal_hours", 12))
            return self.send(200, b"<!doctype html><meta name=viewport content='width=device-width,initial-scale=1'>"
                                  b"<body style='font-family:sans-serif;background:#0f1115;color:#eceef1;text-align:center;padding:40px'>"
                                  b"<h2>You're online</h2><p>You can close this page.</p></body>")
        self.send(404, b"Not found", "text/plain")


# ======================================================================= main

def serve_admin():
    srv = ThreadingHTTPServer(("0.0.0.0", ADMIN_PORT), Admin)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(CERT, KEY)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)
    srv.daemon_threads = True
    srv.serve_forever()


def serve_portal():
    srv = ThreadingHTTPServer(("0.0.0.0", PORTAL_PORT), Portal)
    srv.daemon_threads = True
    srv.serve_forever()


def init_admin():
    """Install-time: create a random admin password if none is set, and print it once."""
    cfg = load_config()
    if cfg.get("admin_hash"):
        print("Admin password already set.")
        return
    pw = "-".join(secrets.token_hex(2) for _ in range(3))
    set_admin_password(pw)
    print("ADMIN PASSWORD: " + pw)


def main():
    cfg = load_config()
    if not os.path.exists(CONFIG):
        save_config(cfg)
    err = apply_ap(cfg)
    if err:
        log(err)
        state["message"] = err
    threading.Thread(target=phone_loop, daemon=True).start()
    threading.Thread(target=serve_portal, daemon=True).start()
    serve_admin()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--init-admin":
        init_admin()
    else:
        main()
