"""More dashboard data: site names, per-app network speed, devices on the network, energy use,
pending updates, installed apps, Docker, a home-folder scan (duplicates, old large files),
in-page file previews and fan control.

Everything here reads, except these explicit actions, each started by a click on the page:
  - trash_paths(): installed apps and home-scan files, through the shared Trash + Undo log;
  - docker_remove(): `docker image rm`, `docker volume rm`, `docker rm`, `docker builder prune`;
  - fan_set(): talks to the fanctl helper, which macOS starts as root only after your password;
  - find_devices(): pings the addresses of your own local network once, so they show up.
Nothing is sent off this Mac except normal DNS lookups and `softwareupdate -l`.
"""
import hashlib
import ipaddress
import json
import mimetypes
import os
import plistlib
import re
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import system_info as SI
from system_info import HOME, BASE, HOOKS, sh

DAY = 86400


class Job:
    """A background job with progress; payload() starts it when its result is older than ttl."""
    def __init__(self, fn, ttl):
        self.fn, self.ttl, self.lock = fn, ttl, threading.Lock()
        self.data = self.at = self.err = self.progress = None
        self.running = False

    def start(self, force=False):
        with self.lock:
            if self.running or (not force and self.at and time.time() - self.at < self.ttl):
                return False
            self.running, self.progress = True, None
        threading.Thread(target=self._run, daemon=True).start()
        return True

    def _run(self):
        try:
            self.data, self.err = self.fn(self), None
        except Exception as e:  # keep the page alive if one source breaks
            self.err = str(e)[:300]
        finally:
            self.at, self.running = time.time(), False

    def payload(self, auto=True):
        if auto:
            self.start()
        return {"running": self.running, "at": self.at, "error": self.err, "progress": self.progress,
                "data": self.data}


# ------------------------------------------------------------- site names --
ORGS = sorted({
    "1e100.net": "Google", "google.com": "Google", "googleusercontent.com": "Google Cloud", "gvt1.com": "Google",
    "amazonaws.com": "Amazon Web Services", "cloudfront.net": "Amazon CloudFront", "a2z.com": "Amazon",
    "akamaitechnologies.com": "Akamai", "akamaiedge.net": "Akamai", "akamai.net": "Akamai", "edgekey.net": "Akamai",
    "fbcdn.net": "Meta", "facebook.com": "Meta", "whatsapp.net": "WhatsApp", "instagram.com": "Instagram",
    "apple.com": "Apple", "aaplimg.com": "Apple", "icloud.com": "iCloud", "apple-dns.net": "Apple",
    "github.com": "GitHub", "githubusercontent.com": "GitHub", "slack-edge.com": "Slack", "slack.com": "Slack",
    "cloudflare.com": "Cloudflare", "cloudflare.net": "Cloudflare", "fastly.net": "Fastly",
    "msedge.net": "Microsoft", "microsoft.com": "Microsoft", "azure.com": "Microsoft Azure",
    "office.com": "Microsoft 365", "zoom.us": "Zoom", "spotify.com": "Spotify", "anthropic.com": "Anthropic",
    "vercel.com": "Vercel", "vercel-dns.com": "Vercel", "digitalocean.com": "DigitalOcean",
    "linode.com": "Akamai Linode", "your-server.de": "Hetzner", "ovh.net": "OVH", "telegram.org": "Telegram",
    "discord.com": "Discord", "notion.so": "Notion", "figma.com": "Figma", "dropbox.com": "Dropbox",
    "dropboxusercontent.com": "Dropbox", "openai.com": "OpenAI", "twitter.com": "X", "x.com": "X",
    "linkedin.com": "LinkedIn", "netflix.com": "Netflix", "nflxvideo.net": "Netflix", "youtube.com": "YouTube",
}.items(), key=lambda kv: -len(kv[0]))
# Address ranges of big providers, for addresses with no reverse-DNS name (most IPv6). Offline, approximate.
RANGES = [(ipaddress.ip_network(n), o) for o, nets in {
    "Cloudflare": "2606:4700::/32 2803:f800::/32 2a06:98c0::/29 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 162.158.0.0/15 188.114.96.0/20 141.101.64.0/18 108.162.192.0/18 198.41.128.0/17 173.245.48.0/20",
    "Google": "2001:4860::/32 2404:6800::/32 2607:f8b0::/32 2800:3f0::/32 2a00:1450::/32 142.250.0.0/15 172.217.0.0/16 216.58.192.0/19 74.125.0.0/16 64.233.160.0/19 173.194.0.0/16 209.85.128.0/17",
    "Google Cloud": "2600:1900::/28 34.0.0.0/8 35.184.0.0/13 35.192.0.0/12 35.208.0.0/12 35.224.0.0/12",
    "Anthropic": "2607:6bc0::/48 160.79.104.0/23",
    "Apple": "17.0.0.0/8 2620:149::/32 2a01:b740::/32 2403:300::/32",
    "Meta": "2a03:2880::/32 157.240.0.0/16 31.13.24.0/21 31.13.64.0/18 179.60.192.0/22",
    "GitHub": "140.82.112.0/20 185.199.108.0/22 192.30.252.0/22",
    "Fastly": "2a04:4e40::/32 151.101.0.0/16 199.232.0.0/16",
    "Amazon CloudFront": "2600:9000::/28 13.32.0.0/15 13.224.0.0/14 18.64.0.0/14 99.84.0.0/16 143.204.0.0/16",
    "Amazon Web Services": "2600:1f00::/24 3.0.0.0/8 52.0.0.0/8 54.0.0.0/8 18.128.0.0/9 44.192.0.0/10",
    "Microsoft": "2603:1000::/24 2620:1ec::/36 20.0.0.0/8 40.64.0.0/10 13.64.0.0/11 52.96.0.0/12",
    "Akamai": "2600:1400::/24 23.32.0.0/11 23.192.0.0/11 2.16.0.0/13 96.6.0.0/15 104.64.0.0/10",
}.items() for n in nets.split()]


def org_for_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return next((o for net, o in RANGES if a.version == net.version and a in net), None)


_names, _npool = {}, ThreadPoolExecutor(6)
SLD = {"co", "com", "net", "org", "ac", "gov", "edu"}


def _rdns(ip):
    try:
        n = socket.gethostbyaddr(ip)[0]
    except Exception:
        n = ""
    _names[ip] = n if n and n != ip else ""


def describe_host(host):
    h = host.lower().rstrip(".")
    org = next((o for suf, o in ORGS if h == suf or h.endswith("." + suf)), None)
    p = h.split(".")
    dom = ".".join(p[-3:]) if len(p) > 2 and len(p[-1]) == 2 and p[-2] in SLD else ".".join(p[-2:])
    return {"host": h, "domain": dom, "org": org}


def site_for(ip):
    """Reverse-DNS name for an internet address, resolved in the background; None while pending."""
    if ip in _names:
        v = _names[ip]
        d = describe_host(v) if v else {"host": "", "domain": "", "org": None}
        d["org"] = d["org"] or org_for_ip(ip)
        return d
    _names[ip] = None
    _npool.submit(_rdns, ip)
    return None


def _lsof_remotes():
    """pid -> full remote addresses (netstat shortens IPv6 addresses, lsof doesn't)."""
    out, pid = {}, None
    for ln in sh(["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-Fpn"], 10).splitlines():
        if ln.startswith("p"):
            pid = int(ln[1:]) if ln[1:].isdigit() else None
        elif ln.startswith("n") and "->" in ln and pid:
            out.setdefault(pid, []).append(ln.split("->", 1)[1])
    return out


def annotate_connections(net):
    full = _lsof_remotes()
    for c in net.get("connections", []):
        sites, rem = {}, []
        pairs = c.get("remotes", [])
        if c["pid"] in full:  # same connections, with complete addresses
            pairs = [(a, SI._scope(a.rsplit(":", 1)[0].strip("[]"))) for a in dict.fromkeys(full[c["pid"]])][:12]
        for addr, scope in pairs:
            ip = addr.rsplit(":", 1)[0].strip("[]")
            s = site_for(ip) if scope == "internet" else None
            label = (s and (s["org"] or s["domain"])) or ("This Mac" if scope == "local" else "Your network" if scope == "lan" else None)
            rem.append({"addr": addr, "scope": scope, "host": s and s["host"], "label": label})
            if label and scope == "internet":
                sites[label] = sites.get(label, 0) + 1
        c["remotes"] = rem
        c["sites"] = sorted(sites, key=lambda k: -sites[k])
    return net


# ------------------------------------------------------- per-app live speed --
_rates = {"prev": None, "rows": [], "at": 0, "seen": 0, "thread": None}


def _nettop_all():
    rows = {}
    for ln in sh(["nettop", "-P", "-L", "1", "-n", "-x", "-J", "bytes_in,bytes_out"], 15).splitlines()[1:]:
        p = ln.strip().rstrip(",").split(",")
        if len(p) >= 3 and "." in p[0]:
            name, _, pid = p[0].rpartition(".")
            try:
                rows[int(pid)] = (name, int(p[1]), int(p[2]))
            except ValueError:
                pass
    return rows


def _rate_loop():
    while time.time() - _rates["seen"] < 20:
        t0 = time.time()
        cur = _nettop_all()
        prev = _rates["prev"]
        if prev:
            dt = max(0.5, t0 - prev[0])
            out = []
            for pid, (name, bi, bo) in cur.items():
                if pid in prev[1]:
                    _n, pi, po = prev[1][pid]
                    rin, rout = max(0, (bi - pi) / dt), max(0, (bo - po) / dt)
                    if rin + rout > 0:
                        out.append({"pid": pid, "name": name, "in": rin, "out": rout})
            out.sort(key=lambda r: -(r["in"] + r["out"]))
            meta = HOOKS["app_for_pid"]({r["pid"] for r in out[:12]})
            for r in out[:12]:
                r.update(meta.get(r["pid"], {}))
            _rates["rows"], _rates["at"] = out[:12], t0
        _rates["prev"] = (t0, cur)
        time.sleep(max(0.5, 2.5 - (time.time() - t0)))
    _rates["prev"] = None


def app_rates():
    _rates["seen"] = time.time()
    th = _rates["thread"]
    if not th or not th.is_alive():
        _rates["thread"] = threading.Thread(target=_rate_loop, daemon=True)
        _rates["thread"].start()
    return _rates["rows"] if time.time() - _rates["at"] < 15 else []


def network_extra(net):
    annotate_connections(net)
    net["live_apps"] = app_rates()
    return net


# ------------------------------------------------- devices on your network --
SVC = {"_companion-link._tcp": "Apple device", "_airplay._tcp": "AirPlay", "_raop._tcp": "Speaker",
       "_googlecast._tcp": "Google Cast", "_ipp._tcp": "Printer", "_printer._tcp": "Printer",
       "_hap._tcp": "Smart home", "_smb._tcp": "File sharing", "_device-info._tcp": "Computer",
       "_spotify-connect._tcp": "Speaker", "_sleep-proxy._udp": "Apple hub", "_matter._tcp": "Smart home"}
SRV_RE = re.compile(r"^(\S.*?)\s+SRV\s+\d+\s+\d+\s+\d+\s+(\S+)")


def _unescape(s):
    raw, i = bytearray(), 0
    while i < len(s):
        if s[i] == "\\" and i + 3 < len(s) + 1 and s[i + 1:i + 4].isdigit():
            raw.append(int(s[i + 1:i + 4]))
            i += 4
        elif s[i] == "\\" and i + 1 < len(s):
            raw += s[i + 1].encode()
            i += 2
        else:
            raw += s[i].encode()
            i += 1
    return raw.decode("utf-8", "replace")


def _bonjour():
    """Device names advertised with Bonjour, mapped to IPv4 addresses (3 seconds of listening)."""
    procs = {}
    for svc in SVC:
        try:
            procs[svc] = subprocess.Popen(["dns-sd", "-Z", svc, "local"], stdout=subprocess.PIPE,
                                          stderr=subprocess.DEVNULL, text=True)
        except Exception:
            pass
    time.sleep(3)
    hosts = {}
    for svc, p in procs.items():
        p.kill()
        try:
            out = p.communicate(timeout=2)[0]
        except Exception:
            out = ""
        for ln in out.splitlines():
            m = SRV_RE.match(ln)
            if not m:
                continue
            inst = _unescape(m.group(1))
            inst = inst[:-(len(svc) + 1)] if inst.endswith("." + svc) else inst.split("._")[0]
            host = m.group(2).rstrip(".")
            if host and inst:
                hosts.setdefault(host, (inst, SVC[svc]))
    names = {}

    def res(item):
        host, (inst, kind) = item
        try:
            for fam, *_r, sa in socket.getaddrinfo(host, None, socket.AF_INET):
                names.setdefault(sa[0], (inst, kind))
        except Exception:
            pass
    with ThreadPoolExecutor(8) as ex:
        list(ex.map(res, hosts.items()))
    return names


def _default_route():
    out = sh(["route", "-n", "get", "default"])
    gw = re.search(r"gateway: (\S+)", out)
    ifc = re.search(r"interface: (\S+)", out)
    return (gw.group(1) if gw else None), (ifc.group(1) if ifc else None)


def _devices(job):
    gw, ifc = _default_route()
    my = sh(["ipconfig", "getifaddr", ifc]).strip() if ifc else ""
    rows = {}
    for ln in sh(["arp", "-an"]).splitlines():
        m = re.match(r"\? \((\d+\.\d+\.\d+\.\d+)\) at (\S+) on (\S+)", ln)
        if not m or (ifc and m.group(3) != ifc):
            continue
        ip, mac = m.group(1), m.group(2)
        if mac == "(incomplete)" or mac.startswith("ff:ff") or ip.endswith(".255") or ip.startswith(("224.", "239.", "169.254.")):
            continue
        first = int(mac.split(":")[0], 16)
        if first & 1:  # multicast
            continue
        mac = ":".join(x.zfill(2) for x in mac.split(":"))
        rows[ip] = {"ip": ip, "mac": mac, "private": bool(first & 2), "router": ip == gw, "me": False}
    if my:
        rows[my] = {"ip": my, "mac": "", "private": False, "router": False, "me": True}
    names = _bonjour()
    for ip, r in rows.items():
        n = names.get(ip)
        r["name"] = n[0] if n else None
        r["kind"] = "Router" if r["router"] else "This Mac" if r["me"] else (n[1] if n else None)
    order = lambda r: (not r["me"], not r["router"], r["name"] is None, [int(x) for x in r["ip"].split(".")])
    return {"devices": sorted(rows.values(), key=order), "interface": ifc, "gateway": gw, "swept": job.progress == "sweep"}


DEVICES = Job(_devices, 60)


def find_devices():
    """Ping every address of the local /24 (or smaller) network once, then list who answered."""
    if DEVICES.running:
        return 200, {"started": False}
    _gw, ifc = _default_route()
    my = sh(["ipconfig", "getifaddr", ifc]).strip() if ifc else ""
    mask = sh(["ipconfig", "getoption", ifc, "subnet_mask"]).strip() if ifc else ""
    if not my or mask not in ("255.255.255.0", "255.255.255.128", "255.255.255.192", "255.255.255.224"):
        return 400, {"error": "only small home networks (/24 or smaller) are scanned"}
    base = my.rsplit(".", 1)[0]

    def sweep(job):
        job.progress = "sweep"
        with ThreadPoolExecutor(64) as ex:
            list(ex.map(lambda i: subprocess.run(["ping", "-c", "1", "-t", "1", f"{base}.{i}"],
                                                 capture_output=True), range(1, 255)))
        return _devices(job)
    DEVICES.fn = sweep
    DEVICES.start(force=True)
    DEVICES.fn = _devices
    return 200, {"started": True}


# --------------------------------------------------------------- energy use --
_energy = {"tot": {}, "n": 0, "since": None}
TOP_RE = re.compile(r"^\s*(\d+)\s+(.+?)\s+([\d.]+)\s+([\d.]+)\s*$")


def _energy_job(job):
    out = sh(["top", "-l", "2", "-s", "1", "-n", "30", "-o", "power", "-stats", "pid,command,cpu,power"], 20)
    block = out.split("PID")[-1].splitlines()[1:]
    rows = []
    for ln in block:
        m = TOP_RE.match(ln)
        if m:
            rows.append((int(m.group(1)), m.group(2).strip(), float(m.group(3)), float(m.group(4))))
    rows = [r for r in rows if r[0] != os.getpid() and r[1] not in ("top",)]  # not the measuring itself
    meta = HOOKS["app_for_pid"]({r[0] for r in rows})
    now = {}
    for pid, cmd, cpu, power in rows:
        mm = meta.get(pid, {})
        app = mm.get("app")
        key = app or mm.get("full_name") or cmd
        name = os.path.basename(app)[:-4] if app else (mm.get("full_name") or cmd)
        g = now.setdefault(key, {"name": name, "app": app, "power": 0.0, "cpu": 0.0, "procs": 0})
        g["power"] += power
        g["cpu"] += cpu
        g["procs"] += 1
    if not _energy["since"]:
        _energy["since"] = time.time()
    _energy["n"] += 1
    for k, g in now.items():
        t = _energy["tot"].setdefault(k, {"name": g["name"], "app": g["app"], "sum": 0.0})
        t["sum"] += g["power"]
    n = _energy["n"]
    avg = sorted(({"name": t["name"], "app": t["app"], "power": t["sum"] / n} for t in _energy["tot"].values()),
                 key=lambda r: -r["power"])[:12]
    return {"now": sorted(now.values(), key=lambda r: -r["power"])[:12], "avg": avg, "samples": n,
            "since": _energy["since"]}


ENERGY = Job(_energy_job, 15)


# ------------------------------------------------------------------ updates --
def _updates(job):
    res = {"macos": None, "brew": None, "appstore": None, "mas": bool(shutil.which("mas"))}
    env = dict(os.environ, HOMEBREW_NO_AUTO_UPDATE="1", HOMEBREW_NO_ANALYTICS="1", HOMEBREW_NO_ENV_HINTS="1")
    brew = shutil.which("brew") or ("/opt/homebrew/bin/brew" if os.path.exists("/opt/homebrew/bin/brew") else None)
    if brew:
        job.progress = "Homebrew"
        try:
            r = subprocess.run([brew, "outdated", "--json=v2"], capture_output=True, text=True, timeout=180, env=env)
            j = json.loads(r.stdout or "{}")
            res["brew"] = [{"name": f["name"], "kind": "formula", "from": (f.get("installed_versions") or ["?"])[-1],
                            "to": f.get("current_version"), "pinned": f.get("pinned", False)} for f in j.get("formulae", [])] + \
                          [{"name": c["name"], "kind": "cask", "from": (c.get("installed_versions") or ["?"])[-1]
                            if isinstance(c.get("installed_versions"), list) else c.get("installed_versions"),
                            "to": c.get("current_version"), "pinned": False} for c in j.get("casks", [])]
        except Exception as e:
            res["brew_error"] = str(e)[:200]
    if res["mas"]:
        job.progress = "App Store"
        out = sh([shutil.which("mas"), "outdated"], 120)
        res["appstore"] = [{"id": m.group(1), "name": m.group(2).strip(), "from": m.group(3), "to": m.group(4)}
                           for m in re.finditer(r"^(\d+)\s+(.+?)\s+\((\S+)\s+->\s+(\S+)\)", out, re.M)]
    job.progress = "macOS"
    out = sh(["softwareupdate", "-l"], 240)
    items = []
    for m in re.finditer(r"\* Label: (.+)\n\s*Title: ([^,]+), Version: ([^,]+), Size: (\d+)KiB, Recommended: (\w+)(?:, Action: (\w+))?", out):
        items.append({"label": m.group(1).strip(), "title": m.group(2).strip(), "version": m.group(3).strip(),
                      "size": int(m.group(4)) * 1024, "recommended": m.group(5) == "YES", "restart": m.group(6) == "restart"})
    res["macos"] = items
    res["macos_checked"] = bool(out.strip())
    return res


UPDATES = Job(_updates, 3600)


# ----------------------------------------------------------- installed apps --
_app_sizes = {}


def _app_list():
    found = []
    for root in ("/Applications", os.path.join(HOME, "Applications")):
        try:
            ents = list(os.scandir(root))
        except OSError:
            continue
        for e in ents:
            if e.name.endswith(".app") and e.is_dir(follow_symlinks=False):
                found.append(e.path)
            elif e.is_dir(follow_symlinks=False) and not e.name.startswith("."):
                try:
                    found += [x.path for x in os.scandir(e.path) if x.name.endswith(".app") and x.is_dir(follow_symlinks=False)]
                except OSError:
                    pass
    return found


def _apps_job(job):
    paths = _app_list()
    running = HOOKS["running_apps"]() if "running_apps" in HOOKS else set()
    used = SI._mdls(paths)
    apps = []
    for p in paths:
        info = {}
        try:
            with open(os.path.join(p, "Contents", "Info.plist"), "rb") as fh:
                info = plistlib.load(fh)
        except Exception:
            pass
        bid = info.get("CFBundleIdentifier") or ""
        st = os.stat(p)
        apps.append({"path": p, "name": info.get("CFBundleDisplayName") or info.get("CFBundleName") or os.path.basename(p)[:-4],
                     "file": os.path.basename(p), "version": info.get("CFBundleShortVersionString") or info.get("CFBundleVersion"),
                     "bundle_id": bid, "apple": bid.startswith("com.apple."),
                     "store": os.path.exists(os.path.join(p, "Contents", "_MASReceipt", "receipt")),
                     "root_owned": st.st_uid == 0, "running": p in running,
                     "last_used": (used.get(p) or [None, None])[0], "added": (used.get(p) or [None, None])[1],
                     "size": _app_sizes.get((p, st.st_mtime))})
    apps.sort(key=lambda a: a["name"].lower())
    job.data = {"apps": apps}
    todo = [a for a in apps if a["size"] is None]

    def size(a):
        st = os.stat(a["path"])
        a["size"] = SI._du(a["path"])
        _app_sizes[(a["path"], st.st_mtime)] = a["size"]
    done = 0
    with ThreadPoolExecutor(3) as ex:
        for _ in ex.map(size, todo):
            done += 1
            job.progress = f"{done}/{len(todo)}"
    return {"apps": apps}


APPS = Job(_apps_job, 1800)


# ------------------------------------------------------------------- docker --
DOCKER_BIN = shutil.which("docker") or next((p for p in ("/usr/local/bin/docker", "/opt/homebrew/bin/docker",
                                             "/Applications/Docker.app/Contents/Resources/bin/docker") if os.path.exists(p)), None)
UNIT = {"B": 1, "KB": 1e3, "kB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12, "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3}


def _bytes(s):
    m = re.match(r"^\s*([\d.]+)\s*([A-Za-z]+)?", str(s or ""))
    return int(float(m.group(1)) * UNIT.get(m.group(2) or "B", 1)) if m else None


def _docker(job):
    if not DOCKER_BIN:
        return {"installed": False}
    r = subprocess.run([DOCKER_BIN, "system", "df", "-v", "--format", "{{json .}}"], capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        return {"installed": True, "running": False, "error": (r.stderr or "").strip()[:300]}
    j = json.loads(r.stdout or "{}")
    imgs = [{"id": i.get("ID", "")[:19], "full_id": i.get("ID"), "repo": i.get("Repository"), "tag": i.get("Tag"),
             "size": _bytes(i.get("Size")), "unique": _bytes(i.get("UniqueSize")), "shared": _bytes(i.get("SharedSize")),
             "containers": int(i.get("Containers") or 0), "created": i.get("CreatedSince")} for i in j.get("Images") or []]
    cons = [{"id": c.get("ID"), "name": c.get("Names"), "image": c.get("Image"), "state": c.get("State"),
             "status": c.get("Status"), "size": _bytes(c.get("Size")), "volumes": c.get("LocalVolumes")} for c in j.get("Containers") or []]
    vols = [{"name": v.get("Name"), "size": _bytes(v.get("Size")), "links": int(v.get("Links") or 0),
             "driver": v.get("Driver")} for v in j.get("Volumes") or []]
    cache = j.get("BuildCache") or []
    disk = None
    raw = os.path.join(HOME, "Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw")
    if os.path.exists(raw):
        st = os.stat(raw)
        disk = {"path": raw, "allocated": st.st_blocks * 512, "max": st.st_size}
    return {"installed": True, "running": True, "images": sorted(imgs, key=lambda x: -(x["size"] or 0)),
            "containers": cons, "volumes": sorted(vols, key=lambda x: -(x["size"] or 0)),
            "build_cache": {"count": len(cache), "size": sum(_bytes(c.get("Size")) or 0 for c in cache)}, "disk": disk}


DOCKER = Job(_docker, 30)


def docker_remove(kind, ident, confirm):
    if not confirm:
        return 400, {"error": "needs confirmation"}
    d = DOCKER.data or {}
    if not d.get("running"):
        return 400, {"error": "Docker isn't running"}
    if kind == "image":
        ok = any(i["full_id"] == ident or i["id"] == ident for i in d.get("images", []))
        argv = [DOCKER_BIN, "image", "rm", ident]
    elif kind == "volume":
        ok = any(v["name"] == ident for v in d.get("volumes", []))
        argv = [DOCKER_BIN, "volume", "rm", ident]
    elif kind == "container":
        ok = any(c["id"] == ident and c["state"] != "running" for c in d.get("containers", []))
        argv = [DOCKER_BIN, "rm", ident]
    elif kind == "build-cache":
        ok, argv = True, [DOCKER_BIN, "builder", "prune", "-f"]
    else:
        return 400, {"error": "unknown kind"}
    if not ok:
        return 400, {"error": "not in the latest Docker listing (or still running)"}
    r = subprocess.run(argv, capture_output=True, text=True, timeout=300)
    DOCKER.start(force=True)
    msg = (r.stdout + r.stderr).strip()[:400]
    HOOKS["log_action"]({"item_id": None, "op": "docker", "title": f"docker {' '.join(argv[1:3])} {ident[:40] if ident else ''}".strip(),
                         "path": None, "bytes": None, "moved": [], "ok": r.returncode == 0, "errors": [] if r.returncode == 0 else [msg],
                         "undone": False, "purged": True, "message": msg or ("Done" if r.returncode == 0 else "Failed")})
    return (200 if r.returncode == 0 else 400), {"ok": r.returncode == 0, "message": msg}


# ------------------------------------------- home scan: duplicates, old & large --
SKIP_DIRS = {"Library", "node_modules", ".git", "Pods", "DerivedData", "site-packages", "__pycache__", "venv",
             ".venv", "bower_components", "vendor", "target", "build", ".next", "dist"}
BUNDLES = (".app", ".photoslibrary", ".musiclibrary", ".tvlibrary", ".imovielibrary", ".fcpbundle", ".framework",
           ".xcodeproj", ".xcworkspace", ".bundle", ".lrlibrary", ".logicx", ".band", ".sparsebundle", ".pkg", ".plugin")
SF_DATALESS = 0x40000000  # iCloud placeholder: reading it would download the file
BIG_OLD = 10_000_000   # the page filters further by size and age
DUP_MIN = 1_000_000


def _walk(job):
    files, seen, dirs, inodes = [], 0, 0, set()
    stack = [HOME]
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except OSError:
            continue
        dirs += 1
        with it:
            for e in it:
                n = e.name
                try:
                    if e.is_dir(follow_symlinks=False):
                        if n.startswith(".") or n in SKIP_DIRS or n.lower().endswith(BUNDLES):
                            continue
                        stack.append(e.path)
                    elif e.is_file(follow_symlinks=False):
                        seen += 1
                        st = e.stat(follow_symlinks=False)
                        if st.st_size < DUP_MIN or getattr(st, "st_flags", 0) & SF_DATALESS:
                            continue
                        if (st.st_dev, st.st_ino) in inodes:  # hard link to a file we already have
                            continue
                        inodes.add((st.st_dev, st.st_ino))
                        files.append((e.path, st.st_size, st.st_mtime))
                except OSError:
                    pass
        if dirs % 200 == 0:
            job.progress = {"phase": "Looking through your folders", "files": seen, "dir": d.replace(HOME, "~", 1)}
    return files, seen


_repo_cache = {}


def _in_repo(d):
    """True if folder d is inside a Git working copy (files there belong to a project)."""
    seen, path, found = [], d, False
    while path.startswith(HOME + "/"):
        if path in _repo_cache:
            found = _repo_cache[path]
            break
        seen.append(path)
        if os.path.isdir(os.path.join(path, ".git")):
            found = True
            break
        path = os.path.dirname(path)
    for x in seen:
        _repo_cache[x] = found
    return found


def _digest(path, full):
    h = hashlib.blake2b(digest_size=20)
    with open(path, "rb") as fh:
        if full:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        else:
            h.update(fh.read(65536))
            try:
                fh.seek(-65536, 2)
                h.update(fh.read(65536))
            except OSError:
                pass
    return h.hexdigest()


def _home_job(job):
    files, seen = _walk(job)
    # old & large
    big = [f for f in files if f[1] >= BIG_OLD]
    job.progress = {"phase": "Checking when large files were last opened", "files": seen}
    used = SI._mdls([f[0] for f in big])
    now, old = time.time(), []
    for p, size, mtime in big:
        lu = (used.get(p) or [None])[0]
        last = max(lu or 0, mtime)
        if now - last > 30 * DAY:
            old.append({"path": p, "name": os.path.basename(p), "dir": os.path.dirname(p).replace(HOME, "~", 1),
                        "size": size, "modified": mtime, "last_used": lu, "kind": SI.kind_of(os.path.basename(p), False),
                        "code": _in_repo(os.path.dirname(p))})
    old.sort(key=lambda x: -x["size"])
    # duplicates: same size -> same first/last 64 KB -> same full hash
    by_size = {}
    for f in files:
        by_size.setdefault(f[1], []).append(f)
    cands = [g for g in by_size.values() if len(g) > 1]
    groups, done, total = [], 0, sum(len(g) for g in cands)
    for g in cands:
        part = {}
        for f in g:
            try:
                part.setdefault(_digest(f[0], False), []).append(f)
            except OSError:
                pass
            done += 1
            if done % 25 == 0:
                job.progress = {"phase": "Comparing files that might be copies", "files": seen, "done": done, "total": total}
        for pg in part.values():
            if len(pg) < 2:
                continue
            full = {}
            for f in pg:
                try:
                    full.setdefault(_digest(f[0], True), []).append(f)
                except OSError:
                    pass
            for fg in full.values():
                if len(fg) > 1:
                    groups.append(fg)
    out = []
    for g in groups:
        items = [{"path": p, "name": os.path.basename(p), "dir": os.path.dirname(p).replace(HOME, "~", 1),
                  "size": s, "modified": m, "code": _in_repo(os.path.dirname(p))} for p, s, m in g]
        # suggest keeping the copy outside Downloads/Desktop, then the oldest
        keep = min(items, key=lambda x: (x["dir"].startswith(("~/Downloads", "~/Desktop")), x["modified"]))
        for x in items:
            x["keep"] = x is keep
        out.append({"size": g[0][1], "count": len(g), "wasted": g[0][1] * (len(g) - 1), "name": items[0]["name"],
                    "kind": SI.kind_of(items[0]["name"], False), "items": items, "code": any(i["code"] for i in items)})
    out.sort(key=lambda x: (x["code"], -x["wasted"]))  # copies inside code projects last
    out, old = out[:200], old[:800]
    HOME_ALLOWED.clear()
    HOME_ALLOWED.update(x["path"] for x in old)
    HOME_ALLOWED.update(i["path"] for g in out for i in g["items"])
    return {"old": old, "dups": out, "files_seen": seen, "candidates": len(files)}


HOME_ALLOWED = set()
HOMESCAN = Job(_home_job, 6 * 3600)


# ------------------------------------------------------------ shared trash --
def trash(kind, paths):
    paths = [p for p in dict.fromkeys(paths or []) if isinstance(p, str)]
    if not paths:
        return 400, {"error": "nothing selected"}
    if kind == "app":
        apps = {a["path"]: a for a in (APPS.data or {}).get("apps", [])}
        for p in paths:
            a = apps.get(p)
            if not a:
                return 400, {"error": f"refused: {p} was not in the latest app list"}
            if a["apple"]:
                return 400, {"error": f"refused: {a['name']} comes with macOS"}
            if a["running"]:
                return 400, {"error": f"{a['name']} is open. Quit it first."}
    elif kind == "home":
        bad = [p for p in paths if p not in HOME_ALLOWED]
        if bad:
            return 400, {"error": f"refused: {bad[0]} was not in the latest scan"}
        for g in (HOMESCAN.data or {}).get("dups", []):  # never every copy of a file
            gp = {i["path"] for i in g["items"]}
            if gp <= set(paths):
                return 400, {"error": f"refused: that would remove every copy of {g['name']}. Keep one."}
    else:
        return 400, {"error": "unknown kind"}
    for p in paths:
        prob = HOOKS["path_problem"](p)
        if prob:
            return 400, {"error": f"refused: {p} — {prob}"}
    sizes = {p: (SI._du(p) if os.path.isdir(p) else os.path.getsize(p)) for p in paths if os.path.lexists(p)}
    moved, errors = HOOKS["trash_paths"](paths)
    gone = {src for src, _d in moved}
    if kind == "app" and APPS.data:
        APPS.data["apps"] = [a for a in APPS.data["apps"] if a["path"] not in gone]
    if kind == "home" and HOMESCAN.data:
        d = HOMESCAN.data
        d["old"] = [x for x in d["old"] if x["path"] not in gone]
        for g in d["dups"]:
            g["items"] = [i for i in g["items"] if i["path"] not in gone]
            g["count"] = len(g["items"])
            g["wasted"] = g["size"] * max(0, g["count"] - 1)
        d["dups"] = [g for g in d["dups"] if g["count"] > 1]
        HOME_ALLOWED.difference_update(gone)
    names = [os.path.basename(p) for p in paths]
    title = names[0] if len(names) == 1 else f"{len(names)} {'apps' if kind == 'app' else 'files'}"
    entry = HOOKS["log_action"]({"item_id": None, "op": "trash", "title": title, "path": None,
                                 "bytes": sum(sizes.get(p) or 0 for p in gone), "moved": moved, "ok": bool(moved),
                                 "errors": errors, "undone": False, "purged": False,
                                 "message": (f"Moved {len(moved)} item(s) to Trash" if moved else "Nothing moved")
                                 + (f"; {len(errors)} error(s)" if errors else "")})
    if errors and not moved:
        return 400, {"error": errors[0] + (" Apps installed for all users need to be dragged to the Trash in Finder."
                                           if kind == "app" else "")}
    return 200, {"ok": bool(moved), "moved": len(moved), "errors": errors, "entry": entry}


def reveal(path):
    if not allowed(path) and path not in {a["path"] for a in (APPS.data or {}).get("apps", [])}:
        return 400, {"error": "not in a scan"}
    subprocess.run(["/usr/bin/open", "-R", path], timeout=10)
    return 200, {"ok": True}


def open_file(path):
    if not allowed(path):
        return 400, {"error": "not in a scan"}
    subprocess.run(["/usr/bin/open", path], timeout=10)
    return 200, {"ok": True}


# ---------------------------------------------------------------- previews --
TEXT_EXT = {"txt", "md", "markdown", "csv", "tsv", "json", "log", "py", "js", "ts", "tsx", "jsx", "html", "css", "xml",
            "yml", "yaml", "toml", "ini", "sh", "zsh", "swift", "kt", "java", "go", "rs", "c", "h", "m", "rb", "php",
            "sql", "env", "conf", "cfg", "srt", "vtt", "rtf", "plist"}
IMG_EXT = {"png", "jpg", "jpeg", "gif", "webp", "bmp", "svg", "avif", "ico"}
MEDIA_EXT = {"mp4": "video", "mov": "video", "m4v": "video", "webm": "video", "mp3": "audio", "m4a": "audio",
             "wav": "audio", "aac": "audio", "flac": "audio", "ogg": "audio"}


def allowed(path):
    data = SI.FILES.get("data") or {}
    return path in HOME_ALLOWED or any(e["path"] == path for k in ("downloads", "desktop", "screenshots") for e in data.get(k, []))


def preview_info(path):
    if not allowed(path) or not os.path.isfile(path):
        return 400, {"error": "not in a scan"}
    ext = path.rsplit(".", 1)[-1].lower() if "." in os.path.basename(path) else ""
    st = os.stat(path)
    base = {"name": os.path.basename(path), "size": st.st_size, "modified": st.st_mtime}
    if ext in IMG_EXT:
        return 200, base | {"kind": "image", "raw": True}
    if ext == "pdf":
        return 200, base | {"kind": "pdf", "raw": True}
    if ext in MEDIA_EXT:
        return 200, base | {"kind": MEDIA_EXT[ext], "raw": True}
    if ext in TEXT_EXT or st.st_size < 200_000:
        with open(path, "rb") as fh:
            chunk = fh.read(200_000)
        if b"\0" not in chunk[:8000]:
            return 200, base | {"kind": "text", "text": chunk.decode("utf-8", "replace"), "truncated": st.st_size > 200_000}
    return 200, base | {"kind": "quicklook"}


_ql = {}


def quicklook_png(path):
    """Quick Look's own rendering of any file (Keynote, Word, HEIC, ...) as a PNG, 1200px."""
    if not allowed(path):
        return None
    if path in _ql:
        return _ql[path]
    png = None
    with tempfile.TemporaryDirectory() as td:
        try:
            subprocess.run(["/usr/bin/qlmanage", "-t", "-s", "1200", "-o", td, path], capture_output=True, timeout=30)
            outs = [f for f in os.listdir(td) if f.endswith(".png")]
            if outs:
                with open(os.path.join(td, outs[0]), "rb") as fh:
                    png = fh.read()
        except Exception:
            png = None
    _ql[path] = png
    if len(_ql) > 60:
        _ql.pop(next(iter(_ql)))
    return png


def raw_file(path):
    """(path, content type) for streaming, only for files a scan listed."""
    if not allowed(path) or not os.path.isfile(path):
        return None, None
    ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
    if ctype.startswith("text/html") or ctype == "image/svg+xml":
        ctype = "text/plain; charset=utf-8" if ctype.startswith("text/html") else ctype
    return path, ctype


# -------------------------------------------------------------- fan control --
FANCTL = os.path.join(BASE, "fanctl")
FAN_SOCK = os.path.join(os.path.realpath(os.environ.get("TMPDIR", "/tmp")), "cleanup-fan.sock")
_fan = {"pending": False, "error": None, "want": "auto", "keeper": None}
FAN_PCT = {"low": 0, "mid": 50, "max": 100}


def _fan_send(cmd, timeout=3):
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(FAN_SOCK)
        s.sendall((cmd + "\n").encode())
        data = s.recv(4096)
        s.close()
        return json.loads(data.decode() or "{}")
    except Exception:
        return None


def _keeper():
    """Ping the helper while the dashboard is open; it returns the fans to automatic when the pings stop."""
    while True:
        time.sleep(15)
        if time.time() - SI._state["seen"] > 120:
            return
        if _fan_send("ping") is None:
            return


def fan_status():
    st = _fan_send("ping", 1) if os.path.exists(FAN_SOCK) else None
    mode = "auto"
    if st and st.get("pct", -1) >= 0:
        mode = {0: "low", 50: "mid", 100: "max"}.get(st["pct"], "custom")
    return {"helper": st is not None, "mode": mode, "pending": _fan["pending"], "error": _fan["error"],
            "note": (st or {}).get("note") or None, "available": os.path.exists(FANCTL)}


def fan_set(mode):
    if mode not in ("auto", "low", "mid", "max"):
        return 400, {"error": "unknown mode"}
    _fan["error"] = None
    cmd = "auto" if mode == "auto" else f"set {FAN_PCT[mode]}"
    if _fan_send("ping", 1) is not None:
        st = _fan_send(cmd)
        if mode == "auto":
            _fan_send("quit")
        elif not _fan["keeper"] or not _fan["keeper"].is_alive():
            _fan["keeper"] = threading.Thread(target=_keeper, daemon=True)
            _fan["keeper"].start()
        return 200, fan_status() | {"ok": st is not None}
    if mode == "auto":
        return 200, fan_status() | {"ok": True}
    if _fan["pending"]:
        return 200, fan_status()
    if not os.path.exists(FANCTL):
        return 400, {"error": "the fan helper isn't built"}

    def start():
        _fan["pending"] = True
        try:
            script = ['on run argv',
                      'do shell script (quoted form of item 1 of argv) & " daemon " & (quoted form of item 2 of argv) & " " & item 3 of argv '
                      'with administrator privileges with prompt "Cleanup needs your password to control the fan speed. '
                      'It goes back to automatic when you choose Auto or close the dashboard."',
                      'end run']
            argv = ["osascript"] + sum((["-e", ln] for ln in script), []) + [FANCTL, FAN_SOCK, str(os.getuid())]
            r = subprocess.run(argv, capture_output=True, text=True, timeout=300)
            if r.returncode != 0:
                err = r.stderr.strip()
                _fan["error"] = "Cancelled" if "-128" in err or "cancel" in err.lower() else (err[:200] or "Couldn't start the fan helper")
                return
            for _ in range(20):
                if _fan_send("ping", 1) is not None:
                    break
                time.sleep(0.25)
            _fan_send(cmd)
            if not _fan["keeper"] or not _fan["keeper"].is_alive():
                _fan["keeper"] = threading.Thread(target=_keeper, daemon=True)
                _fan["keeper"].start()
        finally:
            _fan["pending"] = False
    threading.Thread(target=start, daemon=True).start()
    return 200, fan_status() | {"pending": True}


def fan_shutdown():
    if os.path.exists(FAN_SOCK):
        _fan_send("quit", 1)
