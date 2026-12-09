"""Live system information for the dashboard.

Everything here only reads, except files_trash(), which moves paths the latest
Files scan listed to the Trash, through the same Trash + Undo log as the rest
of the dashboard. Nothing is sent off this Mac.
"""
import calendar
import collections
import ctypes
import ctypes.util
import json
import os
import plistlib
import re
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

BASE = os.path.dirname(os.path.abspath(__file__))
HOME = os.path.expanduser("~")
SENSORS = os.path.join(BASE, "sensors")
HOOKS = {}  # filled by server.init_hooks(): trash_paths, log_action, path_problem, memory_stats, app_for_pid


def sh(argv, timeout=10):
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


def sysctl(name):
    return sh(["sysctl", "-n", name]).strip()


class Cache:
    """Tiny time-based cache: Cache(ttl)(fn) returns fn() at most once per ttl seconds."""
    def __init__(self, ttl):
        self.ttl, self.t, self.v, self.lock = ttl, 0, None, threading.Lock()

    def get(self, fn):
        with self.lock:
            if self.v is None or time.time() - self.t > self.ttl:
                try:
                    self.v = fn()
                except Exception as e:  # keep the page alive if one source breaks
                    self.v = {"error": str(e)}
                self.t = time.time()
            return self.v


# ------------------------------------------------------------------ host --
def _host():
    h = {}
    try:
        d = json.loads(sh(["system_profiler", "SPHardwareDataType", "-json"], 30))["SPHardwareDataType"][0]
        h = {"name": d.get("machine_name"), "model": d.get("machine_model"), "chip": d.get("chip_type"),
             "memory": d.get("physical_memory")}
    except Exception:
        pass
    h["os"] = sh(["sw_vers", "-productVersion"]).strip()
    h["build"] = sh(["sw_vers", "-buildVersion"]).strip()
    types = {}
    for blk in sh(["ioreg", "-rd1", "-c", "IOPlatformDevice", "-p", "IODeviceTree"]).split("+-o ")[1:]:
        m1, m2 = re.search(r'"logical-cpu-id" = (\d+)', blk), re.search(r'"cluster-type" = <"(\w)">', blk)
        if m1 and m2:
            types[int(m1.group(1))] = m2.group(1)
    n = int(sysctl("hw.ncpu") or 0)
    if len(types) != n:  # fallback: Apple Silicon numbers efficiency cores first
        e = int(sysctl("hw.perflevel1.logicalcpu") or 0)
        types = {i: ("E" if i < e else "P") for i in range(n)}
    h["core_types"] = [types.get(i, "?") for i in range(n)]
    return h


HOST = Cache(10 ** 9)


# --------------------------------------------------------------- sampler --
HIST = collections.deque(maxlen=300)  # ~10 minutes at one sample every 2 s
LIVE = {}
_state = {"seen": 0, "thread": None, "keys": None, "ticks": None, "net": None, "full": 0}
_slock = threading.Lock()


def touch():
    """Called on every page request; the sampler only runs while someone is looking."""
    _state["seen"] = time.time()
    with _slock:
        if not _state["thread"] or not _state["thread"].is_alive():
            _state["thread"] = threading.Thread(target=_sampler, daemon=True)
            _state["thread"].start()


TEMP_KEY = re.compile(r"^(Tp|Te|Tg|TH\d|TB\dT)")


def _read_sensors():
    if not os.access(SENSORS, os.X_OK):
        return {"hid": [], "smc": [], "fans": [], "cpu": []}
    full = _state["keys"] is None or time.time() - _state["full"] > 600
    argv = [SENSORS] if full else [SENSORS, "--fast", *_state["keys"]]
    try:
        d = json.loads(subprocess.run(argv, capture_output=True, text=True, timeout=10).stdout)
    except Exception:
        return {"hid": [], "smc": [], "fans": [], "cpu": []}
    if full:
        _state["keys"] = sorted({x["key"] for x in d.get("smc", []) if TEMP_KEY.match(x["key"])})
        _state["full"] = time.time()
    return d


def _temp_groups(d):
    g = {k: [] for k in ("cpu_p", "cpu_e", "gpu", "ssd", "battery")}
    for x in d.get("smc", []):
        k, c = x["key"], x["c"]
        if not 10 < c < 125:
            continue
        if k.startswith("Tp"):
            g["cpu_p"].append(c)
        elif k.startswith("Te"):
            g["cpu_e"].append(c)
        elif k.startswith("Tg"):
            g["gpu"].append(c)
        elif re.match(r"TH\d", k):
            g["ssd"].append(c)
        elif re.match(r"TB\dT", k):
            g["battery"].append(c)
    hid = d.get("hid", [])
    if not g["ssd"]:
        g["ssd"] = [x["c"] for x in hid if x["name"].startswith("NAND")]
    if not g["battery"]:
        g["battery"] = [x["c"] for x in hid if "battery" in x["name"]]
    soc = [x["c"] for x in hid if "tdie" in x["name"]]
    labels = {"cpu_p": "Performance cores", "cpu_e": "Efficiency cores", "gpu": "Graphics", "ssd": "SSD",
              "battery": "Battery"}
    out = [{"id": k, "label": labels[k], "avg": sum(v) / len(v), "max": max(v), "n": len(v)} for k, v in g.items() if v]
    if not g["cpu_p"] and soc:
        out.insert(0, {"id": "soc", "label": "Chip", "avg": sum(soc) / len(soc), "max": max(soc), "n": len(soc)})
    cpu_all = g["cpu_p"] + g["cpu_e"] or soc
    return out, (max(cpu_all) if cpu_all else None), (sum(cpu_all) / len(cpu_all) if cpu_all else None)


def _net_bytes():
    rx = tx = 0
    for ln in sh(["netstat", "-ibn"]).splitlines()[1:]:
        p = ln.split()
        if len(p) >= 10 and p[2].startswith("<Link#") and re.match(r"^(en|bridge)\d", p[0]):
            try:
                rx += int(p[6])
                tx += int(p[9])
            except ValueError:
                pass
    return rx, tx


def _gpu():
    m = re.search(r'"Device Utilization %"=(\d+)', sh(["ioreg", "-r", "-d", "1", "-w", "0", "-c", "IOAccelerator"]))
    return int(m.group(1)) if m else None


def _sample():
    now = time.time()
    d = _read_sensors()
    # cpu
    ticks, cores, total = d.get("cpu") or [], [], None
    prev = _state["ticks"]
    if prev and len(prev) == len(ticks):
        busy_all = all_all = 0
        for a, b in zip(prev, ticks):
            busy = (b[0] - a[0]) + (b[1] - a[1]) + (b[3] - a[3])
            tot = busy + (b[2] - a[2])
            cores.append(round(busy / tot * 100, 1) if tot > 0 and busy >= 0 else 0)
            busy_all += max(0, busy)
            all_all += max(0, tot)
        total = round(busy_all / all_all * 100, 1) if all_all else 0
    _state["ticks"] = ticks
    # network
    rx, tx = _net_bytes()
    rin = rout = None
    if _state["net"]:
        t0, rx0, tx0 = _state["net"]
        dt = max(0.5, now - t0)
        rin, rout = max(0, (rx - rx0) / dt), max(0, (tx - tx0) / dt)
    _state["net"] = (now, rx, tx)
    groups, hot, cpu_avg = _temp_groups(d)
    mem = HOOKS["memory_stats"]() if "memory_stats" in HOOKS else {}
    fans = [f for f in d.get("fans", []) if f.get("max", 0) > 0]
    s = {"t": now, "cpu": total, "cores": cores, "gpu": _gpu(), "temps": groups, "cpu_temp": hot,
         "cpu_temp_avg": cpu_avg, "fans": fans, "fan": fans[0]["rpm"] if fans else None,
         "net_in": rin, "net_out": rout,
         "mem": round(mem["used"] / mem["total"] * 100, 1) if mem.get("total") else None,
         "sensor_count": len(d.get("smc", [])) + len(d.get("hid", []))}
    LIVE.clear()
    LIVE.update(s)
    if total is not None:
        HIST.append({k: s[k] for k in ("t", "cpu", "gpu", "cpu_temp", "fan", "net_in", "net_out", "mem")})


def _sampler():
    while time.time() - _state["seen"] < 90:
        t0 = time.time()
        try:
            _sample()
        except Exception:
            pass
        time.sleep(max(0.3, 2 - (time.time() - t0)))
    _state["ticks"] = _state["net"] = None


# ----------------------------------------------------------- slow facts --
def _battery():
    try:
        d = plistlib.loads(subprocess.run(["ioreg", "-rn", "AppleSmartBattery", "-a"], capture_output=True,
                                          timeout=10).stdout)[0]
    except Exception:
        return None
    bd = d.get("BatteryData") or {}
    b = {"percent": d.get("CurrentCapacity"), "charging": bool(d.get("IsCharging")),
         "plugged": bool(d.get("ExternalConnected")), "full": bool(d.get("FullyCharged")),
         "cycles": d.get("CycleCount"), "design_mah": bd.get("DesignCapacity"),
         "full_mah": bd.get("FullChargeCapacity") or bd.get("AppleRawMaxCapacity")}
    tte, ttf = d.get("AvgTimeToEmpty"), d.get("AvgTimeToFull")
    b["minutes_left"] = tte if tte and tte < 65535 and not b["plugged"] else None
    b["minutes_to_full"] = ttf if ttf and ttf < 65535 and b["charging"] else None
    v, a = d.get("Voltage"), d.get("InstantAmperage") or d.get("Amperage")
    b["watts"] = round(abs(v * a) / 1e6, 1) if v and a else None
    ad = d.get("AdapterDetails") or {}
    b["adapter_watts"] = ad.get("Watts")
    try:
        p = json.loads(sh(["system_profiler", "SPPowerDataType", "-json"], 30))["SPPowerDataType"]
        info = next((x["sppower_battery_health_info"] for x in p if "sppower_battery_health_info" in x), {})
        b["health"] = info.get("sppower_battery_health")
        b["max_capacity"] = info.get("sppower_battery_health_maximum_capacity")
    except Exception:
        pass
    return b


BATTERY = Cache(20)


def _security():
    fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    tm = sh(["tmutil", "destinationinfo"])
    latest = sh(["tmutil", "latestbackup"]).strip()
    return {
        "filevault": "FileVault is On" in sh(["fdesetup", "status"]),
        "sip": "enabled" in sh(["csrutil", "status"]),
        "gatekeeper": "enabled" in sh(["spctl", "--status"]),
        "firewall": "enabled" in sh([fw, "--getglobalstate"]),
        "stealth": "stealth mode is on" in sh([fw, "--getstealthmode"]).lower(),
        "timemachine": "No destinations" not in tm and bool(tm.strip()),
        "last_backup": os.path.basename(latest) if latest.startswith("/") else None,
    }


SECURITY = Cache(600)

PM_RE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d [+-]\d{4}) (Sleep|Wake|DarkWake) *\t(.*)$")


def _pm_reason(kind, why):
    w = why.lower()
    if kind == "Sleep":
        if "maintenance" in w or "back to sleep" in w:
            return "maintenance"
        if "clamshell" in w:
            return "Lid closed"
        if "idle" in w:
            return "Idle"
        if "software sleep" in w:
            return "Apple menu or an app"
        if "power button" in w or "pwr" in w:
            return "Power button"
        if "low power" in w or "battery" in w:
            return "Low battery"
        return "Sleep"
    if " lid" in w or "lid " in w:
        return "Lid opened"
    if "power button" in w or "pwrbtn" in w:
        return "Power button"
    if "usb" in w:
        return "USB device"
    if "hid" in w or "keyboard" in w or "multi-touch" in w or "useractivity" in w:
        return "Keyboard or trackpad"
    if "rtc" in w or "maintenance" in w:
        return "Scheduled"
    return "Wake"


def _sleep_history():
    events = []
    for ln in sh(["pmset", "-g", "log"], 30).splitlines()[-6000:]:
        m = PM_RE.match(ln)
        if m:
            try:
                t = time.mktime(time.strptime(m.group(1)[:19], "%Y-%m-%d %H:%M:%S"))
            except ValueError:
                continue
            why = m.group(3).strip()
            events.append({"t": t, "kind": m.group(2), "why": _pm_reason(m.group(2), why), "raw": why[:160]})
    full = [e for e in events if e["kind"] == "Wake" or (e["kind"] == "Sleep" and e["why"] != "maintenance")]
    return {"events": full[-12:][::-1], "dark_wakes_24h": sum(1 for e in events if e["kind"] == "DarkWake"
                                                                 and e["t"] > time.time() - 86400)}


SLEEP = Cache(300)
AS_RE = re.compile(r"pid (\d+)\(([^)]*)\): \[[^\]]+\] (\d\d:\d\d:\d\d) (\w+) named: \"([^\"]*)\"")


def _assertions():
    out = []
    for m in AS_RE.finditer(sh(["pmset", "-g", "assertions"])):
        kind = m.group(4)
        if kind in ("UserIsActive",):
            continue
        out.append({"pid": int(m.group(1)), "name": m.group(2), "for": m.group(3), "type": kind,
                    "reason": m.group(5)[:120]})
    return out


ASSERT = Cache(10)


def system_payload():
    touch()
    bt = re.search(r"sec = (\d+)", sysctl("kern.boottime"))
    boot = int(bt.group(1)) if bt else None
    la = re.findall(r"[\d.]+", sysctl("vm.loadavg"))
    lvl = sh(["notifyutil", "-g", "com.apple.system.thermalpressurelevel"]).split()
    lvl = int(lvl[-1]) if lvl and lvl[-1].isdigit() else None
    return {"host": HOST.get(_host), "boot": boot, "now": time.time(), "load": [float(x) for x in la[:3]],
            "thermal": lvl, "live": dict(LIVE),
            "memory": HOOKS["memory_stats"]() if "memory_stats" in HOOKS else None, "history": list(HIST), "battery": BATTERY.get(_battery),
            "security": SECURITY.get(_security), "sleep": SLEEP.get(_sleep_history), "awake": ASSERT.get(_assertions)}


# --------------------------------------------------------------- network --
NS_RE = re.compile(r"^(tcp\S*|udp\S*)\s+\d+\s+\d+\s+(\S+)\s+(\S+)\s+(?:([A-Z_]+\d?)\s+)?(\d+)\s+(\d+)\s+\d+\s+\d+\s+(.+?):(\d+)\s+[0-9a-f]{5}\s")


def _split_addr(a):
    i = a.rfind(".")
    return (a[:i], a[i + 1:]) if i > 0 else (a, "")


def _scope(host):
    if host in ("*", "0.0.0.0", "::", "*.*"):
        return "all"
    if host.startswith("127.") or host in ("::1", "localhost") or host.startswith("fe80:"):
        return "local"
    if re.match(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fd|fc)", host):
        return "lan"
    return "internet"


def _interfaces():
    out, cur = [], None
    for ln in sh(["ifconfig"]).splitlines():
        m = re.match(r"^(\w+): flags=", ln)
        if m:
            cur = {"name": m.group(1), "ip": None, "active": False}
            out.append(cur)
        elif cur:
            m = re.match(r"\s+inet (\d+\.\d+\.\d+\.\d+)", ln)
            if m and not m.group(1).startswith("127."):
                cur["ip"] = cur["ip"] or m.group(1)
            if "status: active" in ln:
                cur["active"] = True
    rt = re.search(r"interface: (\S+)", sh(["route", "-n", "get", "default"]))
    primary = rt.group(1) if rt else None
    keep = [i for i in out if i["ip"] and (i["active"] or i["name"].startswith("utun") or i["name"] == primary)]
    for i in keep:
        i["kind"] = ("VPN" if i["name"].startswith(("utun", "ipsec", "ppp")) else
                     "Bridge" if i["name"].startswith("bridge") else "Network")
        i["primary"] = i["name"] == primary
    return keep


def _nettop():
    rows = []
    for ln in sh(["nettop", "-P", "-L", "1", "-n", "-x", "-J", "bytes_in,bytes_out"], 15).splitlines()[1:]:
        p = ln.strip().rstrip(",").split(",")
        if len(p) >= 3 and "." in p[0]:
            name, _, pid = p[0].rpartition(".")
            try:
                rows.append({"name": name, "pid": int(pid), "in": int(p[1]), "out": int(p[2])})
            except ValueError:
                pass
    return sorted(rows, key=lambda r: -(r["in"] + r["out"]))[:14]


NETTOP = Cache(8)


def network_payload():
    touch()
    listen, conns = {}, {}
    for proto in ("tcp", "udp"):
        for ln in sh(["netstat", "-anv", "-p", proto]).splitlines():
            m = NS_RE.match(ln)
            if not m:
                continue
            pr, local, remote, state, rx, tx, pname, pid = m.groups()
            lh, lp = _split_addr(local)
            pid = int(pid)
            if (pr.startswith("tcp") and state == "LISTEN") or (pr.startswith("udp") and remote == "*.*"):
                if not lp.isdigit():
                    continue
                key = (pid, pr[:3], int(lp))
                cur = listen.get(key)
                sc = _scope(lh)
                if not cur or (sc == "all" and cur["scope"] != "all"):
                    listen[key] = {"pid": pid, "name": pname.strip(), "proto": pr[:3].upper(), "port": int(lp),
                                   "addr": lh, "scope": sc}
            elif pr.startswith("tcp") and state == "ESTABLISHED":
                rh, rp = _split_addr(remote)
                c = conns.setdefault(pid, {"pid": pid, "name": pname.strip(), "count": 0, "rx": 0, "tx": 0,
                                           "remotes": {}})
                c["count"] += 1
                c["rx"] += int(rx)
                c["tx"] += int(tx)
                c["remotes"][f"{rh}:{rp}"] = _scope(rh)
    app_for = HOOKS.get("app_for_pid", lambda pids: {})
    pids = {k[0] for k in listen} | set(conns)
    meta = app_for(pids)
    lst = sorted(listen.values(), key=lambda r: (r["proto"] != "TCP", r["port"]))
    for r in lst:
        r.update(meta.get(r["pid"], {}))
    cl = []
    for c in sorted(conns.values(), key=lambda c: -c["count"]):
        rem = c.pop("remotes")
        c["remotes"] = list(rem.items())[:8]
        c["internet"] = sum(1 for v in rem.values() if v == "internet")
        c.update(meta.get(c["pid"], {}))
        cl.append(c)
    usage = NETTOP.get(_nettop)
    if isinstance(usage, list):
        um = app_for({u["pid"] for u in usage})
        for u in usage:
            u.update(um.get(u["pid"], {}))
    return {"listening": lst, "connections": cl, "usage": usage if isinstance(usage, list) else [],
            "interfaces": _interfaces(), "rate": {"in": LIVE.get("net_in"), "out": LIVE.get("net_out")},
            "history": [{"t": h["t"], "in": h["net_in"], "out": h["net_out"]} for h in HIST],
            "firewall": SECURITY.get(_security).get("firewall") if isinstance(SECURITY.get(_security), dict) else None,
            "at": time.time()}


# ----------------------------------------------------------------- files --
_libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
_libc.getxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32,
                           ctypes.c_int]
_libc.getxattr.restype = ctypes.c_ssize_t


def getxattr(path, name):
    p, n = path.encode(), name.encode()
    size = _libc.getxattr(p, n, None, 0, 0, 1)  # XATTR_NOFOLLOW
    if size <= 0:
        return None
    buf = ctypes.create_string_buffer(size)
    r = _libc.getxattr(p, n, buf, size, 0, 1)
    return buf.raw[:r] if r > 0 else None


KINDS = [
    ("Installers", {"dmg", "pkg", "mpkg", "iso", "xip"}),
    ("Archives", {"zip", "tar", "gz", "tgz", "rar", "7z", "xz", "bz2", "zst"}),
    ("Images", {"png", "jpg", "jpeg", "heic", "gif", "webp", "svg", "psd", "tif", "tiff", "bmp", "fig", "sketch", "avif"}),
    ("Videos", {"mov", "mp4", "mkv", "avi", "webm", "m4v"}),
    ("Audio", {"mp3", "wav", "m4a", "aac", "flac", "ogg"}),
    ("Documents", {"pdf", "doc", "docx", "pages", "txt", "rtf", "md", "key", "ppt", "pptx", "odt", "epub"}),
    ("Spreadsheets", {"xls", "xlsx", "csv", "tsv", "numbers"}),
    ("Code & data", {"json", "js", "ts", "py", "sql", "yaml", "yml", "xml", "html", "css", "sh", "ipynb", "log",
                     "har", "jar", "apk", "aab", "ipa", "proto", "env", "pem", "p12", "mobileprovision"}),
]


def kind_of(name, is_dir):
    if name.endswith(".app"):
        return "Apps"
    if is_dir:
        return "Folders"
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if name.lower().endswith((".tar.gz", ".tar.xz")):
        ext = "tar"
    return next((k for k, exts in KINDS if ext in exts), "Other")


def _du(p):
    try:
        r = subprocess.run(["du", "-skx", p], capture_output=True, text=True, timeout=120)
        return int(r.stdout.split()[0]) * 1024
    except Exception:
        return None


def _mdls(paths):
    """kMDItemLastUsedDate and kMDItemDateAdded for many files with few process launches."""
    out = {}
    for i in range(0, len(paths), 120):
        batch = paths[i:i + 120]
        raw = sh(["mdls", "-attr", "kMDItemLastUsedDate", "-attr", "kMDItemDateAdded", "-raw", "-nullMarker",
                  "NULL", *batch], 60)
        vals = raw.split("\0")
        if len(vals) < 2 * len(batch):
            continue
        for j, p in enumerate(batch):
            pair = []
            for v in vals[2 * j:2 * j + 2]:
                try:
                    pair.append(calendar.timegm(time.strptime(v.strip()[:19], "%Y-%m-%d %H:%M:%S")))
                except ValueError:
                    pair.append(None)
            out[p] = pair
    return out


def _entry(path, area):
    try:
        st = os.lstat(path)
    except OSError:
        return None
    name = os.path.basename(path)
    is_dir = os.path.isdir(path) and not os.path.islink(path)
    e = {"name": name, "path": path, "area": area, "dir": is_dir, "kind": kind_of(name, is_dir),
         "size": None if is_dir else st.st_size, "created": st.st_birthtime, "modified": st.st_mtime,
         "hidden": name.startswith(".")}
    q = getxattr(path, "com.apple.quarantine")
    if q:
        parts = q.decode("utf-8", "replace").split(";")
        if len(parts) >= 3:
            try:
                e["downloaded"] = int(parts[1], 16)
            except ValueError:
                pass
            e["via"] = parts[2] or None
    wf = getxattr(path, "com.apple.metadata:kMDItemWhereFroms")
    if wf:
        try:
            urls = plistlib.loads(wf)
            host = urlparse(urls[0]).hostname if urls else None
            e["source"] = host.removeprefix("www.") if host else None
        except Exception:
            pass
    # Desktop folders are often projects: show them, but only files there can be trashed from here.
    e["can_trash"] = area in ("downloads", "screenshots") or not is_dir
    return e


FILES = {"running": False, "at": None, "data": None, "allowed": set()}
_flock = threading.Lock()
SHOT_Q = ('kMDItemIsScreenCapture == 1 || kMDItemFSName == "Screenshot*"cd || '
          'kMDItemFSName == "Screen Recording*"cd || kMDItemFSName == "Screen Shot*"cd')


def _files_job():
    try:
        areas = {"downloads": os.path.join(HOME, "Downloads"), "desktop": os.path.join(HOME, "Desktop")}
        entries, blocked = [], []
        for area, root in areas.items():
            try:
                kids = [os.path.join(root, k) for k in os.listdir(root) if k not in (".DS_Store", ".localized")]
            except PermissionError:  # macOS privacy (TCC) refused this folder to the app that started the server
                kids = []
                blocked.append(area)
            except OSError:
                kids = []
            entries += [e for e in (_entry(k, area) for k in kids) if e]
        media = (".png", ".jpg", ".jpeg", ".heic", ".tiff", ".tif", ".gif", ".mov", ".mp4")
        shots = [p for p in sh(["mdfind", "-onlyin", HOME, SHOT_Q], 60).splitlines()
                 if p and p.lower().endswith(media) and "/Library/" not in p and "/.Trash/" not in p
                 and "/node_modules/" not in p and os.path.isfile(p)][:3000]
        shot_entries = [e for e in (_entry(p, "screenshots") for p in shots) if e]
        for e in shot_entries:
            e["folder"] = os.path.dirname(e["path"]).replace(HOME, "~", 1)
        dirs = [e for e in entries if e["dir"]]
        with ThreadPoolExecutor(3) as ex:
            for e, b in zip(dirs, ex.map(lambda e: _du(e["path"]), dirs)):
                e["size"] = b
        md = _mdls([e["path"] for e in entries + shot_entries])
        for e in entries + shot_entries:
            used, added = md.get(e["path"], [None, None])
            e["last_used"], e["added"] = used, added
        loc = sh(["defaults", "read", "com.apple.screencapture", "location"]).strip() or "~/Desktop"
        data = {"downloads": [e for e in entries if e["area"] == "downloads"],
                "desktop": [e for e in entries if e["area"] == "desktop"],
                "screenshots": shot_entries,
                "screenshot_location": loc.replace(HOME, "~", 1),
                "blocked": blocked}
        allowed = {e["path"] for k in ("downloads", "desktop", "screenshots") for e in data[k] if e["can_trash"]}
        with _flock:
            FILES.update(data=data, at=time.time(), allowed=allowed)
    finally:
        FILES["running"] = False


def start_files_scan():
    with _flock:
        if FILES["running"]:
            return False
        FILES["running"] = True
    threading.Thread(target=_files_job, daemon=True).start()
    return True


def files_payload():
    if FILES["data"] is None and not FILES["running"]:
        start_files_scan()
    elif FILES["at"] and time.time() - FILES["at"] > 300 and not FILES["running"]:
        start_files_scan()
    return {"running": FILES["running"], "at": FILES["at"], "data": FILES["data"]}


def files_trash(paths):
    paths = [p for p in dict.fromkeys(paths or []) if isinstance(p, str)]
    if not paths:
        return 400, {"error": "no files"}
    bad = [p for p in paths if p not in FILES["allowed"]]
    if bad:
        return 400, {"error": f"refused: {bad[0]} was not in the latest Files scan"}
    for p in paths:
        prob = HOOKS["path_problem"](p)
        if prob:
            return 400, {"error": f"refused: {p} — {prob}"}
    moved, errors = HOOKS["trash_paths"](paths)
    gone = {src for src, _dst in moved}
    with _flock:
        data = FILES["data"] or {}
        total = sum((e.get("size") or 0) for k in ("downloads", "desktop", "screenshots") for e in data.get(k, [])
                    if e["path"] in gone)
        for k in ("downloads", "desktop", "screenshots"):
            data[k] = [e for e in data.get(k, []) if e["path"] not in gone]
        FILES["allowed"] -= gone
    area = "Downloads" if all(p.startswith(os.path.join(HOME, "Downloads")) for p in paths) else \
        "Desktop" if all(p.startswith(os.path.join(HOME, "Desktop")) for p in paths) else "your files"
    title = os.path.basename(paths[0]) if len(paths) == 1 else f"{len(paths)} files from {area}"
    entry = HOOKS["log_action"]({"item_id": None, "op": "trash", "title": title, "path": None,
                                 "bytes": total, "moved": moved, "ok": bool(moved), "errors": errors,
                                 "undone": False, "purged": False,
                                 "message": (f"Moved {len(moved)} item(s) to Trash" if moved else "Nothing moved")
                                 + (f"; {len(errors)} error(s)" if errors else "")})
    return 200, {"ok": bool(moved), "moved": len(moved), "entry": entry}


def files_reveal(path):
    if path not in {e["path"] for k in ("downloads", "desktop", "screenshots")
                    for e in (FILES["data"] or {}).get(k, [])}:
        return 400, {"error": "not in the latest Files scan"}
    subprocess.run(["/usr/bin/open", "-R", path], timeout=10)
    return 200, {"ok": True}


_thumbs = collections.OrderedDict()
THUMB_EXT = {"png", "jpg", "jpeg", "heic", "gif", "webp", "tif", "tiff", "bmp"}


def thumb(path):
    """Small JPEG preview for an image the Files scan listed (sips, cached in memory)."""
    data = FILES["data"] or {}
    if path not in {e["path"] for k in ("downloads", "desktop", "screenshots") for e in data.get(k, [])}:
        return None
    if path.rsplit(".", 1)[-1].lower() not in THUMB_EXT:
        return None
    if path in _thumbs:
        return _thumbs[path]
    import tempfile
    img = None
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "t.jpg")
        try:
            subprocess.run(["/usr/bin/sips", "-s", "format", "jpeg", "-s", "formatOptions", "70", "-Z", "320", path,
                            "--out", out], capture_output=True, timeout=20)
            if os.path.isfile(out):
                with open(out, "rb") as fh:
                    img = fh.read()
        except Exception:
            img = None
    _thumbs[path] = img
    while len(_thumbs) > 600:
        _thumbs.popitem(last=False)
    return img
