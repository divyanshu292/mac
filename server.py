#!/usr/bin/env python3
"""Mac Cleanup dashboard — local server.

Listens on 127.0.0.1 only. Every file action is limited to paths that the scan
agents listed in findings/*.json, and files go to the macOS Trash (with Undo),
never straight to deletion. Processes can be quit only if they belong to the
current user and are not system, Claude, or this server's own ancestors.

"Refresh" re-measures every listed path and disk-breakdown folder live (du),
so the page reflects what is on disk now, not what the scan saw.
"""
import glob
import json
import os
import pwd
import re
import secrets
import signal
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import system_info as SI
import extras as X
import brew as B

BASE = os.path.dirname(os.path.abspath(__file__))
FINDINGS = os.path.join(BASE, "findings")
ACTIONS_PATH = os.path.join(BASE, "actions.json")
MEASURE_PATH = os.path.join(BASE, "measurements.json")
PORT = int(os.environ.get("PORT", "8765"))
HOME = os.path.expanduser("~")
UID = os.getuid()
USER = pwd.getpwuid(UID).pw_name
TOKEN = secrets.token_urlsafe(24)
DATA_VOL = "/System/Volumes/Data" if os.path.isdir("/System/Volumes/Data") else "/"
TRASH = os.path.join(HOME, ".Trash")
EXPECTED_AGENTS = ["processes", "app_caches", "dev", "temp_junk", "disk_overview"]
EMPTY_ENOUGH = 5_000_000  # an emptied cache folder under 5 MB counts as clean

_node_bins = sorted(glob.glob(os.path.join(HOME, ".nvm/versions/node/*/bin")))
ENV = dict(os.environ)
ENV["PATH"] = ":".join(
    ["/opt/homebrew/bin", "/usr/local/bin", os.path.join(HOME, ".local/bin")]
    + _node_bins[-1:]
    + glob.glob("/Library/Frameworks/Python.framework/Versions/*/bin")[-1:]
    + ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
)

# ---------------------------------------------------------------- commands --
COMMANDS = {
    "brew-cleanup": (["brew", "cleanup", "--prune=all"], "Removes old Homebrew versions and its download cache."),
    "npm-cache-clean": (["npm", "cache", "clean", "--force"], "Clears npm's download cache (~/.npm/_cacache). npm re-downloads as needed."),
    "yarn-cache-clean": (["yarn", "cache", "clean"], "Clears Yarn's global cache."),
    "pnpm-store-prune": (["pnpm", "store", "prune"], "Removes packages no project references from the pnpm store."),
    "pip-cache-purge": (["pip3", "cache", "purge"], "Clears pip's wheel/download cache."),
    "uv-cache-clean": (["uv", "cache", "clean"], "Clears uv's package cache."),
    "pod-cache-clean": (["pod", "cache", "clean", "--all"], "Clears the CocoaPods download cache."),
    "docker-builder-prune": (["docker", "builder", "prune", "-af"], "Deletes all Docker build cache."),
    "docker-image-prune": (["docker", "image", "prune", "-af"], "Deletes every Docker image not used by a container (they re-pull on demand)."),
    "docker-container-prune": (["docker", "container", "prune", "-f"], "Deletes stopped Docker containers."),
    "simctl-delete-unavailable": (["xcrun", "simctl", "delete", "unavailable"], "Deletes iOS simulators whose runtime is no longer installed."),
    "gradle-stop-daemons": (["pkill", "-u", USER, "-f", "GradleDaemon"], "Stops idle Gradle daemons (they restart on the next build)."),
    "empty-trash": (["osascript", "-e", 'tell application "Finder" to empty trash'], "Permanently deletes everything in the Trash via Finder. Cannot be undone."),
}
PERMANENT_COMMANDS = set(COMMANDS) - {"gradle-stop-daemons"}

SETTINGS_PANES = {  # the only System Settings panes the page may open
    "fda": "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles",
    "files": "x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders",
    "timemachine": "x-apple.systempreferences:com.apple.Time-Machine-Settings.extension",
    "firewall": "x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall",
    "loginitems": "x-apple.systempreferences:com.apple.LoginItems-Settings.extension",
    "battery": "x-apple.systempreferences:com.apple.Battery-Settings.extension",
    "softwareupdate": "x-apple.systempreferences:com.apple.Software-Update-Settings.extension",
}
OPEN_URLS = {"appstore": "macappstore://showUpdatesPage"}  # the only other URLs the page may open

# ------------------------------------------------------------ path guards --
TMPDIR = os.path.realpath(os.environ.get("TMPDIR", "/tmp")).rstrip("/")
DENY_EXACT = {os.path.normpath(p) for p in [
    "/", "/Applications", "/Users", "/Library", "/System", "/private", "/private/var", "/private/tmp",
    "/tmp", "/var", "/opt", "/opt/homebrew", "/usr", "/usr/local", "/private/var/folders", TMPDIR,
    HOME, f"{HOME}/Library", f"{HOME}/Library/Application Support", f"{HOME}/Library/Caches",
    f"{HOME}/Library/Containers", f"{HOME}/Library/Group Containers", f"{HOME}/Library/Developer",
    f"{HOME}/Library/Logs", f"{HOME}/Library/Preferences", f"{HOME}/Desktop", f"{HOME}/Documents",
    f"{HOME}/Downloads", f"{HOME}/Pictures", f"{HOME}/Movies", f"{HOME}/Music", f"{HOME}/Applications",
]}
DENY_PREFIX = [os.path.normpath(p) for p in [
    "/System", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/libexec", "/bin", "/sbin", "/Library/Apple",
    f"{HOME}/Library/Application Support/Claude", f"{HOME}/.claude", "/private/tmp/claude-501",
    "/tmp/claude-501", BASE, f"{HOME}/.ssh", f"{HOME}/.aws", f"{HOME}/.kube", f"{HOME}/.gnupg",
    f"{HOME}/Library/Keychains", TRASH,
]]


def path_problem(p):
    if not p or not os.path.isabs(p):
        return "not an absolute path"
    for cand in {os.path.normpath(p), os.path.realpath(p)}:
        if cand in DENY_EXACT:
            return "protected folder"
        for pre in DENY_PREFIX:
            if cand == pre or cand.startswith(pre + "/"):
                return "protected location"
        if cand.count("/") < 2:
            return "too close to the disk root"
    if not os.path.lexists(p):
        return "no longer exists"
    return None


# ---------------------------------------------------------------- findings --
_find_lock = threading.Lock()
_find_cache = {"sig": None, "data": None}


def load_findings():
    files = sorted(glob.glob(os.path.join(FINDINGS, "*.json")))
    sig = tuple((f, os.path.getmtime(f)) for f in files)
    with _find_lock:
        if sig == _find_cache["sig"]:
            return _find_cache["data"]
        agents, items, ids, paths = {}, [], set(), {}
        for f in files:
            name = os.path.splitext(os.path.basename(f))[0]
            try:
                with open(f) as fh:
                    d = json.load(fh)
            except Exception as e:
                agents[name] = {"error": f"could not read yet: {e}"}
                continue
            name = d.get("agent") or name
            raw = d.get("items") or []
            agents[name] = {"scanned_at": d.get("scanned_at"), "summary": d.get("summary") or {},
                            "notes": d.get("notes") or [], "count": len(raw)}
            for n, it in enumerate(raw):
                if not isinstance(it, dict):
                    continue
                it = dict(it)
                it["agent"] = name
                iid = str(it.get("id") or f"{name}-{n}")
                if iid in ids:
                    iid = f"{name}:{iid}:{n}"
                it["id"] = iid
                ids.add(iid)
                p = it.get("path")
                if isinstance(p, str) and p:
                    p = os.path.normpath(os.path.expanduser(p))
                    it["path"] = p
                    if it.get("category") != "process":
                        if p in paths:
                            it["duplicate_of"] = paths[p]
                        else:
                            paths[p] = iid
                else:
                    it["path"] = None
                items.append(it)
        for it in items:
            p = it.get("path")
            if not p or it.get("category") in ("process", "startup") or it.get("duplicate_of"):
                continue
            parent = os.path.dirname(p)
            while parent and parent != "/":
                if parent in paths and paths[parent] != it["id"]:
                    it["nested_in"] = paths[parent]
                    break
                parent = os.path.dirname(parent)
        data = {"agents": agents, "items": items, "by_id": {i["id"]: i for i in items}}
        _find_cache.update(sig=sig, data=data)
        return data


# ------------------------------------------------------------ measurement --
_meas_lock = threading.Lock()


def _load_json(path, default):
    try:
        with open(path) as fh:
            return json.load(fh)
    except Exception:
        return default


MEASURE = _load_json(MEASURE_PATH, {})  # path -> {"bytes": int, "exists": bool, "at": epoch, "partial": bool}
REFRESH = {"running": False, "done": 0, "total": 0, "phase": "", "started": None, "finished": None, "summary": None}


def _save_measure():
    with _meas_lock:
        tmp = MEASURE_PATH + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(MEASURE, fh)
        os.replace(tmp, MEASURE_PATH)


def measure_path(p, timeout=240):
    """Size on disk via du -skx. Records exists=False when the path is gone."""
    rec = {"at": time.time()}
    if not os.path.lexists(p):
        rec.update(bytes=0, exists=False)
    else:
        try:
            r = subprocess.run(["/usr/bin/du", "-skx", p], capture_output=True, text=True, timeout=timeout)
            kb = int(r.stdout.split()[0]) if r.stdout.strip() else None
            rec.update(bytes=None if kb is None else kb * 1024, exists=True, partial=r.returncode != 0)
        except subprocess.TimeoutExpired:
            rec.update(bytes=None, exists=True, timeout=True)
        except Exception as e:
            rec.update(bytes=None, exists=True, error=str(e))
    if rec.get("bytes") is None and p in MEASURE and MEASURE[p].get("bytes") is not None:
        return MEASURE[p]  # keep the last good number rather than blanking it
    with _meas_lock:
        MEASURE[p] = rec
    return rec


def breakdown_paths():
    s = (load_findings()["agents"].get("disk_overview") or {}).get("summary") or {}
    rows = (s.get("breakdown") or []) + (s.get("home_breakdown") or []) + (s.get("library_breakdown") or [])
    return [r["path"] for r in rows if isinstance(r, dict) and r.get("path")]


def refresh_job():
    if REFRESH["running"]:
        return
    d = load_findings()
    item_paths = list(dict.fromkeys(i["path"] for i in d["items"] if i.get("path") and i.get("category") != "process"))
    # Big folders last so the item list updates quickly.
    bd = [p for p in dict.fromkeys(breakdown_paths()) if p not in item_paths]
    bd.sort(key=lambda p: (p in (HOME, f"{HOME}/Library", "/Library", "/private"), p.count("/") * -1))
    before = {p: (MEASURE.get(p) or {}).get("exists", True) for p in item_paths}
    REFRESH.update(running=True, done=0, total=len(item_paths) + len(bd), phase="Re-measuring cleanup items",
                   started=time.time(), finished=None, summary=None)
    free_before = disk_stats()["free"]

    tick = threading.Lock()

    def one(p, timeout):
        measure_path(p, timeout)
        with tick:
            REFRESH["done"] += 1

    def run(paths, timeout, phase):
        REFRESH["phase"] = phase
        with ThreadPoolExecutor(max_workers=3) as ex:
            list(ex.map(lambda p: one(p, timeout), paths))
        _save_measure()

    try:
        run(item_paths, 240, "Re-measuring cleanup items")
        newly_gone = sum(1 for p in item_paths if before.get(p) and not MEASURE.get(p, {}).get("exists", True))
        REFRESH["summary"] = {"items": len(item_paths), "newly_gone": newly_gone}
        run(bd, 900, "Re-measuring disk breakdown")
    finally:
        REFRESH.update(running=False, finished=time.time(), phase="")
        REFRESH["summary"] = (REFRESH["summary"] or {}) | {"free_delta": disk_stats()["free"] - free_before}


def start_refresh():
    if REFRESH["running"]:
        return False
    threading.Thread(target=refresh_job, daemon=True).start()
    return True


# ----------------------------------------------------------------- actions --
_act_lock = threading.Lock()
ACTIONS = _load_json(ACTIONS_PATH, [])


def _save_actions():
    tmp = ACTIONS_PATH + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(ACTIONS, fh, indent=1)
    os.replace(tmp, ACTIONS_PATH)


def log_action(entry):
    with _act_lock:
        entry.setdefault("log_id", f"a{int(time.time() * 1000)}{secrets.token_hex(2)}")
        entry.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%S"))
        entry.setdefault("epoch", time.time())
        ACTIONS.append(entry)
        _save_actions()
        return entry


def _epoch(a):
    if a.get("epoch"):
        return a["epoch"]
    try:
        return time.mktime(time.strptime(a["ts"], "%Y-%m-%dT%H:%M:%S"))
    except Exception:
        return 0


def sync_trash():
    """If the Trash was emptied (by Finder or anyone), mark those moves as gone for good."""
    changed = False
    with _act_lock:
        for a in ACTIONS:
            if a.get("moved") and not a.get("undone") and not a.get("purged"):
                if not any(os.path.lexists(dst) for _src, dst in a["moved"]):
                    a["purged"] = True
                    a["purged_by"] = "Trash emptied"
                    changed = True
        if changed:
            _save_actions()


MOVED_RE = re.compile(r'^# Moved "(.+)" to "(.+)"$', re.M)


def trash_paths(paths):
    moved, errors = [], []
    for i in range(0, len(paths), 200):
        batch = paths[i:i + 200]
        try:
            r = subprocess.run(["/usr/bin/trash", "-v", *batch], capture_output=True, text=True, timeout=900)
        except subprocess.TimeoutExpired:
            errors.append("timed out moving files to Trash")
            continue
        moved += MOVED_RE.findall(r.stdout)
        if r.stderr.strip():
            errors += [ln for ln in r.stderr.strip().splitlines() if ln.strip()][:20]
    return moved, errors


def latest_status():
    st = {}
    for a in ACTIONS:
        if a.get("item_id") and a.get("ok") and not a.get("undone") and a.get("op") in ("trash", "empty_dir", "command"):
            st[a["item_id"]] = a
    return st


def do_item_action(item_id, confirm_permanent=False):
    it = load_findings()["by_id"].get(item_id)
    if not it:
        return 404, {"error": "unknown item — only items from the scan can be acted on"}
    action, title = it.get("action"), it.get("title") or item_id
    if action in ("trash", "empty_dir"):
        p = it.get("path")
        prob = path_problem(p)
        if prob:
            return 400, {"error": f"refused: {p} — {prob}"}
        if action == "trash":
            moved, errors = trash_paths([p])
        else:
            if not os.path.isdir(p) or os.path.islink(p):
                return 400, {"error": "not a folder"}
            try:
                kids = [os.path.join(p, k) for k in os.listdir(p)]
            except OSError as e:
                return 400, {"error": f"cannot list folder: {e.strerror}"}
            if not kids:
                measure_path(p)
                return 200, {"ok": True, "message": "Folder is already empty.", "entry": None}
            moved, errors = trash_paths(kids)
        ok = bool(moved)
        size_now = (MEASURE.get(p) or {}).get("bytes")
        entry = log_action({"item_id": item_id, "op": action, "title": title, "path": p,
                            "bytes": size_now if size_now is not None else it.get("size_bytes"),
                            "moved": moved, "ok": ok, "errors": errors, "undone": False, "purged": False,
                            "message": (f"Moved {len(moved)} item(s) to Trash" if ok else "Nothing moved")
                            + (f"; {len(errors)} error(s)" if errors else "")})
        threading.Thread(target=lambda: (measure_path(p), _save_measure()), daemon=True).start()
        return 200, {"ok": ok, "entry": entry}
    if action == "command":
        cid = it.get("command_id")
        if cid not in COMMANDS:
            return 400, {"error": f"command '{cid}' is not on the allowlist"}
        code, res = run_command(cid, item_id=item_id, title=title, bytes_=it.get("size_bytes"),
                                confirm_permanent=confirm_permanent)
        if it.get("path"):
            measure_path(it["path"])
            _save_measure()
        return code, res
    return 400, {"error": f"this item has no file action ({action})"}


def run_command(cid, item_id=None, title=None, bytes_=None, confirm_permanent=False):
    argv, _desc = COMMANDS[cid]
    if cid in PERMANENT_COMMANDS and not confirm_permanent:
        return 400, {"error": "permanent action needs confirm_permanent"}
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=900, env=ENV, cwd=HOME)
        out = (r.stdout + ("\n" + r.stderr if r.stderr else "")).strip()
        ok = r.returncode == 0 or (cid == "gradle-stop-daemons" and r.returncode == 1)
        msg = f"exit {r.returncode}"
    except FileNotFoundError:
        out, ok, msg = f"{argv[0]} is not installed", False, "not installed"
    except subprocess.TimeoutExpired:
        out, ok, msg = "timed out after 15 minutes", False, "timeout"
    entry = log_action({"item_id": item_id, "op": "command", "command_id": cid, "title": title or cid,
                        "command": " ".join(argv), "bytes": bytes_, "ok": ok, "message": msg,
                        "output": out[-6000:], "undone": False})
    if cid == "empty-trash" and ok:
        sync_trash()
    return 200, {"ok": ok, "entry": entry}


def undo(log_id):
    with _act_lock:
        a = next((x for x in ACTIONS if x.get("log_id") == log_id), None)
    if not a or not a.get("moved") or a.get("undone") or a.get("purged"):
        return 400, {"error": "nothing to undo (the Trash may have been emptied)"}
    restored, errors = 0, []
    for src, dst in a["moved"]:
        if os.path.lexists(src):
            errors.append(f"{src} exists again; left the Trash copy alone")
            continue
        try:
            os.makedirs(os.path.dirname(src), exist_ok=True)
            os.rename(dst, src)
            restored += 1
        except OSError as e:
            errors.append(f"{dst}: {e.strerror}")
    with _act_lock:
        a["undone"] = restored > 0 and not errors
        a["undo_note"] = f"restored {restored}" + (f", {len(errors)} problem(s)" if errors else "")
        _save_actions()
    if a.get("path"):
        measure_path(a["path"])
        _save_measure()
    return 200, {"ok": restored > 0, "restored": restored, "errors": errors}


def purge_session_trash():
    deleted, errors = 0, []
    with _act_lock:
        todo = [a for a in ACTIONS if a.get("moved") and not a.get("undone") and not a.get("purged")]
    for a in todo:
        for _src, dst in a["moved"]:
            if not dst.startswith(TRASH + "/"):
                errors.append(f"skipped {dst}: not in Trash")
                continue
            if not os.path.lexists(dst):
                continue
            r = subprocess.run(["/bin/rm", "-rf", "--", dst], capture_output=True, text=True, timeout=1800)
            if r.returncode == 0:
                deleted += 1
            else:
                errors.append(r.stderr.strip()[:300])
        with _act_lock:
            a["purged"] = True
            a["purged_by"] = "deleted from dashboard"
    with _act_lock:
        _save_actions()
    log_action({"op": "purge", "title": "Deleted this dashboard's items from Trash", "ok": not errors,
                "message": f"permanently deleted {deleted} item(s)" + (f"; {len(errors)} error(s)" if errors else ""),
                "errors": errors[:20]})
    return 200, {"ok": True, "deleted": deleted, "errors": errors[:20]}


# --------------------------------------------------------------- processes --
SECRET_PATTERNS = [
    (re.compile(r"(?i)(--?[\w-]*(?:token|secret|password|passwd|apikey|api-key|api_key|auth|credential)[\w-]*[= ])(\S+)"), r"\1***"),
    (re.compile(r"(?i)\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|API_KEY|APIKEY|ACCESS_KEY)[A-Z0-9_]*=)(\S+)"), r"\1***"),
    (re.compile(r"(://[^/\s:@]+:)[^@\s/]+@"), r"\1***@"),
    (re.compile(r"\b[A-Za-z0-9+/_-]{40,}={0,2}\b"), "***"),
]
SYSTEM_NAMES = {"kernel_task", "launchd", "WindowServer", "loginwindow", "Finder", "Dock", "SystemUIServer",
                "ControlCenter", "NotificationCenter", "Spotlight", "coreaudiod", "mds", "mds_stores",
                "cfprefsd", "distnoted", "UserEventAgent", "talagent", "universalaccessd", "TextInputMenuAgent"}
SYSTEM_PREFIXES = ("/System/", "/usr/libexec/", "/usr/sbin/", "/sbin/", "/usr/bin/", "/Library/Apple/")


def redact(s):
    for rx, rep in SECRET_PATTERNS:
        s = rx.sub(rep, s)
    return s


_ports_cache = {"t": 0, "map": {}}


def listening_ports():
    if time.time() - _ports_cache["t"] < 15:
        return _ports_cache["map"]
    m = {}
    try:
        r = subprocess.run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fpn"], capture_output=True, text=True, timeout=15)
        pid = None
        for ln in r.stdout.splitlines():
            if ln.startswith("p"):
                pid = int(ln[1:])
            elif ln.startswith("n") and pid:
                port = ln.rsplit(":", 1)[-1]
                if port.isdigit():
                    m.setdefault(pid, set()).add(int(port))
    except Exception:
        pass
    _ports_cache.update(t=time.time(), map={k: sorted(v) for k, v in m.items()})
    return _ports_cache["map"]


def proc_table():
    r = subprocess.run(["ps", "-axww", "-o", "pid=,ppid=,uid=,%cpu=,%mem=,rss=,etime=,state=,user=,args="],
                       capture_output=True, text=True, timeout=20)
    c = subprocess.run(["ps", "-axo", "pid=,comm="], capture_output=True, text=True, timeout=20)
    comm = {}
    for ln in c.stdout.splitlines():
        parts = ln.strip().split(None, 1)
        if len(parts) == 2:
            comm[int(parts[0])] = parts[1]
    rows = {}
    for ln in r.stdout.splitlines():
        parts = ln.strip().split(None, 9)
        if len(parts) < 9:
            continue
        pid = int(parts[0])
        args = parts[9] if len(parts) > 9 else ""
        exe = comm.get(pid, args.split(" ")[0])
        rows[pid] = {"pid": pid, "ppid": int(parts[1]), "uid": int(parts[2]), "cpu": float(parts[3]),
                     "mem": float(parts[4]), "rss": int(parts[5]) * 1024, "etime": parts[6], "state": parts[7],
                     "user": parts[8], "exe": exe, "name": os.path.basename(exe) or exe, "args": args}
    ancestors, p = set(), os.getpid()
    while p in rows and p not in ancestors and p > 1:
        ancestors.add(p)
        p = rows[p]["ppid"]
    for row in rows.values():
        row["protected"] = protect_reason(row, ancestors)
    return rows


def protect_reason(row, ancestors):
    if row["pid"] <= 1:
        return "system"
    if row["pid"] in ancestors:
        return "runs this dashboard"
    if row["uid"] != UID:
        return f"owned by {row['user']}"
    low = (row["args"] + " " + row["exe"]).lower()
    if "claude" in low:
        return "Claude"
    if row["name"] in SYSTEM_NAMES or row["exe"].startswith(SYSTEM_PREFIXES) or row["args"].startswith(SYSTEM_PREFIXES):
        return "macOS"
    return None


APP_RE = re.compile(r"^(.*?\.app)(?:/|$)")
_icon_cache = {}


def app_bundle(path):
    """Outermost .app bundle a path lives in, e.g. /Applications/Cursor.app."""
    m = APP_RE.match(path or "")
    return m.group(1) if m and os.path.isdir(m.group(1)) else None


_icns_cache = {}
def app_icns(app):
    """Path of an app bundle's .icns file, or None. Cached; reads Info.plist only."""
    if app in _icns_cache:
        return _icns_cache[app]
    icns = None
    try:
        import plistlib
        with open(os.path.join(app, "Contents", "Info.plist"), "rb") as fh:
            info = plistlib.load(fh)
        name = info.get("CFBundleIconFile") or "AppIcon"
        if not name.endswith(".icns"):
            name += ".icns"
        cand = os.path.join(app, "Contents", "Resources", name)
        icns = cand if os.path.isfile(cand) else None
    except Exception:
        icns = None
    _icns_cache[app] = icns
    return icns

def with_icon(app):
    return app if app and app_icns(app) else None

def app_icon_png(app):
    """Read-only: convert an app bundle's .icns to a 64px PNG with sips. Cached."""
    if app in _icon_cache:
        return _icon_cache[app]
    png = None
    try:
        import tempfile
        icns = app_icns(app)
        if icns:
            with tempfile.TemporaryDirectory() as td:
                out = os.path.join(td, "i.png")
                subprocess.run(["/usr/bin/sips", "-s", "format", "png", "-Z", "64", icns, "--out", out],
                               capture_output=True, timeout=15)
                if os.path.isfile(out):
                    with open(out, "rb") as fh:
                        png = fh.read()
    except Exception:
        png = None
    _icon_cache[app] = png
    return png


def processes_payload():
    rows = proc_table()
    ports = listening_ports()
    flags = {}
    for it in load_findings()["items"]:
        if it.get("category") != "process" or it.get("action") != "kill":
            continue
        for pid in ([it.get("pid")] if it.get("pid") else []) + list(it.get("pids") or []):
            if isinstance(pid, int):
                flags.setdefault(pid, {"id": it["id"], "title": it.get("title"), "safety": it.get("safety"),
                                       "why": it.get("why")})
    out = []
    for row in rows.values():
        out.append({k: row[k] for k in ("pid", "ppid", "user", "cpu", "mem", "rss", "etime", "state", "name", "protected")}
                   | {"command": redact(row["args"])[:500], "ports": ports.get(row["pid"], []),
                      "flag": flags.get(row["pid"]), "mine": row["uid"] == UID,
                      "app": with_icon(app_bundle(row["exe"]) or app_bundle(row["args"]))})
    return {"processes": out, "memory": memory_stats(), "at": time.time()}


def running_apps():
    return {a for a in (app_bundle(r["exe"]) for r in proc_table().values()) if a}


def app_for_pid(pids):
    """pid -> app bundle (with an icon), lock reason and ownership, for the network page."""
    rows = proc_table()
    return {p: {"app": with_icon(app_bundle(rows[p]["exe"]) or app_bundle(rows[p]["args"])),
                "protected": rows[p]["protected"], "mine": rows[p]["uid"] == UID, "full_name": rows[p]["name"]}
            for p in pids if p in rows}


def memory_stats():
    try:
        total = int(subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True).stdout)
        vm = subprocess.run(["vm_stat"], capture_output=True, text=True).stdout
        page = int(re.search(r"page size of (\d+)", vm).group(1))
        g = lambda k: int(re.search(rf"{k}:\s+(\d+)", vm).group(1)) * page
        swap = subprocess.run(["sysctl", "-n", "vm.swapusage"], capture_output=True, text=True).stdout
        sw = re.search(r"total = ([\d.]+)M\s+used = ([\d.]+)M", swap)
        free = g("Pages free") + g("Pages speculative")
        used = total - free - g("Pages inactive")
        return {"total": total, "used": max(0, used), "wired": g("Pages wired down"),
                "compressed": g("Pages occupied by compressor"),
                "swap_total": int(float(sw.group(1)) * 1048576) if sw else None,
                "swap_used": int(float(sw.group(2)) * 1048576) if sw else None}
    except Exception as e:
        return {"error": str(e)}


def kill(reqs):
    rows = proc_table()
    results = []
    sig = "TERM"
    for rq in reqs:
        pid, sig = int(rq.get("pid", 0)), rq.get("signal", "TERM")
        row = rows.get(pid)
        if not row:
            results.append({"pid": pid, "ok": False, "error": "already gone"})
            continue
        if rq.get("name") and rq["name"] != row["name"]:
            results.append({"pid": pid, "ok": False, "error": "pid now belongs to a different process; refresh"})
            continue
        if row["protected"]:
            results.append({"pid": pid, "ok": False, "error": f"protected ({row['protected']})"})
            continue
        try:
            os.kill(pid, signal.SIGKILL if sig == "KILL" else signal.SIGTERM)
            results.append({"pid": pid, "ok": True, "name": row["name"]})
        except OSError as e:
            results.append({"pid": pid, "ok": False, "error": e.strerror})
    oks = [r for r in results if r["ok"]]
    names = sorted({r.get("name", "?") for r in oks})
    log_action({"op": "kill" if sig != "KILL" else "force-kill", "title": ", ".join(names) or "processes",
                "item_id": None, "proc_item": reqs[0].get("item_id") if reqs else None, "ok": bool(oks),
                "message": f"sent SIG{sig} to {len(oks)} of {len(reqs)} process(es)",
                "errors": [f"{r['pid']}: {r['error']}" for r in results if not r["ok"]][:20], "undone": False})
    return 200, {"ok": bool(oks), "results": results}


# -------------------------------------------------------------------- disk --
def disk_stats():
    s = os.statvfs(DATA_VOL)
    total, free = s.f_blocks * s.f_frsize, s.f_bavail * s.f_frsize
    pending = [a for a in ACTIONS if a.get("moved") and a.get("ok") and not a.get("undone") and not a.get("purged")]
    return {"total": total, "free": free, "used": total - free,
            "session_trash_bytes": sum((a.get("bytes") or 0) for a in pending), "session_trash_items": len(pending)}


def item_view(it, st):
    """Current size and state of one item, combining the scan, live measurements and the action log."""
    x = dict(it)
    p = it.get("path")
    x["scan_size_bytes"] = it.get("size_bytes")
    m = MEASURE.get(p) if p else None
    exists = os.path.lexists(p) if p else None
    x["exists"] = exists
    if m and m.get("bytes") is not None and exists:
        x["size_bytes"] = m["bytes"]
        x["measured_at"] = m["at"]
    if p and exists is False:
        x["size_bytes"] = 0
    a = st.get(it["id"])
    x["last_action"] = ({"op": a["op"], "log_id": a["log_id"], "ts": a["ts"],
                         "undoable": bool(a.get("moved")) and not a.get("purged"), "purged": bool(a.get("purged"))}
                        if a else None)
    state, note = "open", None
    if it.get("category") == "process":
        state = "info" if it.get("action") != "kill" else "open"
    elif p and exists is False:
        state = "in_trash" if a and a.get("moved") and not a.get("purged") else "removed"
    elif a and a["op"] == "empty_dir":
        fresh = m and m.get("at", 0) > _epoch(a) and m.get("bytes") is not None
        if not fresh or m["bytes"] < EMPTY_ENOUGH:
            state = "cleaned"
        else:
            note = f"Emptied at {a['ts'][11:16]}; it has filled up again"
    elif a and a["op"] == "command":
        fresh = m and m.get("at", 0) > _epoch(a) and m.get("bytes") is not None
        state = "cleaned" if (not fresh or (m["bytes"] or 0) < EMPTY_ENOUGH) else "ran"
    elif a and a["op"] == "trash" and exists:
        note = "Was moved to Trash earlier, but it exists again"
    if state == "open" and it.get("action") in ("trash", "empty_dir") and p:
        prob = path_problem(p)
        if prob and prob != "no longer exists":
            state, note = "blocked", f"Protected: {prob}"
    if state == "open" and it.get("action") not in ("trash", "empty_dir", "command", "kill"):
        state = "info"
    x["state"], x["state_note"] = state, note
    return x


def state_payload():
    sync_trash()
    d = load_findings()
    st = latest_status()
    items = [item_view(it, st) for it in d["items"]]
    disk = disk_stats()
    s = (d["agents"].get("disk_overview") or {}).get("summary") or {}
    bsizes = {p: MEASURE[p]["bytes"] for p in breakdown_paths() if p in MEASURE and MEASURE[p].get("bytes") is not None}
    return {"agents": d["agents"], "expected_agents": EXPECTED_AGENTS, "items": items, "disk": disk,
            "baseline": {"free": s.get("disk_free_bytes"), "used": s.get("disk_used_bytes"),
                         "at": (d["agents"].get("disk_overview") or {}).get("scanned_at")},
            "breakdown_sizes": bsizes, "refresh": REFRESH,
            "actions": ACTIONS[-300:],
            "commands": {k: {"argv": " ".join(v[0]), "desc": v[1], "permanent": k in PERMANENT_COMMANDS}
                         for k, v in COMMANDS.items()}}


# ------------------------------------------------------------------- http --
class Handler(BaseHTTPRequestHandler):
    server_version = "MacCleanup/2.0"

    def log_message(self, fmt, *args):
        pass

    def _host_ok(self):
        return self.headers.get("Host", "") in (f"127.0.0.1:{PORT}", f"localhost:{PORT}")

    def _send(self, code, body, ctype="application/json"):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, {"error": "bad host"})
        path = self.path.split("?", 1)[0]
        try:
            if path in ("/", "/index.html"):
                with open(os.path.join(BASE, "index.html"), "rb") as fh:
                    html = fh.read().replace(b"__TOKEN__", TOKEN.encode())
                return self._send(200, html, "text/html; charset=utf-8")
            if path.startswith("/fonts/"):
                name = path[len("/fonts/"):]
                fp = os.path.join(BASE, "fonts", name)
                if not re.fullmatch(r"[A-Za-z0-9_-]+\.woff2", name) or not os.path.isfile(fp):
                    return self._send(404, {"error": "not found"})
                with open(fp, "rb") as fh:
                    raw = fh.read()
                self.send_response(200)
                self.send_header("Content-Type", "font/woff2")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "max-age=86400")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(raw)
                return
            if path == "/api/state":
                return self._send(200, state_payload())
            if path == "/api/processes":
                return self._send(200, processes_payload())
            if path == "/api/system":
                return self._send(200, SI.system_payload())
            if path == "/api/network":
                return self._send(200, X.network_extra(SI.network_payload()))
            from urllib.parse import parse_qs, urlparse
            q = parse_qs(urlparse(self.path).query)
            arg = (q.get("path") or [""])[0]
            jobs = {"/api/devices": X.DEVICES, "/api/energy": X.ENERGY, "/api/updates": X.UPDATES,
                    "/api/apps": X.APPS, "/api/docker": X.DOCKER, "/api/homescan": X.HOMESCAN}
            if path in jobs:
                SI.touch()
                return self._send(200, jobs[path].payload())
            if path == "/api/fan":
                return self._send(200, X.fan_status())
            if path == "/api/brew":
                SI.touch()
                return self._send(200, B.LIST.payload() | {"op": B.op_state()})
            if path == "/api/brew/op":
                return self._send(200, B.op_state())
            if path == "/api/brew/notes":
                code, res = B.notes((q.get("kind") or [""])[0], (q.get("name") or [""])[0])
                return self._send(code, res)
            if path == "/api/preview":
                code, res = X.preview_info(arg)
                return self._send(code, res)
            if path == "/api/ql":
                png = X.quicklook_png(arg)
                return self._send(200, png, "image/png") if png else self._send(404, {"error": "no preview"})
            if path == "/api/raw":
                if not secrets.compare_digest((q.get("k") or [""])[0], TOKEN):
                    return self._send(403, {"error": "bad token"})
                fp, ctype = X.raw_file(arg)
                if not fp:
                    return self._send(404, {"error": "not found"})
                return self._stream(fp, ctype)
            if path == "/api/files":
                return self._send(200, SI.files_payload())
            if path == "/api/disk":
                return self._send(200, disk_stats() | {"refresh": REFRESH})
            if path == "/api/thumb":
                from urllib.parse import parse_qs, urlparse
                img = SI.thumb((parse_qs(urlparse(self.path).query).get("path") or [""])[0])
                if not img:
                    return self._send(404, {"error": "no preview"})
                self.send_response(200)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", str(len(img)))
                self.send_header("Cache-Control", "max-age=3600")
                self.end_headers()
                return self.wfile.write(img)
            if path == "/api/icon":
                from urllib.parse import parse_qs, urlparse
                app = (parse_qs(urlparse(self.path).query).get("app") or [""])[0]
                app = os.path.realpath(app) if app.endswith(".app") else ""
                png = app_icon_png(app) if app and os.path.isdir(app) else None
                if not png:
                    return self._send(404, {"error": "no icon"})
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(png)))
                self.send_header("Cache-Control", "max-age=86400")
                self.end_headers()
                return self.wfile.write(png)
        except Exception as e:
            return self._send(500, {"error": str(e)})
        self._send(404, {"error": "not found"})

    def _stream(self, fp, ctype):
        size = os.path.getsize(fp)
        start, end, code = 0, size - 1, 200
        m = re.match(r"bytes=(\d*)-(\d*)$", self.headers.get("Range", ""))
        if m and (m.group(1) or m.group(2)):
            if m.group(1):
                start = int(m.group(1))
                end = min(int(m.group(2)), size - 1) if m.group(2) else size - 1
            else:
                start = max(0, size - int(m.group(2)))
            if start > end:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{size}")
                self.end_headers()
                return
            code = 206
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(end - start + 1))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if not ctype.startswith(("application/pdf", "video/", "audio/")):
            self.send_header("Content-Security-Policy", "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'")
        if code == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        try:
            with open(fp, "rb") as fh:
                fh.seek(start)
                left = end - start + 1
                while left > 0:
                    chunk = fh.read(min(262144, left))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    left -= len(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_POST(self):
        if not self._host_ok():
            return self._send(403, {"error": "bad host"})
        origin = self.headers.get("Origin")
        if origin and origin not in (f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"):
            return self._send(403, {"error": "bad origin"})
        if not secrets.compare_digest(self.headers.get("X-Token", ""), TOKEN):
            return self._send(403, {"error": "bad token"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self._send(400, {"error": "bad json"})
        path = self.path
        try:
            if path == "/api/item-action":
                code, res = do_item_action(str(body.get("id")), bool(body.get("confirm_permanent")))
            elif path == "/api/command":
                cid = body.get("command_id")
                if cid not in COMMANDS:
                    code, res = 400, {"error": "not on the allowlist"}
                else:
                    code, res = run_command(cid, title=body.get("title"), confirm_permanent=bool(body.get("confirm_permanent")))
            elif path == "/api/kill":
                reqs = body.get("targets") or []
                code, res = (kill(reqs) if reqs else (400, {"error": "no targets"}))
            elif path == "/api/undo":
                code, res = undo(str(body.get("log_id")))
            elif path == "/api/purge-session-trash":
                code, res = purge_session_trash()
            elif path in ("/api/open-fda", "/api/open-settings"):
                pane = SETTINGS_PANES.get("fda" if path == "/api/open-fda" else str(body.get("pane")))
                if not pane:
                    code, res = 400, {"error": "unknown settings pane"}
                else:
                    subprocess.run(["/usr/bin/open", pane], timeout=10)
                    code, res = 200, {"ok": True}
            elif path == "/api/files/trash":
                code, res = SI.files_trash(body.get("paths"))
            elif path == "/api/files/reveal":
                code, res = SI.files_reveal(str(body.get("path")))
            elif path == "/api/files/rescan":
                code, res = 200, {"started": SI.start_files_scan()}
            elif path == "/api/open-url":
                url = OPEN_URLS.get(str(body.get("target")))
                if not url:
                    code, res = 400, {"error": "unknown target"}
                else:
                    subprocess.run(["/usr/bin/open", url], timeout=10)
                    code, res = 200, {"ok": True}
            elif path == "/api/x/rescan":
                job = {"devices": X.DEVICES, "energy": X.ENERGY, "updates": X.UPDATES, "apps": X.APPS,
                       "docker": X.DOCKER, "homescan": X.HOMESCAN, "brew": B.LIST}.get(str(body.get("job")))
                code, res = (200, {"started": job.start(force=True)}) if job else (400, {"error": "unknown job"})
            elif path == "/api/devices/find":
                code, res = X.find_devices()
            elif path == "/api/x/trash":
                code, res = X.trash(str(body.get("kind")), body.get("paths"))
            elif path == "/api/x/reveal":
                code, res = X.reveal(str(body.get("path")))
            elif path == "/api/x/open":
                code, res = X.open_file(str(body.get("path")))
            elif path == "/api/docker/rm":
                code, res = X.docker_remove(str(body.get("kind")), str(body.get("id") or ""), bool(body.get("confirm")))
            elif path == "/api/fan":
                code, res = X.fan_set(str(body.get("mode")))
            elif path == "/api/brew/run":
                code, res = B.run(str(body.get("action")), str(body.get("kind") or "") or None,
                                  str(body.get("name") or "") or None, body.get("confirm") is True)
            elif path == "/api/brew/stop":
                code, res = B.stop()
            elif path == "/api/brew/open":
                code, res = B.open_page(str(body.get("kind")), str(body.get("name")), body.get("url") and str(body.get("url")))
            elif path == "/api/refresh":
                code, res = 200, {"started": start_refresh(), "refresh": REFRESH}
            elif path == "/api/resize":
                it = load_findings()["by_id"].get(str(body.get("id")))
                if not it or not it.get("path"):
                    code, res = 404, {"error": "unknown item"}
                else:
                    rec = measure_path(it["path"])
                    _save_measure()
                    code, res = 200, rec
            elif path == "/api/reveal":
                it = load_findings()["by_id"].get(str(body.get("id")))
                p = it and it.get("path")
                if not p or not os.path.lexists(p):
                    code, res = 404, {"error": "not found on disk"}
                else:
                    subprocess.run(["/usr/bin/open", "-R", p], timeout=10)
                    code, res = 200, {"ok": True}
            else:
                code, res = 404, {"error": "not found"}
        except Exception as e:
            code, res = 500, {"error": str(e)}
        self._send(code, res)


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"Mac Cleanup dashboard on http://127.0.0.1:{PORT}", flush=True)
    SI.HOOKS.update(trash_paths=trash_paths, log_action=log_action, path_problem=path_problem,
                    memory_stats=memory_stats, app_for_pid=app_for_pid, running_apps=running_apps)
    sync_trash()
    SI.start_files_scan()
    SI.touch()  # start collecting CPU/temperature history right away
    start_refresh()  # re-measure everything on start so the page shows today's numbers
    signal.signal(signal.SIGTERM, lambda *_: (X.fan_shutdown(), os._exit(0)))
    try:
        srv.serve_forever()
    finally:
        X.fan_shutdown()  # give the fans back to macOS
