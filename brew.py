"""Homebrew for the dashboard: every installed package with what it does, its size and who needs it;
upgrade or uninstall one (or all), and release notes from GitHub.

Changes happen only through run(), one Homebrew command at a time, each started by a click:
`brew upgrade`, `brew uninstall`, `brew update`, `brew autoremove`. Package names are checked
against `brew info --installed` and passed as arguments, never through a shell.
Release notes are read from GitHub's public API (api.github.com) when you open a package; the
request carries only the project's name.
"""
import json
import os
import plistlib
import re
import shutil
import signal
import subprocess
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import system_info as SI
from extras import Job, UPDATES

BREW = shutil.which("brew") or next((p for p in ("/opt/homebrew/bin/brew", "/usr/local/bin/brew") if os.path.exists(p)), None)
ENV = dict(os.environ, HOMEBREW_NO_AUTO_UPDATE="1", HOMEBREW_NO_ANALYTICS="1", HOMEBREW_NO_ENV_HINTS="1",
           HOMEBREW_NO_COLOR="1", NO_COLOR="1", HOMEBREW_NO_EMOJI="1")
NAME_RE = re.compile(r"^[A-Za-z0-9@+._-][A-Za-z0-9@+._/-]{0,99}$")
GH_RE = re.compile(r"(?:^|//|\.)github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _gh(*urls):
    for u in urls:
        m = GH_RE.search(u or "")
        if m and m.group(1).lower() not in ("homebrew", "sponsors", "orgs"):
            return f"{m.group(1)}/{re.sub(r'[.]git$', '', m.group(2))}"
    return None


_sizes = {}


def _size(paths):
    tot = 0
    for p in paths:
        if not p or not os.path.exists(p):
            continue
        try:
            key = (p, os.stat(p).st_mtime)
        except OSError:
            continue
        if key not in _sizes:
            _sizes[key] = SI._du(p) or 0
        tot += _sizes[key]
    return tot


def _copied(c, prefix):
    """Folders a cask copies into Homebrew's prefix before install (gcloud-cli puts its SDK in share/)."""
    out = []
    for a in c.get("artifacts", []):
        for st in (a.get("preflight_steps") or [{}])[0].get("steps", []) if isinstance(a, dict) else []:
            t = st.get("target") or {}
            if st.get("type") == "copy" and t.get("base") == "homebrew_prefix" and t.get("path"):
                out.append(os.path.join(prefix, t["path"]))
    return out


def _read(p):
    try:
        with open(p) as fh:
            return fh.read(40).strip() or None
    except OSError:
        return None


def _app_version(app):
    try:
        with open(os.path.join(app, "Contents", "Info.plist"), "rb") as fh:
            return plistlib.load(fh).get("CFBundleShortVersionString")
    except Exception:
        return None


def _list(job):
    if not BREW:
        return {"installed": False}
    prefix = os.path.dirname(os.path.dirname(BREW))
    cellar, caskroom = os.path.join(prefix, "Cellar"), os.path.join(prefix, "Caskroom")
    r = subprocess.run([BREW, "info", "--json=v2", "--installed"], capture_output=True, text=True, timeout=180, env=ENV)
    d = json.loads(r.stdout or "{}")
    try:
        o = json.loads(subprocess.run([BREW, "outdated", "--json=v2"], capture_output=True, text=True, timeout=180, env=ENV).stdout or "{}")
    except Exception:
        o = {}
    newer = {("formula", f["name"]): f.get("current_version") for f in o.get("formulae", [])}
    newer.update({("cask", c["name"]): c.get("current_version") for c in o.get("casks", [])})
    needed = {}
    for f in d.get("formulae", []):
        inst = (f.get("installed") or [{}])[-1]
        for dep in inst.get("runtime_dependencies") or []:
            needed.setdefault(dep["full_name"].split("/")[-1], set()).add(f["name"])
    for c in d.get("casks", []):
        for dep in (c.get("depends_on") or {}).get("formula", []) or []:
            needed.setdefault(dep.split("/")[-1], set()).add(c["token"])
    pk = []
    for f in d.get("formulae", []):
        inst = (f.get("installed") or [{}])[-1]
        name = f["name"]
        pk.append({"kind": "formula", "name": name, "title": name, "desc": f.get("desc"), "homepage": f.get("homepage"),
                   "version": inst.get("version"), "latest": newer.get(("formula", name)) or (f.get("versions") or {}).get("stable"),
                   "outdated": ("formula", name) in newer, "pinned": f.get("pinned", False),
                   "on_request": bool(inst.get("installed_on_request")), "installed_at": inst.get("time"),
                   "deps": sorted(x["full_name"].split("/")[-1] for x in inst.get("runtime_dependencies") or [] if x.get("declared_directly")),
                   "needed_by": sorted(needed.get(name, ())), "license": f.get("license"),
                   "deprecated": f.get("deprecated") or f.get("disabled"), "caveats": f.get("caveats"),
                   "gh": _gh((f.get("urls") or {}).get("stable", {}).get("url"), f.get("homepage"), (f.get("urls") or {}).get("head", {}).get("url")),
                   "paths": [os.path.join(cellar, name)], "apps": [], "size": None})
    for c in d.get("casks", []):
        tok = c["token"]
        apps = [a.get("target") or os.path.join("/Applications", (a.get("app") or [""])[0])
                for a in c.get("artifacts", []) if isinstance(a, dict) and a.get("app")]
        self_upd = bool(c.get("auto_updates"))
        # an app that updates itself is often newer than what Homebrew recorded at install time
        ver = str(c.get("installed") or "").split(",")[0]
        copied = _copied(c, prefix)
        if self_upd:
            own = (apps and _app_version(apps[0])) or next((_read(os.path.join(p, "VERSION")) for p in copied), None)
            if own and not ver.startswith(own):
                ver = own
        pk.append({"kind": "cask", "name": tok, "title": (c.get("name") or [tok])[0], "desc": c.get("desc"),
                   "homepage": c.get("homepage"), "version": ver,
                   "latest": str(newer.get(("cask", tok)) or c.get("version") or "").split(",")[0],
                   "outdated": ("cask", tok) in newer, "pinned": False, "on_request": True,
                   "installed_at": c.get("installed_time"), "deps": [], "needed_by": sorted(needed.get(tok, ())),
                   "license": None, "deprecated": c.get("deprecated") or c.get("disabled"), "caveats": c.get("caveats"),
                   "auto_updates": self_upd, "gh": _gh(c.get("url"), c.get("homepage")),
                   "paths": [os.path.join(caskroom, tok)] + apps + copied, "apps": apps, "size": None,
                   "app_missing": bool(apps) and not any(os.path.exists(a) for a in apps)})
    pk.sort(key=lambda p: p["name"].lower())
    job.data = {"installed": True, "packages": pk}
    done = 0
    with ThreadPoolExecutor(4) as ex:
        for p, sz in zip(pk, ex.map(lambda p: _size(p["paths"]), pk)):
            p["size"] = sz
            done += 1
            job.progress = f"{done}/{len(pk)}"
    return job.data


LIST = Job(_list, 600)


def _find(kind, name):
    for p in (LIST.data or {}).get("packages", []):
        if p["kind"] == kind and p["name"] == name:
            return p
    return None


# ------------------------------------------------------------------ actions --
OP = {"running": False, "action": None, "name": None, "kind": None, "log": [], "ok": None, "started": None,
      "finished": None, "hint": None, "cmd": None, "proc": None}
_oplock = threading.Lock()
VERB = {"upgrade": "Upgrading", "uninstall": "Removing", "upgrade-all": "Upgrading everything",
        "update": "Fetching the latest package versions", "autoremove": "Removing packages nothing needs"}


def op_state():
    return {k: v for k, v in OP.items() if k != "proc"} | {"log": OP["log"][-60:]}


def _runner(argv, entry_title):
    try:
        p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             text=True, env=ENV, start_new_session=True)
        OP["proc"] = p
        for ln in p.stdout:
            ln = ANSI.sub("", ln.rstrip("\n"))
            if ln.strip():
                OP["log"].append(ln[:400])
                del OP["log"][:-400]
        rc = p.wait()
        OP["ok"] = rc == 0
        text = "\n".join(OP["log"][-40:])
        if rc != 0 and re.search(r"sudo|password is required|terminal is required|askpass", text, re.I):
            OP["hint"] = "This one needs your password. Run the command in Terminal."
    except Exception as e:
        OP["log"].append(f"Couldn't run Homebrew: {e}")
        OP["ok"] = False
    finally:
        OP["running"], OP["finished"], OP["proc"] = False, time.time(), None
        last = next((ln for ln in reversed(OP["log"]) if ln.strip()), "")
        SI.HOOKS["log_action"]({"item_id": None, "op": "brew", "title": entry_title, "path": None, "bytes": None,
                                "moved": [], "ok": bool(OP["ok"]), "errors": [] if OP["ok"] else [last],
                                "undone": False, "output": "\n".join(OP["log"][-80:]),
                                "message": last[:300] or ("Done" if OP["ok"] else "Failed")})
        LIST.start(force=True)
        UPDATES.start(force=True)


def run(action, kind=None, name=None, confirm=False):
    if not BREW:
        return 400, {"error": "Homebrew isn't installed"}
    if action in ("upgrade", "uninstall"):
        p = _find(kind, name) if isinstance(name, str) and NAME_RE.match(name) else None
        if not p:
            return 400, {"error": "not in the list of installed packages"}
        if action == "upgrade" and not p["outdated"]:
            return 400, {"error": f"{name} is already up to date"}
        if action == "uninstall":
            if not confirm:
                return 400, {"error": "needs confirmation"}
            if p["needed_by"]:
                return 400, {"error": f"{name} is needed by {', '.join(p['needed_by'][:5])}. Remove those first."}
        argv = [BREW, action, "--cask" if kind == "cask" else "--formula", name]
        title = f"brew {action} {name}"
    elif action == "upgrade-all":
        argv, title = [BREW, "upgrade"], "brew upgrade"
    elif action == "update":
        argv, title = [BREW, "update"], "brew update"
    elif action == "autoremove":
        if not confirm:
            return 400, {"error": "needs confirmation"}
        argv, title = [BREW, "autoremove"], "brew autoremove"
    else:
        return 400, {"error": "unknown action"}
    with _oplock:
        if OP["running"]:
            return 409, {"error": f"Homebrew is still busy: {OP['cmd']}"}
        OP.update(running=True, action=action, name=name, kind=kind, log=[], ok=None, started=time.time(),
                  finished=None, hint=None, cmd=" ".join(["brew"] + argv[1:]), verb=VERB.get(action, action))
    threading.Thread(target=_runner, args=(argv, title), daemon=True).start()
    return 200, {"started": True, "op": op_state()}


def stop():
    p = OP.get("proc")
    if not p:
        return 400, {"error": "nothing is running"}
    try:
        os.killpg(p.pid, signal.SIGINT)  # like pressing Control-C in Terminal
    except Exception as e:
        return 400, {"error": str(e)}
    return 200, {"ok": True}


def open_page(kind, name, url=None):
    p = _find(kind, name)
    if not p:
        return 400, {"error": "unknown package"}
    if url:
        ok = p.get("gh") and url.startswith(f"https://github.com/{p['gh']}/")
    else:
        url = p.get("homepage") or ""
        ok = url.startswith(("https://", "http://"))
    if not ok:
        return 400, {"error": "that link isn't the package's own page"}
    subprocess.run(["/usr/bin/open", url], timeout=10)
    return 200, {"ok": True}


# ------------------------------------------------------------ release notes --
_notes = {}


def _nums(s):
    s = re.sub(r"_\d+$", "", str(s or ""))  # Homebrew's own revision suffix
    return [int(x) for x in re.findall(r"\d+", s)][:4]


VER_TAIL = re.compile(r"[vV]?\d+(?:[._-]\w+)*$")


def _key(s):
    return re.sub(r"[^a-z0-9]", "", str(s).lower())


def notes(kind, name):
    p = _find(kind, name)
    if not p:
        return 400, {"error": "unknown package"}
    base = {"repo": p.get("gh"), "homepage": p.get("homepage"), "releases": []}
    if not p.get("gh"):
        return 200, base | {"note": "This project doesn't publish release notes on GitHub."}
    hit = _notes.get(p["gh"])
    if hit and time.time() - hit[0] < 3600:
        rel = hit[1]
    else:
        req = urllib.request.Request(f"https://api.github.com/repos/{p['gh']}/releases?per_page=50",
                                     headers={"User-Agent": "mac-cleanup-dashboard", "Accept": "application/vnd.github+json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                rel = json.load(r)
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                return 200, base | {"note": "GitHub's limit for requests without an account is used up. Try again in an hour."}
            if e.code == 404:
                return 200, base | {"note": "The project's GitHub page couldn't be found."}
            return 200, base | {"note": f"GitHub answered with an error ({e.code})."}
        except Exception:
            return 200, base | {"note": "Couldn't reach GitHub."}
        _notes[p["gh"]] = (time.time(), rel)
    have, latest = _nums(p.get("version")), _nums(p.get("latest"))
    rel = [r for r in rel if isinstance(r, dict) and not r.get("draft")] if isinstance(rel, list) else []
    # A repo that holds several projects tags each one by name (tectonic@0.17.0, tectonic_io_base@0.6.0):
    # keep the tags that belong to this package, plus plain version tags like v1.2.3.
    mine = {"", "v", "release", "rel", "version", _key(p["name"]), _key(p["name"].split("@")[0]), _key(p["gh"].split("/")[1])}
    own = [r for r in rel if _key(VER_TAIL.sub("", r.get("tag_name") or "")) in mine and VER_TAIL.search(r.get("tag_name") or "")]
    rel = (own or rel)[:15]
    out = []
    for r in rel:
        v = _nums(r.get("tag_name"))
        out.append({"tag": r.get("tag_name"), "name": r.get("name"), "date": r.get("published_at"),
                    "body": (r.get("body") or "")[:12000], "url": r.get("html_url"), "pre": r.get("prerelease"),
                    "newer": bool(v and have and v > have and (not latest or v <= latest)),
                    "current": bool(v and have and v[:len(have)] == have)})
    if not out:
        return 200, base | {"note": "The project doesn't publish release notes on GitHub."}
    return 200, base | {"releases": out}
