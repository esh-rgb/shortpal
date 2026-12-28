#!/usr/bin/env python3
"""ShortPal - secure local server for the phone panel.

Python 3 stdlib only. Every /api/* and /events request needs the bearer token
or the paired session cookie, including requests from 127.0.0.1.
Fixed endpoints only: read-only Mac stats, Claude Code status/approvals,
Allow/Deny/Terminal decisions for pending approval ids, allowlisted button
actions (shell=False), and loopback-only Studio administration (/api/admin/*).
"""
import base64
import ctypes
import ctypes.util
import hashlib
import hmac
import json
import os
import platform
from pathlib import Path
import re
import secrets
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote

VERSION = "1.3.0"
HERE = os.path.dirname(os.path.abspath(__file__))
PUBLIC = os.path.join(HERE, "public")
# a home made before the rename to ShortPal keeps working, so paired phones stay paired
_LEGACY_HOME = Path.home() / ".desk-panel"
HOME = str(Path(os.environ["SHORTPAL_HOME"]).expanduser() if os.environ.get("SHORTPAL_HOME") else
           _LEGACY_HOME if _LEGACY_HOME.is_dir() and not (Path.home() / ".shortpal").exists() else Path.home() / ".shortpal")
TOKEN_PATH = os.path.join(HOME, "token")
PORT = int(os.environ.get("SHORTPAL_PORT", "8787"))
BIND = os.environ.get("SHORTPAL_BIND", "0.0.0.0")
APPROVAL_TIMEOUT = int(os.environ.get("SHORTPAL_APPROVAL_TIMEOUT", "120"))
COOKIE_NAME = "dp_session"
MAX_BODY = 256 * 1024
ACTIVE_WINDOW = 180  # seconds since last Claude event to count as "active"
IS_MAC = platform.system() == "Darwin"
IS_WIN = os.name == "nt"
if IS_WIN:
    sys.path.insert(0, HERE)
    import winplat


# ---------------------------------------------------------------- token / auth
def ensure_token():
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    try:
        os.chmod(HOME, 0o700)
    except OSError:
        pass
    if not os.path.exists(TOKEN_PATH):
        fd = os.open(TOKEN_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(32) + "\n")
    os.chmod(TOKEN_PATH, 0o600)
    with open(TOKEN_PATH) as f:
        tok = f.read().strip()
    if len(tok) < 32:
        raise SystemExit("token file is too short; refusing to start")
    return tok


TOKEN = None  # set in main
SESSION_VALUE = None
PAIR_CODE = None
PAIR_CODE_UNTIL = 0
PAIR_CODE_TTL = 15 * 60
PAIR_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
PAIR_CODE_FAILS = {}


def session_value(tok):
    # Cookie is an HMAC derived from the token; rotating the token logs out all devices.
    # label predates the rename; changing it would sign out every paired phone
    return hmac.new(tok.encode(), b"desk-panel-session-v1", hashlib.sha256).hexdigest()


def token_ok(candidate):
    if not candidate:
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), TOKEN.encode("utf-8"))


def new_pair_code():
    return "".join(secrets.choice(PAIR_CODE_ALPHABET) for _ in range(8))


def ensure_pair_code(rewrite=False):
    """Short code for pairing a Home Screen app, which does not share Safari cookies."""
    global PAIR_CODE, PAIR_CODE_UNTIL
    now = time.time()
    rotated = False
    if not PAIR_CODE or now > PAIR_CODE_UNTIL:
        PAIR_CODE = new_pair_code()
        PAIR_CODE_UNTIL = now + PAIR_CODE_TTL
        rotated = True
    if rewrite and rotated and TOKEN:
        try:
            write_pair_file(PORT)
        except Exception:
            pass
    return PAIR_CODE


def pair_code_ok(candidate):
    if not candidate or not PAIR_CODE or time.time() > PAIR_CODE_UNTIL:
        return False
    got = re.sub(r"[^A-Za-z0-9]", "", str(candidate)).upper()
    return hmac.compare_digest(got, PAIR_CODE)


def pair_code_allowed(ip):
    now = time.time()
    hits = [t for t in PAIR_CODE_FAILS.get(ip, []) if now - t < 600]
    PAIR_CODE_FAILS[ip] = hits
    return len(hits) < 8


def note_pair_code_fail(ip):
    PAIR_CODE_FAILS.setdefault(ip, []).append(time.time())


# ---------------------------------------------------------------- state
LOCK = threading.Condition()
PENDING = {}  # id -> approval dict
EVENTS = deque(maxlen=60)
CLAUDE = {"last_event_at": 0, "last_event": None, "sessions": {}}
CHANGE_SEQ = 0
STOP = threading.Event()


def bump():
    global CHANGE_SEQ
    CHANGE_SEQ += 1
    LOCK.notify_all()


def add_event(kind, text, session=None):
    ev = {"ts": time.time(), "kind": kind, "text": (text or "")[:300]}
    if session:
        ev["session"] = session[:8]
    EVENTS.appendleft(ev)
    CLAUDE["last_event_at"] = ev["ts"]
    CLAUDE["last_event"] = kind
    if session:
        CLAUDE["sessions"][session] = ev["ts"]
        for old in [s for s, t in CLAUDE["sessions"].items() if ev["ts"] - t > 3600]:
            del CLAUDE["sessions"][old]


def clip(s, n):
    s = "" if s is None else str(s)
    return s if len(s) <= n else s[: n - 1] + "…"


MAX_APPROVAL_TEXT = 8000
# Control, bidi and zero-width characters can make a command look different from what runs.
HIDDEN_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u00ad\u061c\u180e\u200b\u200e\u200f"
                       "\u2028-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]|\r(?!\n)")
# Fields the preview already shows; anything else in the call is listed under the detail.
SHOWN_FIELDS = {"Bash": ("command", "description"), "Write": ("file_path", "content"),
                "Edit": ("file_path", "old_string", "new_string")}


def reveal_hidden(s):
    return HIDDEN_RE.sub(lambda m: "[U+%04X]" % ord(m.group()), s)


def summarize_tool(tool_name, tool_input):
    """Human preview of a tool call. Display only, never executed."""
    ti = tool_input if isinstance(tool_input, dict) else {}
    summary = ""
    detail = ""
    if tool_name == "Bash":
        summary = ti.get("command", "")
        detail = ti.get("description", "") or ""
    elif tool_name in ("Edit", "Write", "MultiEdit", "Read", "NotebookEdit"):
        summary = ti.get("file_path") or ti.get("notebook_path") or ""
        if tool_name == "Write":
            detail = "" if ti.get("content") is None else str(ti.get("content"))
        elif tool_name == "Edit":
            old_s = "" if ti.get("old_string") is None else str(ti.get("old_string"))
            new_s = "" if ti.get("new_string") is None else str(ti.get("new_string"))
            detail = "- " + old_s + "\n+ " + new_s
    elif tool_name in ("WebFetch", "WebSearch"):
        summary = ti.get("url") or ti.get("query") or ""
    else:
        for k in ("command", "file_path", "path", "url", "query", "description", "prompt"):
            if isinstance(ti.get(k), str):
                summary = ti[k]
                break
        if not summary and ti:
            try:
                summary = json.dumps(ti, ensure_ascii=False)
            except Exception:
                summary = ""
    if not detail and ti and tool_name != "Bash":
        try:
            detail = json.dumps(ti, ensure_ascii=False, indent=1)
        except Exception:
            detail = ""
    if tool_name == "Bash" and ti.get("description"):
        detail = str(ti.get("description"))
    summary_str = "" if summary is None else str(summary)
    detail_str = "" if detail is None else str(detail)
    if tool_name in SHOWN_FIELDS:
        extra = ["%s: %s" % (k, json.dumps(v, ensure_ascii=False)) for k, v in ti.items()
                 if k not in SHOWN_FIELDS[tool_name]]
        detail_str = "\n".join(extra + ([detail_str] if detail_str else []))
    summary_str, detail_str = reveal_hidden(summary_str), reveal_hidden(detail_str)
    truncated = len(summary_str) > MAX_APPROVAL_TEXT or len(detail_str) > MAX_APPROVAL_TEXT
    return clip(summary_str, MAX_APPROVAL_TEXT), clip(detail_str, MAX_APPROVAL_TEXT), truncated


def public_approval(a):
    return {
        "id": a["id"],
        "tool_name": a["tool_name"],
        "summary": a["summary"],
        "detail": a["detail"],
        "truncated": bool(a.get("truncated", False)),
        "cwd": a.get("cwd", ""),
        "session": (a.get("session") or "")[:8],
        "suggestions": a.get("suggestions", []),
        "created_at": a["created_at"],
        "expires_at": a["expires_at"],
        "remaining": max(0, round(a["expires_at"] - time.time(), 1)),
        "timeout": round(a["expires_at"] - a["created_at"]),
        "source": a.get("source", "PermissionRequest"),
    }


def expire_locked():
    now = time.time()
    changed = False
    for aid, a in list(PENDING.items()):
        if a["decision"] is None and now >= a["expires_at"]:
            a["decision"] = "timeout"
            add_event("timeout", "Approval timed out: " + a["tool_name"], a.get("session"))
            changed = True
        elif a["decision"] is not None and a.get("finished_at") and now - a["finished_at"] > 600:
            PENDING.pop(aid, None)
    if changed:
        bump()


def claude_status_locked():
    pending = [public_approval(a) for a in PENDING.values() if a["decision"] is None]
    pending.sort(key=lambda x: x["created_at"])
    now = time.time()
    if pending:
        state = "waiting"
    elif (CLAUDE["last_event_at"] and now - CLAUDE["last_event_at"] < ACTIVE_WINDOW
          and CLAUDE["last_event"] not in ("Stop", "SessionEnd")):
        state = "active"
    else:
        state = "idle"
    sessions = [s for s, t in CLAUDE["sessions"].items() if now - t < 3600]
    return {
        "state": state,
        "pending": pending,
        "events": list(EVENTS),
        "last_event_at": CLAUDE["last_event_at"] or None,
        "sessions_last_hour": len(sessions),
        "approval_timeout": APPROVAL_TIMEOUT,
        "server_time": now,
    }


# ---------------------------------------------------------------- mac stats
def run(cmd, timeout=8):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.stdout
    except Exception:
        return ""


def parse_top_cpu(text):
    """CPU busy % from macOS top output (uses the last sample)."""
    matches = re.findall(r"CPU usage:\s*([\d.]+)%\s*user,\s*([\d.]+)%\s*sys,\s*([\d.]+)%\s*idle", text)
    if not matches:
        return None
    _user, _sys, idle = (float(x) for x in matches[-1])
    return round(max(0.0, min(100.0, 100.0 - idle)), 1)


def parse_vm_stat(text, total_bytes):
    m = re.search(r"page size of (\d+) bytes", text)
    if not m or not total_bytes:
        return None
    page = int(m.group(1))
    vals = {}
    for line in text.splitlines():
        mm = re.match(r'"?([^:"]+)"?:\s+(\d+)\.', line.strip())
        if mm:
            vals[mm.group(1).strip()] = int(mm.group(2))
    if not vals:
        return None
    # Activity Monitor style "Memory Used" = (anonymous - purgeable) + wired + compressed
    anon = vals.get("Anonymous pages", 0)
    purg = vals.get("Pages purgeable", 0)
    wired = vals.get("Pages wired down", 0)
    comp = vals.get("Pages occupied by compressor", 0)
    if anon:
        used_pages = max(0, anon - purg) + wired + comp
    else:
        used_pages = vals.get("Pages active", 0) + wired + comp
    used = min(total_bytes, used_pages * page)
    return {"used": used, "total": total_bytes}


def parse_pmset_batt(text):
    m = re.search(r"(\d+)%", text)
    if not m:
        return None
    pct = int(m.group(1))
    low = text.lower()
    first = low.split("\n", 1)[0]
    on_ac = "ac power" in first
    status = ""
    sm = re.search(r"\d+%;\s*([^;]+);", low)
    if sm:
        status = sm.group(1).strip()
    if status in ("charging", "discharging", "charged", "finishing charge", "not charging"):
        state = status
    elif on_ac:
        state = "ac"
    else:
        state = "unknown"
    tm = re.search(r"(\d+:\d+) remaining", text)
    return {"percent": pct, "state": state, "on_ac": on_ac, "remaining": tm.group(1) if tm else None}


def parse_df(text):
    lines = [l for l in text.splitlines() if l.strip()]
    if len(lines) < 2:
        return None
    parts = lines[-1].split()
    if len(parts) < 4:
        return None
    try:
        total_k, used_k, avail_k = int(parts[1]), int(parts[2]), int(parts[3])
    except ValueError:
        return None
    return {"total": total_k * 1024, "free": avail_k * 1024, "used": used_k * 1024}


def parse_linux_meminfo(text):
    vals = {}
    for line in text.splitlines():
        m = re.match(r"(\w+):\s+(\d+) kB", line)
        if m:
            vals[m.group(1)] = int(m.group(2)) * 1024
    if "MemTotal" not in vals:
        return None
    avail = vals.get("MemAvailable", vals.get("MemFree", 0))
    return {"used": vals["MemTotal"] - avail, "total": vals["MemTotal"]}


_linux_prev_cpu = None


def linux_cpu():
    global _linux_prev_cpu

    def snap():
        with open("/proc/stat") as f:
            parts = [int(x) for x in f.readline().split()[1:]]
        idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
        return idle, sum(parts)

    try:
        if _linux_prev_cpu is None:
            _linux_prev_cpu = snap()
            time.sleep(0.3)
        idle, total = snap()
        pidle, ptotal = _linux_prev_cpu
        _linux_prev_cpu = (idle, total)
    except Exception:
        return None
    dt = total - ptotal
    if dt <= 0:
        return None
    return round(100.0 * (1 - (idle - pidle) / dt), 1)


def linux_battery():
    base = "/sys/class/power_supply"
    try:
        names = os.listdir(base)
    except Exception:
        return None
    for name in names:
        p = os.path.join(base, name)
        try:
            with open(os.path.join(p, "type")) as f:
                if f.read().strip() != "Battery":
                    continue
            with open(os.path.join(p, "capacity")) as f:
                pct = int(f.read().strip())
            with open(os.path.join(p, "status")) as f:
                st = f.read().strip().lower()
            return {"percent": pct, "state": st, "on_ac": st in ("charging", "full"), "remaining": None}
        except Exception:
            continue
    return None


def collect_stats():
    out = {"platform": platform.system(), "host": socket.gethostname(), "collected_at": time.time()}
    if IS_MAC:
        out["cpu"] = parse_top_cpu(run(["top", "-l", "2", "-n", "0", "-s", "1"]))
        try:
            total = int(run(["sysctl", "-n", "hw.memsize"]).strip() or 0)
        except ValueError:
            total = 0
        out["ram"] = parse_vm_stat(run(["vm_stat"]), total)
        out["battery"] = parse_pmset_batt(run(["pmset", "-g", "batt"]))
        out["disk"] = parse_df(run(["df", "-k", "/System/Volumes/Data"])) or parse_df(run(["df", "-k", "/"]))
        out["uptime_seconds"] = None
        m = re.search(r"sec = (\d+)", run(["sysctl", "-n", "kern.boottime"]))
        if m:
            out["uptime_seconds"] = int(time.time() - int(m.group(1)))
        cores = run(["sysctl", "-n", "hw.ncpu"]).strip()
        out["cores"] = int(cores) if cores.isdigit() else None
    elif IS_WIN:
        out["cpu"] = winplat.cpu()
        out["ram"] = winplat.ram()
        out["battery"] = winplat.battery()
        d = shutil.disk_usage(os.environ.get("SystemDrive", "C:") + "\\")
        out["disk"] = {"total": d.total, "free": d.free, "used": d.used}
        out["uptime_seconds"] = winplat.uptime_seconds()
        out["cores"] = os.cpu_count()
    else:
        out["cpu"] = linux_cpu()
        try:
            with open("/proc/meminfo") as f:
                out["ram"] = parse_linux_meminfo(f.read())
        except Exception:
            out["ram"] = None
        out["battery"] = linux_battery()
        try:
            st = os.statvfs("/")
            out["disk"] = {"total": st.f_blocks * st.f_frsize, "free": st.f_bavail * st.f_frsize,
                           "used": (st.f_blocks - st.f_bfree) * st.f_frsize}
        except Exception:
            out["disk"] = None
        try:
            with open("/proc/uptime") as f:
                out["uptime_seconds"] = int(float(f.read().split()[0]))
        except Exception:
            out["uptime_seconds"] = None
        out["cores"] = os.cpu_count()
    try:
        out["load"] = [round(x, 2) for x in os.getloadavg()]
    except Exception:
        out["load"] = None
    return out


class StatsCache:
    """Collects in a background thread: macOS `top` needs over a second, which must not delay approvals."""
    FRESH = 2.5
    USABLE = 10

    def __init__(self):
        self.cond = threading.Condition()
        self.data = None
        self.at = 0
        self.busy = False

    def _age(self):
        return time.time() - self.at

    def _refresh(self):
        data = None
        try:
            data = collect_stats()
        finally:
            with self.cond:
                if data is not None:
                    self.data, self.at = data, time.time()
                self.busy = False
                self.cond.notify_all()

    def get(self, wait=True):
        """Latest stats. With wait=False returns None instead of blocking when nothing recent exists."""
        with self.cond:
            if self._age() > self.FRESH and not self.busy:
                self.busy = True
                threading.Thread(target=self._refresh, daemon=True).start()
            if wait and self._age() > self.USABLE:
                self.cond.wait_for(lambda: not self.busy, timeout=15)
            return self.data if self._age() <= self.USABLE else None


STATS = StatsCache()


# ---------------------------------------------------------------- button board (shortcuts)
# Buttons are defined ONLY in ~/.shortpal/shortcuts.json on this computer.
# The phone can list UI metadata and ask to run a button by id. It can never send
# a command or edit buttons; editing is local-only via Studio (/api/admin/*), CLI, or disk.
SHORTCUTS_PATH = os.path.join(HOME, "shortcuts.json")
DRY_RUN = os.environ.get("SHORTPAL_DRY_RUN") == "1"
SHORTCUT_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")
ZOOM_ACTIONS = (
    "zoom_mute", "zoom_video", "zoom_share", "zoom_share_pause",
    "zoom_chat", "zoom_participants", "zoom_hand", "zoom_view", "zoom_reactions",
    "zoom_invite", "zoom_camera", "zoom_fullscreen", "zoom_record",
    "zoom_slide_next", "zoom_slide_prev",
)
TEAMS_ACTIONS = (
    "teams_mute", "teams_video", "teams_share", "teams_hand", "teams_lobby",
)
ALLOWED_ACTIONS = (
    "media_play_pause", "media_next", "media_prev",
    "volume_mute", "volume_up", "volume_down",
    "toggle_dark_mode", "screenshot", "lock_screen", "screen_peek",
    "open_app", "open_url", "whatsapp", "mailto",
) + ZOOM_ACTIONS + TEAMS_ACTIONS
LINK_ACTIONS = ("open_url", "whatsapp", "mailto")
BUTTON_SIZES = ("1x1", "2x1", "1x2", "2x2")
DEFAULT_SHORTCUTS = [
    {"id": "claude_app", "label": "Claude", "icon": "✳️", "color": "#d97757", "group": "Apps", "action": "open_app", "app": "Claude"},
    {"id": "mail", "label": "Mail", "icon": "📧", "color": "#388bfd", "group": "Apps", "action": "open_app", "app": "Mail"},
    {"id": "calendar", "label": "Calendar", "icon": "📅", "color": "#da3633", "group": "Apps", "action": "open_app", "app": "Calendar"},
    {"id": "notes", "label": "Notes", "icon": "📝", "color": "#d29922", "group": "Apps", "action": "open_app", "app": "Notes"},
    {"id": "terminal", "label": "Terminal", "icon": "💻", "color": "#8b949e", "group": "Apps", "action": "open_app", "app": "Terminal"},
    {"id": "finder", "label": "Finder", "icon": "🗂️", "color": "#388bfd", "group": "Apps", "action": "open_app", "app": "Finder"},
    {"id": "claude", "label": "Claude Web", "icon": "✳️", "color": "#d97757", "group": "Links", "action": "open_url", "url": "https://claude.ai"},
    {"id": "gmail", "label": "Gmail", "icon": "✉️", "color": "#da3633", "group": "Links", "action": "open_url", "url": "https://mail.google.com"},
    {"id": "google_calendar", "label": "Google Calendar", "icon": "🗓️", "color": "#388bfd", "group": "Links", "action": "open_url", "url": "https://calendar.google.com"},
    {"id": "github", "label": "GitHub", "icon": "🐙", "color": "#8957e5", "group": "Links", "action": "open_url", "url": "https://github.com"},
]
# the closest Windows app for each Mac app in the starter sets (here and in bin/shortpal)
WINDOWS_APPS = {"Mail": "Outlook", "Notes": "Notepad", "Finder": "File Explorer", "Safari": "Microsoft Edge",
                "Messages": "Phone Link"}


def localize_app(b):
    """Starter button adjusted to this computer."""
    b = dict(b)
    new = WINDOWS_APPS.get(b.get("app")) if IS_WIN else None
    if new:
        if b["label"] == b["app"]:
            b["label"] = new
        b["app"] = new
    return b


DEFAULT_SHORTCUTS = [localize_app(b) for b in DEFAULT_SHORTCUTS]


def ensure_shortcuts_file():
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    if not os.path.exists(SHORTCUTS_PATH):
        fd = os.open(SHORTCUTS_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"buttons": DEFAULT_SHORTCUTS}, f, ensure_ascii=False, indent=2)
            f.write("\n")
    try:
        os.chmod(SHORTCUTS_PATH, 0o600)
    except OSError:
        pass


def _clean_text(v, n, default=""):
    if not isinstance(v, str):
        return default
    v = "".join(ch for ch in v if ch.isprintable()).strip()
    return v[:n] if v else default


def validate_button(b):
    """Return a normalized button dict, or None if invalid."""
    if not isinstance(b, dict):
        return None
    bid = b.get("id")
    action = b.get("action")
    if not isinstance(bid, str) or not SHORTCUT_ID_RE.fullmatch(bid):
        return None
    if action not in ALLOWED_ACTIONS:
        return None
    out = {
        "id": bid,
        "label": _clean_text(b.get("label"), 40, bid),
        "icon": _clean_text(b.get("icon"), 8, "🔘"),
        "color": b.get("color") if isinstance(b.get("color"), str) and re.fullmatch(r"#[0-9a-fA-F]{6}", b.get("color")) else "#388bfd",
        "group": _clean_text(b.get("group"), 30, ""),
        "action": action,
        "size": b.get("size") if b.get("size") in BUTTON_SIZES else "1x1",
    }
    if action == "open_app":
        app = b.get("app")
        if not isinstance(app, str) or not valid_app_name(app):
            return None
        out["app"] = app
    if action == "open_url":
        url = b.get("url")
        if not isinstance(url, str) or not valid_url(url):
            return None
        out["url"] = url
    if action == "whatsapp":
        phone = b.get("phone")
        if isinstance(phone, (int,)) and not isinstance(phone, bool):
            phone = str(phone)
        if isinstance(phone, str):
            phone = re.sub(r"[\s\-()+]", "", phone.strip().lstrip("+")) if re.fullmatch(r"[+0-9\s\-()]+", phone.strip() or "x") else phone
        if not valid_phone(phone):
            return None
        out["phone"] = phone
        msg = b.get("message", "")
        if msg is None:
            msg = ""
        if not isinstance(msg, str) or len(msg) > 500 or any((not ch.isprintable()) and ch != "\n" for ch in msg):
            return None
        out["message"] = msg
    if action == "mailto":
        email = b.get("email")
        if not valid_email(email):
            return None
        out["email"] = email
        subj = b.get("subject", "")
        if subj is None:
            subj = ""
        if not isinstance(subj, str) or len(subj) > 200 or any(not ch.isprintable() for ch in subj):
            return None
        out["subject"] = subj
    return out


def valid_app_name(app):
    app = app.strip()
    if not app or len(app) > 100 or app.startswith("-"):
        return False
    if any(c in app for c in "/\\:") or any(not c.isprintable() for c in app):
        return False
    return True


def valid_url(url):
    if len(url) > 2000 or any(c.isspace() or not c.isprintable() for c in url):
        return False
    try:
        u = urlparse(url)
    except Exception:
        return False
    return u.scheme in ("http", "https") and bool(u.netloc)


def load_shortcuts():
    """Read and validate buttons from disk (re-read each time so local edits apply)."""
    ensure_shortcuts_file()
    try:
        with open(SHORTCUTS_PATH, encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return [], "shortcuts.json is not valid JSON"
    items = data.get("buttons") if isinstance(data, dict) else data
    if not isinstance(items, list):
        return [], "shortcuts.json must contain a 'buttons' list"
    out, seen, skipped = [], set(), 0
    for b in items[:60]:
        v = validate_button(b)
        if v is None or v["id"] in seen:
            skipped += 1
            continue
        seen.add(v["id"])
        out.append(v)
    return out, ("%d invalid button(s) skipped" % skipped if skipped else None)


def public_button(b):
    return {k: b[k] for k in ("id", "label", "icon", "color", "group", "size")}


OSA_PLAY_PAUSE = '''
if application "Spotify" is running then
  tell application "Spotify" to playpause
else
  tell application "Music" to playpause
end if'''
OSA_NEXT = '''
if application "Spotify" is running then
  tell application "Spotify" to next track
else
  tell application "Music" to next track
end if'''
OSA_PREV = '''
if application "Spotify" is running then
  tell application "Spotify" to previous track
else
  tell application "Music" to previous track
end if'''
OSA_MUTE = 'set volume output muted (not (output muted of (get volume settings)))'
OSA_VOL_UP = 'set volume output volume ((output volume of (get volume settings)) + 10)'
OSA_VOL_DOWN = 'set volume output volume ((output volume of (get volume settings)) - 10)'
OSA_DARK = 'tell application "System Events" to tell appearance preferences to set dark mode to not dark mode'
# macOS virtual key codes for the fixed Zoom / Teams shortcuts.
MAC_KEYCODES = {
    "a": 0x00, "s": 0x01, "f": 0x03, "h": 0x04, "v": 0x09, "w": 0x0D, "e": 0x0E, "r": 0x0F,
    "y": 0x10, "t": 0x11, "o": 0x1F, "u": 0x20, "i": 0x22, "k": 0x28, "n": 0x2D, "m": 0x2E,
    "left": 0x7B, "right": 0x7C,
}
MAC_MOD_FLAGS = {
    "shift down": 0x00020000,
    "control down": 0x00040000,
    "option down": 0x00080000,
    "command down": 0x00100000,
}

# Official Zoom Workplace shortcuts. The phone never sends keys; each action is a fixed script.
ZOOM_MAC = {
    "zoom_mute": ("a", "command down, shift down"),
    "zoom_video": ("v", "command down, shift down"),
    "zoom_share": ("s", "command down, shift down"),
    "zoom_share_pause": ("t", "command down, shift down"),
    "zoom_chat": ("h", "command down, shift down"),
    "zoom_participants": ("u", "command down"),
    "zoom_hand": ("y", "option down"),
    "zoom_view": ("w", "command down, shift down"),
    "zoom_reactions": ("y", "command down, shift down"),
    "zoom_invite": ("i", "command down"),
    "zoom_camera": ("n", "command down, shift down"),
    "zoom_fullscreen": ("f", "command down, shift down"),
    "zoom_record": ("r", "command down, shift down"),
}

# Official Keynote / PowerPoint / Zoom slide-control keys. Do not focus Zoom:
# the slideshow window must keep focus while the screen is shared.
ZOOM_SLIDE_MAC = {
    "zoom_slide_next": "right",
    "zoom_slide_prev": "left",
}


def zoom_mac_script(action):
    key, mods = ZOOM_MAC[action]
    return (
        'tell application "System Events"\n'
        '  if not (exists process "zoom.us") then error "Zoom is not running"\n'
        'end tell\n'
        'tell application "zoom.us" to activate\n'
        'delay 0.2\n'
        'tell application "System Events" to key code %d using {%s}'
    ) % (MAC_KEYCODES[key], mods)


def zoom_slide_script(action):
    key = ZOOM_SLIDE_MAC[action]
    return (
        'tell application "System Events"\n'
        '  if not (exists process "zoom.us") then error "Zoom is not running"\n'
        'end tell\n'
        'if application "Keynote" is running then\n'
        '  tell application "Keynote" to activate\n'
        'else if application "Microsoft PowerPoint" is running then\n'
        '  tell application "Microsoft PowerPoint" to activate\n'
        'end if\n'
        'delay 0.2\n'
        'tell application "System Events" to key code %d'
    ) % MAC_KEYCODES[key]


# Official Microsoft Teams desktop meeting shortcuts. Chat and participants have no published shortcut.
TEAMS_MAC = {
    "teams_mute": ("m", "command down, shift down"),
    "teams_video": ("o", "command down, shift down"),
    "teams_share": ("e", "command down, shift down"),
    "teams_hand": ("k", "command down, shift down"),
    "teams_lobby": ("y", "command down, shift down"),
}


def teams_mac_script(action):
    key, mods = TEAMS_MAC[action]
    return (
        'tell application "System Events"\n'
        '  if not (exists process "MSTeams") then error "Teams is not running"\n'
        'end tell\n'
        'tell application id "com.microsoft.teams2" to activate\n'
        'delay 0.2\n'
        'tell application "System Events" to key code %d using {%s}'
    ) % (MAC_KEYCODES[key], mods)


def build_command(b):
    """Map a validated button to a fixed argv list. Never uses a shell."""
    a = b["action"]
    if a == "media_play_pause":
        return ["osascript", "-e", OSA_PLAY_PAUSE]
    if a == "media_next":
        return ["osascript", "-e", OSA_NEXT]
    if a == "media_prev":
        return ["osascript", "-e", OSA_PREV]
    if a == "volume_mute":
        return ["osascript", "-e", OSA_MUTE]
    if a == "volume_up":
        return ["osascript", "-e", OSA_VOL_UP]
    if a == "volume_down":
        return ["osascript", "-e", OSA_VOL_DOWN]
    if a == "toggle_dark_mode":
        return ["osascript", "-e", OSA_DARK]
    if a == "screenshot":
        desktop = Path.home() / "Desktop"
        target_dir = desktop if desktop.is_dir() else Path.home()
        stamp = time.strftime("%Y%m%d-%H%M%S")
        path = target_dir / ("screenshot-%s.png" % stamp)
        i = 1
        while path.exists():  # never overwrite an existing file
            path = target_dir / ("screenshot-%s-%d.png" % (stamp, i))
            i += 1
        return ["screencapture", "-x", str(path)]
    if a == "lock_screen":
        return ["pmset", "displaysleepnow"]
    if a == "open_app":
        return ["open", "-a", b["app"]]
    if a == "open_url":
        return ["open", b["url"]]
    if a == "whatsapp":
        url = "https://wa.me/" + b["phone"]
        if b.get("message"):
            url += "?text=" + quote(b["message"], safe="")
        return ["open", url]
    if a == "mailto":
        url = "mailto:" + quote(b["email"], safe="@")
        if b.get("subject"):
            url += "?subject=" + quote(b["subject"], safe="")
        return ["open", url]
    if a in ZOOM_MAC:
        return ["osascript", "-e", zoom_mac_script(a)]
    if a in ZOOM_SLIDE_MAC:
        return ["osascript", "-e", zoom_slide_script(a)]
    if a in TEAMS_MAC:
        return ["osascript", "-e", teams_mac_script(a)]
    return None


def build_windows_command(b):
    """Same contract as build_command: a validated button becomes one fixed (kind, value) pair."""
    a = b["action"]
    if a == "open_app":
        return ["open_app", b["app"]]
    if a in LINK_ACTIONS:
        return ["startfile", build_command(b)[1]]
    if a in ("toggle_dark_mode", "lock_screen"):
        return [a, ""]
    return ["keys", a] if a in ALLOWED_ACTIONS else None


def platform_command(b):
    if IS_WIN:
        return build_windows_command(b)
    argv = build_command(b)
    if IS_MAC or DRY_RUN:
        return argv
    return ["xdg-open", argv[1]] if b["action"] in LINK_ACTIONS else None


RUN_LOCK = threading.Lock()
MEETING_LOCK = threading.Lock()
LAST_RUN = {}


def mac_ax_trusted():
    """True when this Python process may send keystrokes."""
    if not IS_MAC:
        return False
    try:
        appserv = ctypes.cdll.LoadLibrary(ctypes.util.find_library("ApplicationServices"))
        appserv.AXIsProcessTrusted.restype = ctypes.c_bool
        return bool(appserv.AXIsProcessTrusted())
    except Exception:
        return False


def mac_screen_capture_ok():
    """True when this process may capture the screen."""
    if not IS_MAC:
        return False
    try:
        cg = ctypes.cdll.LoadLibrary(ctypes.util.find_library("CoreGraphics"))
        cg.CGPreflightScreenCaptureAccess.restype = ctypes.c_bool
        return bool(cg.CGPreflightScreenCaptureAccess())
    except Exception:
        return False


def mac_request_screen_capture():
    """Ask macOS to show the Screen Recording prompt for this process."""
    if not IS_MAC:
        return False
    try:
        cg = ctypes.cdll.LoadLibrary(ctypes.util.find_library("CoreGraphics"))
        cg.CGRequestScreenCaptureAccess.restype = ctypes.c_bool
        return bool(cg.CGRequestScreenCaptureAccess())
    except Exception:
        return False


def mac_post_shortcut(key, mods):
    """Send one fixed shortcut from this process. Requires Accessibility for Python."""
    cg = ctypes.cdll.LoadLibrary(ctypes.util.find_library("CoreGraphics"))
    cf = ctypes.cdll.LoadLibrary(ctypes.util.find_library("CoreFoundation"))
    cg.CGEventCreateKeyboardEvent.restype = ctypes.c_void_p
    cg.CGEventCreateKeyboardEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint16, ctypes.c_bool]
    cg.CGEventSetFlags.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    cg.CGEventPost.argtypes = [ctypes.c_uint32, ctypes.c_void_p]
    cf.CFRelease.argtypes = [ctypes.c_void_p]
    flags = 0
    if mods:
        for part in mods.split(","):
            part = part.strip()
            if part:
                flags |= MAC_MOD_FLAGS[part]
    code = MAC_KEYCODES[key]
    for down in (True, False):
        ev = cg.CGEventCreateKeyboardEvent(None, code, down)
        if not ev:
            return False
        cg.CGEventSetFlags(ev, flags)
        cg.CGEventPost(0, ev)  # kCGHIDEventTap
        cf.CFRelease(ev)
    return True


def run_mac_meeting(kind, action):
    """Focus Zoom or Teams and send one official shortcut. Does not use osascript keystrokes."""
    table = ZOOM_MAC if kind == "zoom" else TEAMS_MAC
    proc = "zoom.us" if kind == "zoom" else "MSTeams"
    opener = ["open", "-a", "zoom.us"] if kind == "zoom" else ["open", "-b", "com.microsoft.teams2"]
    missing = "Zoom is not running" if kind == "zoom" else "Teams is not running"
    if action not in table:
        return False, "unsupported action"
    with MEETING_LOCK:
        return _run_mac_meeting_locked(kind, action, table, proc, opener, missing)


def _run_mac_meeting_locked(kind, action, table, proc, opener, missing):
    try:
        running = subprocess.run(["pgrep", "-x", proc], capture_output=True, text=True, timeout=5)
    except Exception as e:
        return False, type(e).__name__
    if running.returncode != 0:
        return False, missing
    if not mac_ax_trusted():
        return False, "Python needs Accessibility permission to control Zoom and Teams"
    try:
        subprocess.run(opener, capture_output=True, text=True, timeout=5)
    except Exception as e:
        return False, type(e).__name__
    time.sleep(0.25)
    key, mods = table[action]
    if not mac_post_shortcut(key, mods):
        return False, "could not send shortcut"
    return True, "ok"


def run_mac_slide(action):
    """Advance a shared slideshow. Keep focus on Keynote or PowerPoint, never Zoom."""
    if action not in ZOOM_SLIDE_MAC:
        return False, "unsupported action"
    with MEETING_LOCK:
        return _run_mac_slide_locked(action)


def _mac_process_running(name):
    running = subprocess.run(["pgrep", "-x", name], capture_output=True, text=True, timeout=5)
    return running.returncode == 0


def _run_mac_slide_locked(action):
    try:
        if not _mac_process_running("zoom.us"):
            return False, "Zoom is not running"
    except Exception as e:
        return False, type(e).__name__
    if not mac_ax_trusted():
        return False, "Python needs Accessibility permission to control Zoom and Teams"
    for proc, opener in (
        ("Keynote", ["open", "-a", "Keynote"]),
        ("Microsoft PowerPoint", ["open", "-a", "Microsoft PowerPoint"]),
    ):
        try:
            if _mac_process_running(proc):
                subprocess.run(opener, capture_output=True, text=True, timeout=5)
                time.sleep(0.25)
                break
        except Exception as e:
            return False, type(e).__name__
    if not mac_post_shortcut(ZOOM_SLIDE_MAC[action], ""):
        return False, "could not send shortcut"
    return True, "ok"


def run_shortcut(b):
    argv = platform_command(b)
    if not argv:
        return False, "not supported on this computer"
    if DRY_RUN:
        try:
            with open(os.path.join(HOME, "shortcuts-dryrun.log"), "a", encoding="utf-8") as f:
                f.write(json.dumps({"id": b["id"], "argv0": argv[0], "argc": len(argv), "target": argv[-1] if argv[0] in ("open", "startfile", "open_app") else None}, ensure_ascii=False) + "\n")
        except OSError:
            pass
        return True, "dry-run"
    if IS_MAC and b["action"] in ZOOM_SLIDE_MAC:
        return run_mac_slide(b["action"])
    if IS_MAC and b["action"] in ZOOM_MAC:
        return run_mac_meeting("zoom", b["action"])
    if IS_MAC and b["action"] in TEAMS_MAC:
        return run_mac_meeting("teams", b["action"])
    if IS_WIN:
        try:
            return winplat.run_action(argv)
        except Exception as e:
            return False, type(e).__name__
    return run_argv(argv)


def run_argv(argv, timeout=15):
    try:
        p = subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return False, "timeout"
    except Exception as e:
        return False, type(e).__name__
    if p.returncode != 0:
        err = (p.stderr or "").strip().splitlines()
        return False, clip(err[-1] if err else "exit %d" % p.returncode, 160)
    return True, "ok"


PEEK_DRY_IMAGE = "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"
PEEK_APP = "/Applications/ShortPal.app"


def peek_command(path):
    """Launch the ShortPal app so macOS attributes Screen Recording to ShortPal, not Python."""
    return ["open", "-W", "-n", PEEK_APP, "--args", "peek", path]


def open_studio_on_computer():
    """Open the local pairing page, which already has the Studio button. Never return its contents."""
    if DRY_RUN:
        return True, "dry-run"
    pair = os.path.join(HOME, "pair.html")
    if not os.path.isfile(pair):
        try:
            write_pair_file(PORT)
        except Exception:
            return False, "could not open Studio"
    if IS_MAC:
        return run_argv(["open", pair])
    if IS_WIN:
        try:
            os.startfile(pair)
            return True, "ok"
        except Exception as e:
            return False, type(e).__name__
    return False, "not supported on this computer"


def screen_peek():
    """One JPEG of the main display as a data URL; the file never outlives this call."""
    if DRY_RUN:
        return True, "dry-run", PEEK_DRY_IMAGE
    if not IS_MAC:
        return False, "not supported on this computer", None
    if not os.path.isdir(PEEK_APP):
        return False, "ShortPal app missing", None
    with tempfile.TemporaryDirectory(prefix="shortpal-peek-") as d:
        path = os.path.join(d, "peek.jpg")
        ok, msg = run_argv(peek_command(path), timeout=60)
        err_path = path + ".err"
        if os.path.isfile(err_path):
            try:
                with open(err_path, encoding="utf-8") as f:
                    msg = f.read().strip() or msg
            except OSError:
                pass
            ok = False
        if not ok:
            if "Screen Recording" in (msg or "") or "could not create image from display" in (msg or ""):
                return False, "Screen Recording permission required", None
            return False, msg, None
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            data = b""
    if not data:
        return False, "no image", None
    return True, "ok", "data:image/jpeg;base64," + base64.b64encode(data).decode("ascii")


# ---------------------------------------------------------------- studio: config, logo, admin helpers
CONFIG_PATH = os.path.join(HOME, "config.json")
LOGO_TYPES = {"png": "image/png", "jpg": "image/jpeg", "webp": "image/webp"}
MAX_LOGO = 1024 * 1024
DEFAULT_CONFIG = {
    "title": "ShortPal",
    "subtitle": "",
    "accent": "#388bfd",
    "columns": 2,
    "scale": "normal",
    "screensaver_minutes": 3,
}
CONFIG_REV = 0


def _write_private(path, data_bytes):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data_bytes)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def validate_config(c, base=None):
    """Return (config, error). Unknown keys are ignored."""
    out = dict(base or DEFAULT_CONFIG)
    if not isinstance(c, dict):
        return None, "config must be an object"
    if "title" in c:
        out["title"] = _clean_text(c.get("title"), 40, "ShortPal")
    if "subtitle" in c:
        out["subtitle"] = _clean_text(c.get("subtitle"), 80, "")
    if "accent" in c:
        a = c.get("accent")
        if not (isinstance(a, str) and re.fullmatch(r"#[0-9a-fA-F]{6}", a)):
            return None, "accent must be a #RRGGBB color"
        out["accent"] = a.lower()
    if "columns" in c:
        try:
            cols = int(c.get("columns"))
        except Exception:
            return None, "columns must be 2, 3 or 4"
        if cols not in (2, 3, 4):
            return None, "columns must be 2, 3 or 4"
        out["columns"] = cols
    if "scale" in c:
        if c.get("scale") not in ("compact", "normal", "large"):
            return None, "scale must be compact, normal or large"
        out["scale"] = c["scale"]
    if "screensaver_minutes" in c:
        try:
            m = int(c.get("screensaver_minutes"))
        except Exception:
            return None, "screensaver_minutes must be 0, 1, 3 or 5"
        if m not in (0, 1, 3, 5):
            return None, "screensaver_minutes must be 0, 1, 3 or 5"
        out["screensaver_minutes"] = m
    return out, None


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            saved = json.load(f)
        merged, err = validate_config(saved, cfg)
        if merged:
            cfg = merged
    except FileNotFoundError:
        pass
    except Exception:
        pass
    return cfg


def save_config(cfg):
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    _write_private(CONFIG_PATH, (json.dumps(cfg, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


def logo_path():
    for ext in LOGO_TYPES:
        p = os.path.join(HOME, "logo." + ext)
        if os.path.isfile(p):
            return p, LOGO_TYPES[ext]
    return None, None


def detect_image(data):
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None


def save_logo(data):
    ext = detect_image(data)
    if not ext:
        return None
    clear_logo()
    _write_private(os.path.join(HOME, "logo." + ext), data)
    return ext


def clear_logo():
    removed = False
    for ext in LOGO_TYPES:
        p = os.path.join(HOME, "logo." + ext)
        if os.path.isfile(p):
            os.remove(p)
            removed = True
    return removed


def logo_version():
    p, _ = logo_path()
    if not p:
        return None
    st = os.stat(p)
    return "%d-%d" % (int(st.st_mtime), st.st_size)


def public_config():
    cfg = load_config()
    cfg["logo"] = logo_version()
    cfg["rev"] = CONFIG_REV
    return cfg


def notify_config_updated():
    global CONFIG_REV
    with LOCK:
        CONFIG_REV += 1
        bump()


def list_installed_apps():
    if IS_WIN:
        return sorted({n for n in winplat.installed_app_names() if valid_app_name(n)}, key=str.lower)
    names = set()
    roots = ["/Applications", "/System/Applications", "/System/Applications/Utilities",
             "/Applications/Utilities", str(Path.home() / "Applications")]
    for root in roots:
        for depth in ("*.app", "*/*.app"):
            try:
                for p in Path(root).glob(depth):
                    n = p.name[:-4]
                    if n and valid_app_name(n):
                        names.add(n)
            except Exception:
                continue
    if "Finder" not in names and IS_MAC:
        names.add("Finder")
    return sorted(names, key=str.lower)


def save_shortcuts(buttons):
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    _write_private(SHORTCUTS_PATH, (json.dumps({"buttons": buttons}, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


def rotate_token():
    """Create a new token, invalidating all paired devices; regenerate pair.html."""
    global TOKEN, SESSION_VALUE
    new = secrets.token_hex(32)
    _write_private(TOKEN_PATH, (new + "\n").encode())
    TOKEN = new
    SESSION_VALUE = session_value(TOKEN)
    write_pair_file(PORT)
    with LOCK:
        bump()


def is_loopback(addr):
    if addr in ("127.0.0.1", "::1"):
        return True
    return addr.startswith("127.") or addr == "::ffff:127.0.0.1"


def valid_phone(p):
    return isinstance(p, str) and re.fullmatch(r"[0-9]{7,15}", p) is not None


def valid_email(e):
    return (isinstance(e, str) and len(e) <= 254
            and re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}", e) is not None)


# ---------------------------------------------------------------- pairing page
def lan_ip():
    if IS_MAC:
        for iface in ("en0", "en1"):
            ip = run(["ipconfig", "getifaddr", iface]).strip()
            if ip:
                return ip
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def local_hostname():
    """Return macOS Bonjour hostname (e.g. 'MyMac.local'), or None if unavailable."""
    if IS_MAC:
        name = run(["scutil", "--get", "LocalHostName"]).strip()
        if name and re.fullmatch(r"[A-Za-z0-9-]+", name):
            return name + ".local"
    return None


def write_pair_file(port):
    """Write a local-only pair.html (chmod 600) containing the QR code with the token."""
    with open(os.path.join(HERE, "vendor", "qrcode.js"), encoding="utf-8") as f:
        lib = f.read()
    ip = lan_ip()
    mdns = local_hostname()
    ip_url = "http://%s:%d/pair?token=%s" % (ip, port, TOKEN)
    local_url = ("http://%s:%d/pair?token=%s" % (mdns, port, TOKEN)) if mdns else None
    pair_code = ensure_pair_code()
    html = """<!doctype html>
<html lang="en" dir="ltr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Pair ShortPal</title>
<style>
 body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:#0b0f14;color:#e6edf3;display:flex;flex-direction:column;align-items:center;padding:32px}
 h1{font-size:24px;margin:0 0 8px} p{color:#9aa7b4;max-width:520px;text-align:center;line-height:1.5}
 #qr{background:#fff;padding:18px;border-radius:16px;margin:14px 0} #qr svg{display:block;width:320px;height:320px}
 code{direction:ltr;unicode-bidi:embed;background:#161b22;padding:2px 6px;border-radius:6px}
 .warn{color:#f0b429;font-size:14px}
 .mode{display:flex;gap:8px;margin-top:8px}
 .mode button{font:inherit;font-size:13px;background:#161b22;color:#9aa7b4;border:1px solid #263140;border-radius:999px;padding:6px 14px;cursor:pointer}
 .mode button.on{background:#388bfd;border-color:#388bfd;color:#fff;font-weight:700}
 a.studio{display:inline-block;margin-top:14px;background:#388bfd;color:#fff;text-decoration:none;font-weight:700;font-size:18px;padding:14px 26px;border-radius:14px}
 .logo{width:72px;height:72px;border-radius:18px;display:block;margin:0 0 12px}
 .code{font-size:32px;letter-spacing:.22em;font-weight:800;margin:8px 0 0;direction:ltr}
</style></head><body>
<img class="logo" src="http://127.0.0.1:__PORT__/icon-180.png" alt="">
<h1 id="tTitle">Pair your phone</h1>
<p id="tDesc">Scan this QR code with your phone camera (on the same Wi-Fi). The scan opens Safari. The Home Screen app needs the pairing code below.</p>
<p id="tCodeLabel">Home Screen pairing code</p>
<p class="code" id="pairCode">__PAIR_CODE__</p>
<div class="mode" id="modeBar" hidden>
  <button type="button" id="btnLocal" class="on">Computer name (.local)</button>
  <button type="button" id="btnIp">IP</button>
</div>
<div id="qr"></div>
<p><span id="tAddr">Server address:</span> <code id="hostCode">__HOST__</code></p>
<p class="warn" id="tWarn">This file contains your access key. Do not share it or send screenshots of it.</p>
<a class="studio" id="tStudio" href="__STUDIO__">Open local Studio editor</a>
<p id="tStudioNote">Studio opens only on this computer and lets you edit buttons, branding and display settings.</p>
<script>__LIB__</script>
<script>
(function(){
  var isHe = /^he\\b|^iw\\b/i.test(navigator.language || '');
  if (isHe) {
    document.documentElement.lang = 'he';
    document.documentElement.dir = 'rtl';
    document.title = 'צימוד ShortPal';
    document.getElementById('tTitle').textContent = 'צימוד הטלפון לפאנל';
    document.getElementById('tDesc').textContent = 'סרוק את הקוד במצלמת הטלפון (כשהוא באותה רשת Wi-Fi). הסריקה פותחת את Safari. אפליקציית מסך הבית צריכה את קוד הצימוד שלמטה.';
    document.getElementById('tCodeLabel').textContent = 'קוד צימוד לאפליקציית מסך הבית';
    document.getElementById('tAddr').textContent = 'כתובת השרת:';
    document.getElementById('tWarn').textContent = 'הקובץ הזה מכיל את מפתח הגישה. אל תשתף אותו ואל תשלח צילום שלו.';
    document.getElementById('tStudio').textContent = 'פתח פאנל עריכה מקומי';
    document.getElementById('tStudioNote').textContent = 'פאנל העריכה (Studio) נפתח רק על המחשב הזה, ומאפשר לשנות כפתורים, מיתוג ותצוגה.';
    document.getElementById('btnLocal').textContent = 'שם המחשב (.local)';
    document.getElementById('btnIp').textContent = 'כתובת IP';
  }
  var ipUrl = __IP_URL__, ipHost = __IP_HOST__;
  var localUrl = __LOCAL_URL__, localHost = __LOCAL_HOST__;
  function draw(url, host){
    var qr = qrcode(0, 'M');
    qr.addData(url);
    qr.make();
    document.getElementById('qr').innerHTML = qr.createSvgTag({cellSize: 8, margin: 0, scalable: true});
    document.getElementById('hostCode').textContent = host;
  }
  if (localUrl) {
    document.getElementById('modeBar').hidden = false;
    var bL = document.getElementById('btnLocal'), bI = document.getElementById('btnIp');
    bL.onclick = function(){ bL.className = 'on'; bI.className = ''; draw(localUrl, localHost); };
    bI.onclick = function(){ bI.className = 'on'; bL.className = ''; draw(ipUrl, ipHost); };
    draw(localUrl, localHost);
  } else {
    draw(ipUrl, ipHost);
  }
})();
</script>
</body></html>"""
    html = html.replace("__LIB__", lib.replace("</scr" + "ipt", "<\\/scr" + "ipt"))
    html = html.replace("__IP_URL__", json.dumps(ip_url))
    html = html.replace("__IP_HOST__", json.dumps("%s:%d" % (ip, port)))
    html = html.replace("__LOCAL_URL__", json.dumps(local_url))
    html = html.replace("__LOCAL_HOST__", json.dumps(("%s:%d" % (mdns, port)) if mdns else None))
    html = html.replace("__HOST__", ("%s:%d" % (mdns, port)) if mdns else ("%s:%d" % (ip, port)))
    html = html.replace("__PORT__", str(port))
    html = html.replace("__PAIR_CODE__", pair_code)
    studio_url = "http://127.0.0.1:%d/pair?token=%s&next=/studio" % (port, TOKEN)
    html = html.replace("__STUDIO__", studio_url.replace("&", "&amp;").replace('"', "&quot;"))
    path = os.path.join(HOME, "pair.html")
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(html)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    return path, ip


# ---------------------------------------------------------------- HTTP
LOCKED_PAGE = """<!doctype html>
<html lang="en" dir="ltr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#0b0f14">
<title>ShortPal</title>
<style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#0b0f14;color:#e6edf3;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:24px;box-sizing:border-box}
.c{max-width:380px;text-align:center}h1{font-size:22px}p{color:#9aa7b4;line-height:1.6}code{direction:ltr;unicode-bidi:embed;background:#161b22;padding:2px 6px;border-radius:6px;color:#e6edf3}.lock{width:72px;height:72px;border-radius:18px;display:block;margin:0 auto 12px}
form{margin-top:18px;display:grid;gap:8px}label{font-size:13px;color:#9aa7b4}input{font:inherit;font-size:22px;letter-spacing:.18em;text-align:center;text-transform:uppercase;background:#161b22;color:#e6edf3;border:1px solid #263140;border-radius:12px;padding:12px}button{font:inherit;font-weight:700;background:#388bfd;color:#fff;border:0;border-radius:12px;padding:12px}</style></head>
<body><div class="c"><img class="lock" src="/icon-180.png" alt=""><h1>Panel locked</h1>
<p>To pair this device, open <b>pair.html</b> in <code>__HOME__</code> on your computer and scan the QR code with your phone camera.</p>
<p>The Home Screen app does not share the Safari login. Open ShortPal from the Home Screen and enter the pairing code shown on the computer.</p>
<form method="post" action="/pair-code">
<label for="code">Pairing code</label>
<input id="code" name="code" maxlength="12" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false">
<button type="submit">Connect this app</button>
</form>
</div></body></html>"""

LOCKED_PAGE_HE = """<!doctype html>
<html lang="he" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="theme-color" content="#0b0f14">
<title>ShortPal</title>
<style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#0b0f14;color:#e6edf3;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:24px;box-sizing:border-box}
.c{max-width:380px;text-align:center}h1{font-size:22px}p{color:#9aa7b4;line-height:1.6}code{direction:ltr;unicode-bidi:embed;background:#161b22;padding:2px 6px;border-radius:6px;color:#e6edf3}.lock{width:72px;height:72px;border-radius:18px;display:block;margin:0 auto 12px}
form{margin-top:18px;display:grid;gap:8px}label{font-size:13px;color:#9aa7b4}input{font:inherit;font-size:22px;letter-spacing:.18em;text-align:center;text-transform:uppercase;background:#161b22;color:#e6edf3;border:1px solid #263140;border-radius:12px;padding:12px}button{font:inherit;font-weight:700;background:#388bfd;color:#fff;border:0;border-radius:12px;padding:12px}</style></head>
<body><div class="c"><img class="lock" src="/icon-180.png" alt=""><h1>הפאנל נעול</h1>
<p>כדי לחבר את המכשיר הזה, פתח במחשב את הקובץ <b>pair.html</b> שבתיקייה ‎<code>__HOME__</code> וסרוק את קוד ה-QR במצלמת הטלפון.</p>
<p>אפליקציית מסך הבית לא משתפת את החיבור של Safari. פתח את ShortPal ממסך הבית והזן את קוד הצימוד שמופיע במחשב.</p>
<form method="post" action="/pair-code">
<label for="code">קוד צימוד</label>
<input id="code" name="code" maxlength="12" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false">
<button type="submit">חבר את האפליקציה</button>
</form>
</div></body></html>"""

STATIC = {
    "/manifest.json": ("manifest.json", "application/manifest+json"),
    "/icon.svg": ("icon.svg", "image/svg+xml"),
    "/favicon.ico": ("icon.svg", "image/svg+xml"),
    "/icon-180.png": ("icon-180.png", "image/png"),
    "/icon-512.png": ("icon-512.png", "image/png"),
}


STUDIO_UNAUTHORIZED_PAGE = """<!doctype html>
<html lang="en" dir="ltr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ShortPal Studio</title>
<style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#0b0f14;color:#e6edf3;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:24px;box-sizing:border-box}
.c{max-width:460px;text-align:center}h1{font-size:22px}p{color:#9aa7b4;line-height:1.6}code{direction:ltr;unicode-bidi:embed;background:#161b22;padding:2px 6px;border-radius:6px;color:#e6edf3}</style></head>
<body><div class="c"><img src="/icon-180.png" alt="" width="72" height="72" style="border-radius:18px;margin-bottom:12px"><h1>Open Studio from the pairing page</h1>
<p>Open the local pairing page on your computer and click "Open local Studio editor":</p>
<p><code>open __HOME__/pair.html</code></p>
<p>Or in the terminal: <code>shortpal studio</code></p></div></body></html>"""

STUDIO_UNAUTHORIZED_PAGE_HE = """<!doctype html>
<html lang="he" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ShortPal Studio</title>
<style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#0b0f14;color:#e6edf3;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:24px;box-sizing:border-box}
.c{max-width:460px;text-align:center}h1{font-size:22px}p{color:#9aa7b4;line-height:1.6}code{direction:ltr;unicode-bidi:embed;background:#161b22;padding:2px 6px;border-radius:6px;color:#e6edf3}</style></head>
<body><div class="c"><img src="/icon-180.png" alt="" width="72" height="72" style="border-radius:18px;margin-bottom:12px"><h1>צריך להיכנס ל-Studio דרך דף הצימוד</h1>
<p>פתח במחשב את דף הצימוד ולחץ על ״פתח פאנל עריכה מקומי״:</p>
<p><code>open __HOME__/pair.html</code></p>
<p>או בטרמינל: <code>shortpal studio</code></p></div></body></html>"""

STUDIO_FORBIDDEN_PAGE = """<!doctype html>
<html lang="en" dir="ltr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ShortPal Studio</title>
<style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#0b0f14;color:#e6edf3;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:24px;box-sizing:border-box}
.c{max-width:460px;text-align:center}h1{font-size:22px}p{color:#9aa7b4;line-height:1.6}</style></head>
<body><div class="c"><img src="/icon-180.png" alt="" width="72" height="72" style="border-radius:18px;margin-bottom:12px"><h1>Studio is only available on this computer</h1>
<p>The local editor cannot be opened from a phone or another device on the network.</p></div></body></html>"""

STUDIO_FORBIDDEN_PAGE_HE = """<!doctype html>
<html lang="he" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ShortPal Studio</title>
<style>body{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#0b0f14;color:#e6edf3;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:24px;box-sizing:border-box}
.c{max-width:460px;text-align:center}h1{font-size:22px}p{color:#9aa7b4;line-height:1.6}</style></head>
<body><div class="c"><img src="/icon-180.png" alt="" width="72" height="72" style="border-radius:18px;margin-bottom:12px"><h1>Studio זמין רק על המחשב עצמו</h1>
<p>אי אפשר לפתוח את פאנל העריכה מהטלפון או ממכשיר אחר ברשת.</p></div></body></html>"""


def home_label():
    home = Path(HOME).resolve()
    try:
        return "~/" + str(home.relative_to(Path.home().resolve()))
    except ValueError:
        return str(home)


def with_home(page):
    return page.replace("__HOME__", home_label())


def prefers_hebrew(accept_language):
    if not accept_language:
        return False
    first = accept_language.split(",", 1)[0].split(";", 1)[0].strip().lower()
    return first == "he" or first.startswith("he-") or first == "iw" or first.startswith("iw-")

class Handler(BaseHTTPRequestHandler):
    server_version = "ShortPal/" + VERSION
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 30  # per socket read/write, so an idle or stalled client cannot hold a thread forever

    def log_message(self, fmt, *args):
        # Never log query strings (the pairing URL carries the token).
        try:
            path = urlparse(self.path).path
        except Exception:
            path = "?"
        sys.stderr.write("%s %s %s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), self.client_address[0], getattr(self, "command", "-"), path))

    def send_bytes(self, code, body, ctype="application/json; charset=utf-8", headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if "X-Frame-Options" not in (headers or {}):
            self.send_header("X-Frame-Options", "DENY")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def json_error(self, code, msg):
        self.send_bytes(code, {"error": msg})

    def send_error(self, code, message=None, explain=None):
        self._stdlib_error = True
        super().send_error(code, message, explain)

    def end_headers(self):
        if getattr(self, "_stdlib_error", False):
            self._stdlib_error = False
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def lan_blocked(self):
        """Studio paths answer 403 to non-loopback clients for every method, before auth."""
        path = urlparse(self.path).path
        if (path in ("/studio", "/studio.html", "/studio-qr.js") or path.startswith("/api/admin/")) \
                and not is_loopback(self.client_address[0]):
            self.drain()
            self.json_error(403, "studio is available only on this computer")
            return True
        return False

    def is_authed(self):
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return token_ok(auth[7:].strip())
        raw = self.headers.get("Cookie")
        if raw:
            try:
                c = cookies.SimpleCookie()
                c.load(raw)
                if COOKIE_NAME in c:
                    return hmac.compare_digest(c[COOKIE_NAME].value.encode(), SESSION_VALUE.encode())
            except Exception:
                return False
        return False

    def _length(self):
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True  # chunked bodies are not supported; do not parse them as a next request
            return 0
        try:
            return int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return 0

    def read_json(self):
        n = self._length()
        if n <= 0 or n > MAX_BODY:
            self.close_connection = True  # the unread body must not be parsed as the next request
            return None
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return None

    def drain(self):
        n = self._length()
        try:
            if 0 < n <= MAX_BODY:
                self.rfile.read(n)
            elif n > MAX_BODY:
                self.close_connection = True
        except Exception:
            pass

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = urlparse(self.path).path
        u = urlparse(self.path)
        if path == "/pair":
            return self.handle_pair(parse_qs(u.query))
        if path in ("/studio", "/studio.html"):
            return self.handle_studio_page()
        if path == "/studio-qr.js":
            if not is_loopback(self.client_address[0]):
                return self.json_error(403, "studio is available only on this computer")
            if not self.is_authed():
                return self.json_error(401, "unauthorized")
            try:
                with open(os.path.join(HERE, "vendor", "qrcode.js"), "rb") as f:
                    lib = f.read()
            except OSError:
                return self.json_error(404, "not found")
            return self.send_bytes(200, lib, "application/javascript; charset=utf-8")
        if path == "/healthz":
            return self.send_bytes(200, {"ok": True})
        if path in STATIC:
            return self.serve_static(*STATIC[path])
        if path == "/pair-code":
            return self.json_error(405, "use POST")
        if path in ("/", "/index.html"):
            if self.is_authed():
                return self.serve_static("index.html", "text/html; charset=utf-8", csp=True, embeddable=True)
            page = with_home(LOCKED_PAGE_HE if prefers_hebrew(self.headers.get("Accept-Language")) else LOCKED_PAGE)
            return self.send_bytes(200, page, "text/html; charset=utf-8",
                                   {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'"})
        if path.startswith("/api/admin/") and not is_loopback(self.client_address[0]):
            return self.json_error(403, "studio is available only on this computer")
        if path.startswith("/api/") or path == "/events":
            if not self.is_authed():
                return self.json_error(401, "unauthorized")
            if path == "/api/stats":
                return self.send_bytes(200, STATS.get() or {})
            if path == "/api/status":
                with LOCK:
                    expire_locked()
                    return self.send_bytes(200, claude_status_locked())
            if path == "/api/approvals":
                with LOCK:
                    expire_locked()
                    st = claude_status_locked()
                    return self.send_bytes(200, {"pending": st["pending"], "server_time": st["server_time"]})
            if path == "/events":
                return self.handle_sse()
            if path == "/api/shortcuts":
                buttons, warning = load_shortcuts()
                return self.send_bytes(200, {"buttons": [public_button(b) for b in buttons], "warning": warning})
            if path == "/api/config":
                return self.send_bytes(200, public_config())
            if path == "/api/logo":
                return self.serve_logo()
            if path.startswith("/api/admin/"):
                if not is_loopback(self.client_address[0]):
                    return self.json_error(403, "studio is available only on this computer")
                return self.handle_admin_get(path)
            return self.json_error(404, "not found")
        return self.json_error(404, "not found")

    def do_POST(self):
        if self.lan_blocked():
            return
        path = urlparse(self.path).path
        if path == "/pair-code":
            return self.handle_pair_code()
        if path.startswith("/api/admin/"):
            return self.handle_admin_write("POST", path)
        if not path.startswith("/api/"):
            self.drain()
            return self.json_error(404, "not found")
        if not self.is_authed():
            self.drain()
            return self.json_error(401, "unauthorized")
        # Cookie-authenticated POSTs must come from our own page (CSRF guard).
        if not self.headers.get("Authorization", "").startswith("Bearer "):
            src = self.headers.get("Origin") or self.headers.get("Referer")
            if not src or urlparse(src).netloc != self.headers.get("Host", ""):
                self.drain()
                return self.json_error(403, "bad origin")
        if path == "/api/hooks/approval":
            return self.handle_hook_approval()
        if path == "/api/hooks/event":
            return self.handle_hook_event()
        m = re.fullmatch(r"/api/approvals/([a-f0-9]{8,32})/decision", path)
        if m:
            return self.handle_decision(m.group(1))
        m = re.fullmatch(r"/api/shortcuts/([A-Za-z0-9_-]{1,40})/run", path)
        if m:
            return self.handle_shortcut_run(m.group(1))
        if path == "/api/studio/open":
            return self.handle_studio_open()
        self.drain()
        return self.json_error(404, "not found")

    def _method_not_allowed(self):
        if self.lan_blocked():
            return
        self.drain()
        path = urlparse(self.path).path
        if path.startswith("/api/") and not self.is_authed():
            return self.json_error(401, "unauthorized")
        return self.send_bytes(405, {"error": "method not allowed"}, headers={"Allow": "GET, POST"})

    def do_PUT(self):
        if self.lan_blocked():
            return
        path = urlparse(self.path).path
        if path.startswith("/api/admin/"):
            return self.handle_admin_write("PUT", path)
        return self._method_not_allowed()

    def do_DELETE(self):
        if self.lan_blocked():
            return
        path = urlparse(self.path).path
        if path.startswith("/api/admin/"):
            return self.handle_admin_write("DELETE", path)
        return self._method_not_allowed()

    do_PATCH = _method_not_allowed
    do_OPTIONS = _method_not_allowed

    # ---- studio (loopback + auth)
    def studio_guard(self):
        """Return True if the request may proceed; otherwise send 403/401."""
        if not is_loopback(self.client_address[0]):
            self.drain()
            self.json_error(403, "studio is available only on this computer")
            return False
        if not self.is_authed():
            self.drain()
            self.json_error(401, "unauthorized")
            return False
        return True

    def handle_studio_open(self):
        """Ask this computer to open the local Studio page. The phone never receives the Studio URL or key."""
        self.drain()
        ok, msg = open_studio_on_computer()
        return self.send_bytes(200 if ok else 500, {"ok": ok, "result": msg})

    def handle_studio_page(self):
        wants_html = "text/html" in (self.headers.get("Accept") or "")
        he = prefers_hebrew(self.headers.get("Accept-Language"))
        if not is_loopback(self.client_address[0]):
            if wants_html:
                return self.send_bytes(403, STUDIO_FORBIDDEN_PAGE_HE if he else STUDIO_FORBIDDEN_PAGE, "text/html; charset=utf-8",
                                       {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'"})
            return self.json_error(403, "studio is available only on this computer")
        if not self.is_authed():
            if wants_html:
                return self.send_bytes(401, with_home(STUDIO_UNAUTHORIZED_PAGE_HE if he else STUDIO_UNAUTHORIZED_PAGE), "text/html; charset=utf-8",
                                       {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'"})
            return self.json_error(401, "unauthorized")
        return self.serve_static("studio.html", "text/html; charset=utf-8", csp=True, frames=True)

    def serve_logo(self):
        p, ctype = logo_path()
        if not p:
            return self.json_error(404, "no logo")
        try:
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            return self.json_error(404, "no logo")
        return self.send_bytes(200, data, ctype, {"Content-Disposition": "inline"})

    def handle_admin_get(self, path):
        if path == "/api/admin/state":
            buttons, warning = load_shortcuts()
            return self.send_bytes(200, {"config": public_config(), "buttons": buttons, "warning": warning,
                                         "sizes": list(BUTTON_SIZES), "actions": list(ALLOWED_ACTIONS),
                                         "dry_run": DRY_RUN, "version": VERSION})
        if path == "/api/admin/apps":
            return self.send_bytes(200, {"apps": list_installed_apps()})
        if path == "/api/admin/pairing":
            port = self.server.server_address[1]
            ip = lan_ip()
            mdns = local_hostname()
            return self.send_bytes(200, {
                "pair_url": "http://%s:%d/pair?token=%s" % (ip, port, TOKEN),
                "host": "%s:%d" % (ip, port),
                "local_pair_url": ("http://%s:%d/pair?token=%s" % (mdns, port, TOKEN)) if mdns else None,
                "local_host": ("%s:%d" % (mdns, port)) if mdns else None,
            })
        return self.json_error(404, "not found")

    def _admin_origin_ok(self):
        src = self.headers.get("Origin") or self.headers.get("Referer")
        if not src:
            return False
        u = urlparse(src)
        return u.scheme == "http" and u.netloc == self.headers.get("Host", "")

    def read_body_bytes(self, limit):
        n = self._length()
        if n <= 0:
            return b""
        if n > limit:
            self.close_connection = True
            return None
        return self.rfile.read(n)

    def handle_admin_write(self, method, path):
        if not self.studio_guard():
            return
        if not self._admin_origin_ok():
            self.drain()
            return self.json_error(403, "bad origin")

        if method == "PUT" and path == "/api/admin/config":
            body = self.read_json()
            cfg, err = validate_config(body, load_config())
            if err:
                return self.json_error(400, err)
            save_config(cfg)
            notify_config_updated()
            return self.send_bytes(200, {"ok": True, "config": public_config()})

        if method == "PUT" and path == "/api/admin/shortcuts":
            body = self.read_json()
            items = body.get("buttons") if isinstance(body, dict) else None
            if not isinstance(items, list) or len(items) > 60:
                return self.json_error(400, "buttons must be a list of up to 60 items")
            out, seen = [], set()
            for i, b in enumerate(items):
                v = validate_button(b)
                if v is None:
                    return self.json_error(400, "button %d is invalid" % (i + 1))
                if v["id"] in seen:
                    return self.json_error(400, "duplicate id: %s" % v["id"])
                seen.add(v["id"])
                # keep only known fields
                clean = {k: v[k] for k in ("id", "label", "icon", "color", "group", "size", "action")}
                for k in ("app", "url", "phone", "message", "email", "subject"):
                    if k in v:
                        clean[k] = v[k]
                out.append(clean)
            save_shortcuts(out)
            notify_config_updated()
            return self.send_bytes(200, {"ok": True, "buttons": out})

        if method == "POST" and path == "/api/admin/logo":
            n = self._length()
            if n > MAX_LOGO:
                self.close_connection = True
                return self.json_error(413, "logo too large (max 1 MB)")
            data = self.read_body_bytes(MAX_LOGO)
            if not data:
                return self.json_error(400, "empty upload")
            ext = save_logo(data)
            if not ext:
                return self.json_error(415, "only PNG, JPEG or WebP images are allowed")
            notify_config_updated()
            return self.send_bytes(200, {"ok": True, "type": LOGO_TYPES[ext], "logo": logo_version()})

        if method == "DELETE" and path == "/api/admin/logo":
            self.drain()
            clear_logo()
            notify_config_updated()
            return self.send_bytes(200, {"ok": True, "logo": None})

        if method == "POST" and path == "/api/admin/rotate-token":
            self.drain()
            rotate_token()
            self.send_response(200)
            body = json.dumps({"ok": True}).encode()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Set-Cookie", "%s=%s; HttpOnly; SameSite=Lax; Path=/; Max-Age=31536000" % (COOKIE_NAME, SESSION_VALUE))
            self.end_headers()
            self.wfile.write(body)
            return

        self.drain()
        return self.json_error(404, "not found")

    def handle_shortcut_run(self, sid):
        # The request body is ignored on purpose: commands come only from shortcuts.json.
        self.drain()
        if not SHORTCUT_ID_RE.fullmatch(sid):
            return self.json_error(404, "unknown shortcut")
        buttons, _ = load_shortcuts()
        b = next((x for x in buttons if x["id"] == sid), None)
        if b is None:
            return self.json_error(404, "unknown shortcut")
        with RUN_LOCK:
            now = time.time()
            if now - LAST_RUN.get(sid, 0) < 0.4:
                return self.json_error(429, "too fast")
            LAST_RUN[sid] = now
        # outside the lock: one slow app must not block the other buttons
        if b["action"] == "screen_peek":
            ok, msg, image = screen_peek()
        else:
            (ok, msg), image = run_shortcut(b), None
        out = {"ok": ok, "id": sid, "label": b["label"], "result": msg}
        if image:
            out["image"] = image
        return self.send_bytes(200 if ok else 500, out)

    def serve_static(self, name, ctype, csp=False, embeddable=False, frames=False):
        try:
            with open(os.path.join(PUBLIC, name), "rb") as f:
                body = f.read()
        except OSError:
            return self.json_error(404, "not found")
        headers = {}
        if csp:
            # embeddable: only pages of this same server (the Studio preview) may frame it
            headers["Content-Security-Policy"] = ("default-src 'none'; script-src 'self' 'unsafe-inline'; "
                                                  "style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; "
                                                  "manifest-src 'self'; " + ("frame-src 'self'; " if frames else "") +
                                                  "frame-ancestors " + ("'self'" if embeddable else "'none'") + "; base-uri 'none'")
        if embeddable:
            headers["X-Frame-Options"] = "SAMEORIGIN"
        return self.send_bytes(200, body, ctype, headers)

    def handle_pair_code(self):
        ip = self.client_address[0]
        if not pair_code_allowed(ip):
            self.drain()
            page = with_home(LOCKED_PAGE_HE if prefers_hebrew(self.headers.get("Accept-Language")) else LOCKED_PAGE)
            return self.send_bytes(429, page, "text/html; charset=utf-8")
        n = self._length()
        raw = self.rfile.read(n) if n > 0 else b""
        code = ""
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype == "application/json":
            try:
                body = json.loads(raw.decode("utf-8") or "{}")
                code = body.get("code") or ""
            except Exception:
                code = ""
        else:
            code = (parse_qs(raw.decode("utf-8", "replace")).get("code") or [""])[0]
        ensure_pair_code(rewrite=True)
        if not pair_code_ok(code):
            note_pair_code_fail(ip)
            page = with_home(LOCKED_PAGE_HE if prefers_hebrew(self.headers.get("Accept-Language")) else LOCKED_PAGE)
            return self.send_bytes(401, page, "text/html; charset=utf-8",
                                   {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'"})
        self.send_response(303)
        self.send_header("Location", "/")
        self.send_header("Set-Cookie", "%s=%s; HttpOnly; SameSite=Lax; Path=/; Max-Age=31536000" % (COOKIE_NAME, SESSION_VALUE))
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()

    def handle_pair(self, qs):
        tok = (qs.get("token") or [""])[0]
        if not token_ok(tok):
            page = with_home(LOCKED_PAGE_HE if prefers_hebrew(self.headers.get("Accept-Language")) else LOCKED_PAGE)
            return self.send_bytes(401, page, "text/html; charset=utf-8")
        dest = "/"
        if (qs.get("next") or [""])[0] == "/studio" and is_loopback(self.client_address[0]):
            dest = "/studio"
        self.send_response(303)
        self.send_header("Location", dest)
        self.send_header("Set-Cookie", "%s=%s; HttpOnly; SameSite=Lax; Path=/; Max-Age=31536000" % (COOKIE_NAME, SESSION_VALUE))
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()

    def _sse(self, event, data):
        self.wfile.write(("event: %s\ndata: " % event).encode() + json.dumps(data, ensure_ascii=False).encode() + b"\n\n")

    def handle_sse(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        last_seq = -1
        last_stats = None
        last_beat = time.time()
        last_countdown = 0.0
        last_rev = -1
        try:
            while not STOP.is_set():
                if not self.is_authed():
                    break
                status = None
                with LOCK:
                    expire_locked()
                    if CHANGE_SEQ != last_seq:
                        last_seq = CHANGE_SEQ
                        status = claude_status_locked()
                    elif (any(a["decision"] is None for a in PENDING.values())
                          and time.time() - last_countdown >= 1.0):
                        status = claude_status_locked()
                if status is not None:
                    last_countdown = time.time()
                    self._sse("status", status)
                with LOCK:
                    rev = CONFIG_REV
                if rev != last_rev:
                    last_rev = rev
                    self._sse("config_updated", {"rev": rev, "config": public_config()})
                stats = STATS.get(wait=False)
                if stats and stats["collected_at"] != last_stats:
                    last_stats = stats["collected_at"]
                    self._sse("stats", stats)
                if time.time() - last_beat >= 15:
                    last_beat = time.time()
                    self.wfile.write(b": ping\n\n")
                self.wfile.flush()
                with LOCK:
                    LOCK.wait(timeout=1.0)
        except (BrokenPipeError, ConnectionResetError, OSError, ValueError):
            pass
        self.close_connection = True

    def client_gone(self):
        """True once the peer closed its side; the hook sends nothing after its request."""
        try:
            readable, _, _ = select.select([self.connection], [], [], 0)
            return bool(readable) and self.connection.recv(1, socket.MSG_PEEK) == b""
        except (OSError, ValueError):
            return True

    def handle_hook_approval(self):
        body = self.read_json()
        if not isinstance(body, dict):
            return self.json_error(400, "bad json")
        hook = body.get("hook") if isinstance(body.get("hook"), dict) else body
        try:
            wait = int(body.get("wait", APPROVAL_TIMEOUT))
        except Exception:
            wait = APPROVAL_TIMEOUT
        wait = max(5, min(wait, 600))
        tool_name = str(hook.get("tool_name") or "?")[:80]
        summary, detail, truncated = summarize_tool(tool_name, hook.get("tool_input"))
        suggestions = []
        for s in hook.get("permission_suggestions") or []:
            if isinstance(s, dict):
                suggestions.append(clip(json.dumps(s, ensure_ascii=False), 200))
        aid = secrets.token_hex(6)
        now = time.time()
        a = {
            "id": aid, "tool_name": tool_name, "summary": summary, "detail": detail,
            "truncated": truncated,
            "cwd": clip(hook.get("cwd", ""), 200), "session": str(hook.get("session_id") or ""),
            "suggestions": suggestions[:5], "created_at": now, "expires_at": now + wait,
            "decision": None, "finished_at": None,
            "source": str(hook.get("hook_event_name") or "PermissionRequest")[:40],
        }
        with LOCK:
            expire_locked()
            PENDING[aid] = a
            add_event("approval_request", ("Waiting for approval: %s %s" % (tool_name, clip(summary, 120))).strip(), a["session"])
            bump()
            while a["decision"] is None and not STOP.is_set():
                remaining = a["expires_at"] - time.time()
                if remaining <= 0:
                    break
                if self.client_gone():
                    # answered or interrupted on the computer: take the card off the phone
                    a["decision"] = "cancelled"
                    add_event("cancelled", "No longer waiting: " + tool_name, a["session"])
                    break
                LOCK.wait(timeout=min(remaining, 1.0))
            if a["decision"] is None:
                a["decision"] = "timeout" if not STOP.is_set() else "unavailable"
                if a["decision"] == "timeout":
                    add_event("timeout", "Approval timed out: " + tool_name, a["session"])
            a["finished_at"] = time.time()
            decision = a["decision"]
            bump()
        if decision == "cancelled":
            self.close_connection = True
            return
        return self.send_bytes(200, {"id": aid, "decision": decision})

    def handle_hook_event(self):
        body = self.read_json()
        if not isinstance(body, dict):
            return self.json_error(400, "bad json")
        hook = body.get("hook") if isinstance(body.get("hook"), dict) else body
        name = str(hook.get("hook_event_name") or body.get("event") or "event")[:40]
        session = str(hook.get("session_id") or "")
        if name == "Notification":
            text = str(hook.get("message") or "")
        elif name == "UserPromptSubmit":
            text = "New prompt: " + clip(hook.get("prompt", ""), 160)
        elif name in ("PreToolUse", "PostToolUse", "PermissionRequest"):
            s, _, _ = summarize_tool(str(hook.get("tool_name") or ""), hook.get("tool_input"))
            prefix = "Done: " if name == "PostToolUse" else ""
            text = prefix + ("%s %s" % (hook.get("tool_name") or "", clip(s, 160)))
        elif name == "Stop":
            text = clip(hook.get("last_assistant_message", "") or "Claude finished", 200)
        elif name == "SessionStart":
            text = "Session started" + (" (%s)" % hook.get("source") if hook.get("source") else "")
        elif name == "SessionEnd":
            text = "Session ended"
        else:
            text = clip(body.get("text", ""), 200)
        with LOCK:
            add_event(name, str(text).strip(), session)
            bump()
        return self.send_bytes(200, {"ok": True})

    def handle_decision(self, aid):
        body = self.read_json()
        if not isinstance(body, dict) or body.get("decision") not in ("allow", "deny", "terminal"):
            return self.json_error(400, "decision must be allow, deny or terminal")
        with LOCK:
            expire_locked()
            a = PENDING.get(aid)
            if not a:
                return self.json_error(404, "unknown approval")
            if a["decision"] is not None:
                return self.json_error(409, "already decided or expired")
            if body["decision"] == "allow" and a.get("truncated"):
                return self.json_error(409, "truncated approval cannot be allowed from the phone")
            a["decision"] = body["decision"]
            prefix = {"allow": "Allowed: ", "deny": "Denied: ", "terminal": "Sent to terminal: "}[a["decision"]]
            add_event("decision_" + a["decision"],
                      prefix + a["tool_name"] + " " + clip(a["summary"], 100),
                      a.get("session"))
            bump()
        return self.send_bytes(200, {"ok": True, "id": aid, "decision": body["decision"]})


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    # on Windows SO_REUSEADDR would let two programs share the port
    allow_reuse_address = not IS_WIN
    daemon_threads = True

    def handle_error(self, request, client_address):
        # a phone that left Wi-Fi or a closed tab is normal; do not fill the log with tracebacks
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


def main():
    global TOKEN, SESSION_VALUE
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    TOKEN = ensure_token()
    ensure_shortcuts_file()
    SESSION_VALUE = session_value(TOKEN)
    ensure_pair_code()
    httpd = ReusableThreadingHTTPServer((BIND, PORT), Handler)
    httpd.daemon_threads = True
    port = httpd.server_address[1]
    try:
        pair_path, ip = write_pair_file(port)
    except Exception as e:
        pair_path, ip = "(pair file failed: %s)" % e, lan_ip()
    with open(os.path.join(HOME, "server.pid"), "w") as f:
        f.write(str(os.getpid()))

    def shutdown(signum, frame):
        STOP.set()
        with LOCK:
            LOCK.notify_all()
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    print("ShortPal %s listening on %s:%d (LAN %s:%d); pairing file: %s" % (VERSION, BIND, port, ip, port, pair_path), flush=True)
    httpd.serve_forever()
    httpd.server_close()


if __name__ == "__main__":
    main()
