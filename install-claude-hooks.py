#!/usr/bin/env python3
"""Safely wire ShortPal hooks into ~/.claude/settings.json (only after the user approves).

  python3 install-claude-hooks.py            # dry run: show what would change (default)
  python3 install-claude-hooks.py --apply    # back up settings.json, then merge the hooks
  python3 install-claude-hooks.py --remove --apply   # back up, then remove only our hooks
  python3 install-claude-hooks.py --check    # exit 0 only if every ShortPal hook points to this folder

Merge rules: existing hooks are kept as-is; our entries are appended. Nothing else in
settings.json is touched. The file is written atomically and keeps its permissions.
Prints only hook event names and counts, never env values or secrets.
"""
import datetime
from pathlib import Path
import json
import os
import shlex
import shutil
import sys
import tempfile

SETTINGS = str(Path(os.environ["CLAUDE_SETTINGS"]).expanduser() if os.environ.get("CLAUDE_SETTINGS") else Path.home() / ".claude" / "settings.json")
HERE = os.path.dirname(os.path.realpath(__file__))
HOOK = os.path.join(HERE, "claude-hook.py")
MARK = "claude-hook.py"  # identifies our entries (inside the shortpal directory)

APPROVAL_TIMEOUT = 150  # seconds; longer than the panel's 120s wait

PLAN = {
    "PermissionRequest": ("approval", APPROVAL_TIMEOUT),
    "Notification": ("event", None),
    "Stop": ("event", None),
    "PostToolUse": ("event", None),
    "UserPromptSubmit": ("event", None),
    "SessionStart": ("event", None),
    "SessionEnd": ("event", None),
}


def ours(entry):
    for h in (entry or {}).get("hooks", []) or []:
        cmd = str(h.get("command", ""))
        if MARK in cmd and (HERE in cmd or HERE.replace("\\", "/") in cmd):
            return True
    return False


PANEL_ENV = ("SHORTPAL_PORT", "SHORTPAL_HOME", "SHORTPAL_APPROVAL_TIMEOUT")


def windows_command(mode):
    # Quoted forward-slash paths work in both Git Bash and cmd. sys.executable avoids the Store "python3" stub.
    parts = ['"%s"' % p.replace("\\", "/") for p in (sys.executable, HOOK)] + [mode]
    for k in PANEL_ENV:
        if os.environ.get(k):
            parts += ["--env", '"%s=%s"' % (k, os.environ[k].replace("\\", "/"))]
    return " ".join(parts)


def make_entry(mode, timeout):
    # Claude Code starts the hook with its own environment, so copy the panel's settings into the command.
    env = "".join("%s=%s " % (k, shlex.quote(os.environ[k])) for k in PANEL_ENV if os.environ.get(k))
    h = {"type": "command", "command": windows_command(mode) if os.name == "nt" else
         '/usr/bin/env %spython3 "%s" %s' % (env, HOOK, mode)}
    if timeout:
        wait = os.environ.get("SHORTPAL_APPROVAL_TIMEOUT", "")
        h["timeout"] = max(timeout, int(wait) + 30) if wait.isdigit() else timeout
    entry = {"hooks": [h]}
    if mode == "approval":
        entry["matcher"] = "*"
    return entry


def main():
    apply = "--apply" in sys.argv
    remove = "--remove" in sys.argv
    if os.path.exists(SETTINGS):
        with open(SETTINGS, encoding="utf-8") as f:
            data = json.load(f)
    else:
        data = {}
    if not isinstance(data, dict):
        print("settings.json is not a JSON object; aborting")
        return 1
    hooks = data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        print("settings.json 'hooks' is not an object; aborting")
        return 1
    if "--check" in sys.argv:
        return 0 if all(isinstance(hooks.get(ev), list) and any(ours(e) for e in hooks[ev]) for ev in PLAN) else 1

    changes = []
    for event in list(hooks.keys()):
        if isinstance(hooks[event], list):
            kept = [e for e in hooks[event] if not ours(e)]
            if len(kept) != len(hooks[event]):
                changes.append("remove old ShortPal entries from %s" % event)
            hooks[event] = kept
    if not remove:
        for event, (mode, timeout) in PLAN.items():
            lst = hooks.setdefault(event, [])
            if not isinstance(lst, list):
                print("hooks.%s is not a list; aborting" % event)
                return 1
            lst.append(make_entry(mode, timeout))
            changes.append("add ShortPal %s hook to %s" % (mode, event))
    for event in list(hooks.keys()):
        if hooks[event] == []:
            del hooks[event]

    print("settings:", SETTINGS)
    print("mode:", ("REMOVE" if remove else "INSTALL"), "(apply)" if apply else "(dry run)")
    for c in changes:
        print(" -", c)
    print("resulting hook events:", ", ".join(sorted(hooks.keys())) or "(none)")
    if not apply:
        print("dry run only: nothing written. Re-run with --apply to write (a backup is made first).")
        return 0

    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    if os.path.exists(SETTINGS):
        backup = SETTINGS + ".shortpal-backup-" + ts
        shutil.copy2(SETTINGS, backup)
        print("backup:", backup)
        mode_bits = os.stat(SETTINGS).st_mode & 0o777
    else:
        os.makedirs(os.path.dirname(SETTINGS), exist_ok=True)
        mode_bits = 0o600
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(SETTINGS), prefix=".settings.", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.chmod(tmp, mode_bits)
    os.replace(tmp, SETTINGS)
    print("written.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
