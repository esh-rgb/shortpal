#!/usr/bin/env python3
"""Claude Code hook bridge for ShortPal.

Usage (configured by install-claude-hooks.py, only after the user approves):
  claude-hook.py approval   # PermissionRequest: waits for Allow/Deny on the iPhone
  claude-hook.py event      # Notification / Stop / PostToolUse / ...: non-blocking status

Reads the hook JSON from stdin and talks only to http://127.0.0.1:<port> with the
Bearer token from ~/.shortpal/token. If the panel is offline, errors, or the
wait times out, it prints nothing and exits 0, so Claude Code falls back to its
normal terminal permission prompt. It never reads AI credentials.
"""
import json
from pathlib import Path
import os
import sys
import urllib.request

# --env NAME=VALUE arguments: how the Windows installer passes settings (no /usr/bin/env there)
for _i, _a in enumerate(sys.argv[:-1]):
    if _a == "--env" and sys.argv[_i + 1].startswith("SHORTPAL_"):
        os.environ.update([sys.argv[_i + 1].split("=", 1)])

# a home made before the rename to ShortPal keeps working, so paired phones stay paired
_LEGACY_HOME = Path.home() / ".desk-panel"
HOME = str(Path(os.environ["SHORTPAL_HOME"]).expanduser() if os.environ.get("SHORTPAL_HOME") else
           _LEGACY_HOME if _LEGACY_HOME.is_dir() and not (Path.home() / ".shortpal").exists() else Path.home() / ".shortpal")
PORT = int(os.environ.get("SHORTPAL_PORT", "8787"))
WAIT = int(os.environ.get("SHORTPAL_APPROVAL_TIMEOUT", "120"))
BASE = "http://127.0.0.1:%d" % PORT


def read_token():
    with open(os.path.join(HOME, "token")) as f:
        return f.read().strip()


def post(path, payload, timeout):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(BASE + path, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", "Bearer " + read_token())
    # Never go through a proxy for loopback.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "event"
    try:
        raw = sys.stdin.buffer.read().decode("utf-8")  # the Windows default is not UTF-8
        hook = json.loads(raw) if raw.strip() else {}
    except Exception:
        return 0
    if not isinstance(hook, dict):
        return 0

    if mode != "approval":
        try:
            post("/api/hooks/event", {"hook": hook}, timeout=2)
        except Exception:
            pass
        return 0

    try:
        res = post("/api/hooks/approval", {"hook": hook, "wait": WAIT}, timeout=WAIT + 10)
    except Exception:
        return 0  # panel offline -> normal terminal prompt
    decision = (res or {}).get("decision")
    event = hook.get("hook_event_name") or "PermissionRequest"
    if decision not in ("allow", "deny"):
        return 0  # timeout / unavailable -> normal terminal prompt

    if event == "PreToolUse":
        out = {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                      "permissionDecision": decision,
                                      "permissionDecisionReason": "ShortPal (iPhone): " + decision}}
    else:
        d = {"behavior": decision}
        if decision == "deny":
            d["message"] = "Denied from ShortPal on the iPhone."
        out = {"hookSpecificOutput": {"hookEventName": "PermissionRequest", "decision": d}}
    sys.stdout.write(json.dumps(out) + "\n")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        sys.exit(0)
