<p align="center"><img src="public/icon-512.png" width="140" alt="ShortPal logo"></p>

# ShortPal

A secure local panel for your phone. Open it in Safari (or any browser) over your home Wi-Fi to:

- see **Claude Code** live status (active / waiting / idle) and a feed of recent activity,
- answer Claude Code permission requests with big **Allow / Deny** buttons and a countdown,
- watch **computer stats**: CPU, RAM, battery, disk free space and uptime.

No cloud, no accounts, no external dependencies: the server is Python 3.9+ standard library only.
It runs on **macOS** and **Windows 10/11**. On Linux the stats and link buttons work; app, media and screen buttons do not.

## Install

Requirements: Python 3.9 or newer.

    git clone <repository-url> shortpal     # or unpack the archive
    cd shortpal
    ./bin/shortpal init        # optional onboarding: choose your button-board apps and links
    ./bin/shortpal start

On Windows, install Python from [python.org](https://www.python.org/downloads/windows/) and run the same commands in a terminal:

    bin\shortpal init
    bin\shortpal start
    bin\shortpal studio

The commands below assume `bin/` is on your `PATH` (`export PATH="$PWD/bin:$PATH"`); otherwise run `./bin/shortpal`.

## Pair your phone

1. Run `shortpal start`.
2. Run `shortpal pair` to see the path of the pairing page, then open that file
   (`~/.shortpal/pair.html`) on the computer. It shows a QR code.
3. Scan the QR code with the phone camera while the phone is on the same Wi-Fi. The scan opens Safari and pairs that browser.
4. Optional, to open it like an app:
   - iPhone: in Safari, Share -> **Add to Home Screen** gives a full-screen app.
   - Android: in Chrome, menu ⋮ -> **Add to Home screen** adds an icon. For full screen, turn on
     **Display settings → Full screen** in the panel.
   - The Home Screen app does not keep the Safari login. Open ShortPal from the Home Screen and enter the pairing code shown on the computer pairing page.

The QR code contains your personal access key. Keep `pair.html` private.
To unpair every device, stop the server, delete `~/.shortpal/token`, and start again; then pair again.

On macOS the first start may show a firewall prompt asking to allow incoming connections for Python.
Allow it for your local network so the phone can reach the panel.
On Windows, allow Python on **Private networks** only, and check that your Wi-Fi is set as a private network.

## Commands

| Command | What it does |
| --- | --- |
| `shortpal init` | local onboarding: choose button-board apps and links |
| `shortpal start` | start in the background |
| `shortpal run` | run in the foreground |
| `shortpal stop` / `restart` | stop / restart |
| `shortpal status` | running or not, address |
| `shortpal studio` | open the QR + local Studio editor page on this computer |
| `shortpal pair` | path of the pairing page (`--open` opens it on macOS) |
| `shortpal doctor` | check Python, port, token permissions, LAN address |
| `shortpal shortcuts` | list / add / remove button-board buttons (local only) |
| `shortpal hooks` | preview Claude Code hook changes (dry run) |

`start.sh` and `stop.sh` are shortcuts for `start` and `stop`.

## Button board

The phone shows a grid of large touch buttons that open **Mac apps** and **web links** on the computer.
Claude and Mail are first in the starter set.

Starter buttons (`~/.shortpal/shortcuts.json`, created on first start or by `shortpal init`):

| Group | Buttons |
| --- | --- |
| Apps | Claude (app), Mail, Calendar, Notes, Terminal, Finder |
| Links | Claude Web (https://claude.ai), Gmail, Google Calendar, GitHub |

### Onboarding: shortpal init

    shortpal init              # interactive
    shortpal init --defaults   # non-interactive, starter buttons

init runs only on the computer. It lets you pick from preset apps and links, add your own
(app: Safari, link: https://example.com), writes ~/.shortpal/shortcuts.json (600), creates the access key
and pairing page if missing, and prints the next step: shortpal start.
If a buttons file already exists, it is kept as shortcuts.json.bak-<time> before being replaced.

### Editing buttons (only on the computer)

    shortpal shortcuts                                   # list buttons and file path
    shortpal shortcuts add-app safari Safari --label Safari --icon 🧭
    shortpal shortcuts add-link docs https://docs.python.org --label "Python Docs"
    shortpal shortcuts remove docs
    shortpal shortcuts check
    shortpal shortcuts reset                             # starter buttons (old file kept as backup)

Or edit ~/.shortpal/shortcuts.json directly:

```json
{
  "buttons": [
    {"id": "notes", "label": "Notes", "icon": "📝", "color": "#d29922", "group": "Apps", "action": "open_app", "app": "Notes"},
    {"id": "claude", "label": "Claude Web", "icon": "✳️", "color": "#d97757", "group": "Links", "action": "open_url", "url": "https://claude.ai"}
  ]
}
```

- id: lowercase letters, digits, - or _; unique.
- open_app: runs open -a "<app>" on macOS; on Windows opens the app with that Start menu name. The app name cannot contain /, \ or : or start with -.
- open_url: runs open "<url>", only for http:// or https://.
- whatsapp: phone (7 to 15 digits, with country code) and optional message; opens https://wa.me/<digits>.
- mailto: email and optional subject; opens mailto:<email>.
- size: 1x1, 2x1, 1x2 or 2x2.
- Optional fixed actions also exist for local edits: media_play_pause, media_next, media_prev, volume_mute, volume_up, volume_down, toggle_dark_mode, screenshot, lock_screen.
- screen_peek (macOS only, not in the starter set): shows one still image of the computer's main display on the phone,
  with **Refresh** and **Close**. Nothing is kept on the computer and the phone gets no control. It needs a small
  helper app at `/Applications/ShortPal.app`, built from `macos/ShortPalPeek.swift` (there is no build script yet),
  and **Screen Recording** permission for that app: System Settings → Privacy & Security → Screen & System Audio Recording.
  Anyone holding a paired phone can see your screen with this button; see [SECURITY.md](SECURITY.md#screen-peek).
- Zoom meeting actions (fixed official shortcuts; Zoom must already be in a meeting): zoom_mute, zoom_video, zoom_share, zoom_share_pause, zoom_chat, zoom_participants, zoom_hand, zoom_view, zoom_reactions, zoom_invite, zoom_camera, zoom_fullscreen, zoom_record, zoom_slide_prev, zoom_slide_next.
  On macOS, enable Accessibility for Python (the ShortPal server), not only for Terminal or Cursor. `zoom_record` starts or stops local computer recording. Leave/end meeting is not included.
  `zoom_slide_prev` and `zoom_slide_next` send Left / Right arrow while Zoom is sharing a Keynote, PowerPoint, or Google Slides presentation. They keep focus on the slideshow and do not activate Zoom.
- Teams meeting actions (fixed official shortcuts; Teams must already be in a meeting): teams_mute, teams_video, teams_share, teams_hand, teams_lobby.
  Microsoft does not publish desktop shortcuts for the meeting chat or participants panes, so those are not included. Leave/end call is not included.
  On Windows, screenshot saves to Pictures\Screenshots. On macOS, lock_screen turns the display off; whether that also
  locks depends on "Require password" in the system settings.
- Invalid entries are skipped. Reload the phone page after editing.

### Button board security

- Buttons are defined only in `~/.shortpal/shortcuts.json`. There is **no phone-facing API** to create,
  change or delete buttons (`PUT`, `DELETE`, `PATCH` on phone endpoints are rejected), and the run request
  body is ignored. Editing is local-only via Studio (`/api/admin/*`, loopback-only), the CLI, or disk.
- `GET /api/shortcuts` needs the key/cookie and returns only `id`, `label`, `icon`, `color`, `group`, `size`.
- `POST /api/shortcuts/<id>/run` needs the key/cookie; with the cookie it also needs a same-origin `Origin`
  (or `Referer`) header. Unknown ids return `404`.
- Commands are built from a fixed allowlist of action types and run as an argument list (`shell=False`), never through a shell.

## Studio editor (local, on the computer only)

Open the pairing page on the computer:

    open ~/.shortpal/pair.html
    # or
    ./bin/shortpal studio

It shows the phone QR code and an **Open local Studio editor** button that signs in and opens
`http://127.0.0.1:8787/studio`. Studio also shows the live QR code, so pairing and editing are on one screen.

Studio can:
- show a live **phone preview**: the real phone panel in a 375 × 667 frame, in either layout (Remote or Dashboard);
- change the panel title, subtitle, accent color, and upload a logo (PNG, JPEG or WebP, up to 1 MB);
- add, edit, move, duplicate and delete buttons, including **WhatsApp** (phone number + optional message)
  and **mailto** (email + optional subject) buttons;
- set each button's size: 1x1 (רגיל), 2x1 (רחב), 1x2 (גבוה), 2x2 (גדול);
- set grid columns (2, 3, 4), button scale, and the OLED screensaver timeout;
- reset the access key and disconnect all paired devices.

Studio and its API work only from the computer itself (loopback) and still require the access key.
Requests from the phone or other network devices get 403. Changes appear on paired phones immediately.

Claude on this computer can edit the same Studio state in free language with the `shortpal-studio` skill:

    shortpal studio show
    shortpal studio apply < studio.json

`show` prints config and buttons as JSON, without the access key. `apply` validates the JSON and saves it.
The phone still cannot edit buttons.

## Phone display controls

The UI defaults to English (`LTR`) and automatically switches to Hebrew (`RTL`) when the browser language is Hebrew.

Two layouts, chosen per phone under **Display settings → Layout**:
- **Remote** (default): the button board fills the screen. A slim bar on top keeps the time, the Claude Code state
  and CPU/RAM; tap the CPU/RAM chip to scroll to the full stats and the activity feed below the board.
- **Dashboard**: title, a large clock and the Claude Code status on top, then stat cards (CPU and RAM rings,
  a CPU sparkline), then the button board. The panel title and subtitle from Studio show in this layout.
  The default ShortPal logo, or a logo uploaded in Studio, shows on both layouts. Remote keeps the bar
  minimal and shows the title only as the browser tab name.

If the connection drops, the CPU/RAM chip in the Remote bar reads **Disconnected**.

Under the stats, a line shows how fresh the data is; it turns amber when updates stop or the connection drops.

Tap the settings icon in the panel header:
- **Layout**: Remote or Dashboard (see above).
- **Full screen**: hides the browser bars, where the browser supports it (Android).
- **Keep screen awake (Wake Lock)**: browsers allow this only on secure (HTTPS) pages, so over plain Wi-Fi HTTP the
  switch explains that and stays off. Set a longer screen timeout in the phone settings instead.
- **OLED screensaver**: a true-black screen with a dim clock that moves slowly. It starts after the configured
  idle time or with **Start now**, and closes on tap or when a Claude Code approval arrives.
- **Internal power saver**: dims the display and updates stats every 15 seconds instead of 3.

## Claude Code integration (optional, off by default)

ShortPal never edits your Claude Code settings on its own.

    shortpal hooks                  # dry run: shows what would change
    shortpal hooks --apply          # backs up ~/.claude/settings.json, then adds the hooks
    shortpal hooks --remove --apply # backs up, then removes only the ShortPal hooks

Hooks added: `PermissionRequest` (waits up to 120 s for Allow/Deny on the phone; hook timeout 150 s),
and status events `Notification`, `Stop`, `PostToolUse`, `UserPromptSubmit`,
`SessionStart`, `SessionEnd`. Existing hooks are kept.
If the panel is not running, nobody answers before the timeout, or a truncated request is handed back
with **Continue in terminal**, the hook returns no decision and Claude Code shows its normal permission
prompt in the terminal.

## Security

See [SECURITY.md](SECURITY.md) for the full threat model and security design. Highlights:

- Every `/api/*` and `/events` request needs the access key, **including from `127.0.0.1`**. Without it the server answers `401`.
- The key is 256-bit random, stored only in `~/.shortpal/token` (permissions `600`, folder `700`).
- Pairing: `/pair?token=...` checks the key in constant time, sets an `HttpOnly; SameSite=Lax` session cookie
  (an HMAC derived from the key, not the key itself) and redirects, so the key leaves the address bar.
  Rotating the key invalidates all cookies and immediately closes open `/events` SSE streams.
- Without pairing, `/` shows only a locked page with no data.
- Studio (`/studio` and `/api/admin/*`) is strictly loopback-only (`403` from LAN) and authenticated.
- Framing: only the phone panel may be framed, and only by pages of the same server (the Studio preview);
  every other page and response sends `X-Frame-Options: DENY`.
- Decisions and button runs sent with the cookie require a same-origin `Origin` (or `Referer`) header.
- Buttons run only fixed allowlisted actions with `shell=False`. Approval previews longer than 8,000 characters
  cannot be allowed from the phone (`409`) and must be approved in the terminal.
- Runtime: Python 3.9+ standard library only, plus the vendored QR generator `vendor/qrcode.js`
  (MIT, Copyright (c) 2009 Kazuhiko Arase). No outbound network requests, no telemetry, no auto-update.
- Traffic is plain HTTP on your local network. Use it on a trusted Wi-Fi network.

## Configuration (environment variables)

| Variable | Default | Meaning |
| --- | --- | --- |
| `SHORTPAL_PORT` | `8787` | TCP port |
| `SHORTPAL_BIND` | `0.0.0.0` | bind address |
| `SHORTPAL_HOME` | `~/.shortpal` | token, pairing page, pid, log |
| `SHORTPAL_APPROVAL_TIMEOUT` | `120` | seconds to wait for Allow/Deny |

Claude Code starts the hook with its own environment, so set these before `shortpal hooks --apply` too:
the installer copies `SHORTPAL_PORT`, `SHORTPAL_HOME` and `SHORTPAL_APPROVAL_TIMEOUT` into the hook command
(and raises the hook timeout to the wait plus 30 seconds). Re-run it after changing them.

## Files

    bin/shortpal          CLI (Python)
    bin/shortpal.js       Node wrapper that calls the CLI (for a future npm package; not published)
    server.py               HTTP server, auth, SSE, approvals, stats
    winplat.py              Windows stats and button actions
    claude-hook.py          Claude Code hook bridge
    install-claude-hooks.py safe hook installer (dry run by default, makes backups)
    public/                 phone web app and Studio editor (HTML, manifest, icons)
    SECURITY.md             threat model and security design
    vendor/qrcode.js        QR code generator (MIT, Kazuhiko Arase), inlined into the pairing page
    tests/                  automated tests

## Tests

    python3 -m unittest discover -s tests

Button actions run in dry-run mode during tests (`SHORTPAL_DRY_RUN=1`), so no app, URL or Finder window is
opened on the computer. One browser test in `tests/test_studio_file_link.py` drives a headless Chrome through
Playwright when both are installed; otherwise it is skipped.

## License

MIT
