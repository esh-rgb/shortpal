# Security Policy

ShortPal is a local server that lets a paired phone on the same Wi-Fi view Mac stats,
answer Claude Code permission prompts, and press buttons that open apps and links on the computer.
This document describes what it protects against, and what it does not.

## Reporting

Please report security issues privately to the repository maintainer instead of opening a public issue.

## Threat model

Assets:
- The access key (`~/.shortpal/token`), which grants control of the panel.
- The ability to open apps and links on the computer.
- Claude Code permission decisions (Allow / Deny).
- Local files written by the panel.

Assumed attackers:
- Other devices on the same local network.
- Web pages open in a browser on the phone or the computer (CSRF).
- A paired phone that is lost or shared.

Out of scope:
- An attacker who already controls the user account on the computer. Such an attacker can read
  `~/.shortpal/token` directly.
- Network eavesdropping: traffic is plain HTTP (see "LAN HTTP caveat").

## Access key and authentication

- The key is 256 bits of randomness from `secrets`, stored in `~/.shortpal/token` (permissions 600)
  inside `~/.shortpal` (700).
- **Every** `/api/*` and `/events` request needs the key, **including requests from 127.0.0.1**.
  Without it the server answers `401`.
- Pairing: `/pair?token=...` checks the key in constant time, sets an `HttpOnly; SameSite=Lax`
  cookie, and redirects, so the key leaves the address bar. The cookie holds an HMAC derived from the key,
  not the key itself. Changing the key invalidates every cookie.
- Without pairing, `/` shows only a locked page with no data.
- Request logs never include query strings, so the key from a pairing URL is not written to the log.
- Key rotation ("אפס מפתח ונתק את כל המכשירים" in Studio, `POST /api/admin/rotate-token`) writes a new key,
  regenerates `pair.html`, signs every phone out, and immediately closes open `/events` SSE streams.

## Studio: loopback-only administration

The Studio editor (`/studio`) and all `/api/admin/*` endpoints can change buttons, branding, the logo
and the key. They enforce two independent checks:

1. **Loopback only.** The client address must be `127.0.0.1` or `::1`. Any request from another
   device on the network, even with a valid key or cookie, gets `403 Forbidden`. This check runs before
   authentication, so LAN clients always see `403`.
2. **Authenticated.** A valid bearer key or session cookie is required. Unauthenticated loopback requests get `401`.

All Studio writes (`POST`, `PUT`, `DELETE`) also require a same-origin `Origin` (or `Referer`)
header. A missing or foreign origin gets `403`.

`GET /api/admin/pairing` returns the pairing URL, which contains the key. It is only reachable from the
computer itself, after authentication, and is used to draw the QR code inside Studio.

The phone can never create, change or delete buttons: there is no phone-facing endpoint for that, and
`PUT`/`DELETE`/`PATCH` on phone endpoints are rejected.

## Action allowlist

Buttons are defined only in `~/.shortpal/shortcuts.json` (600), edited locally in Studio, with
`shortpal shortcuts`, or by hand. The phone sends only a button id.

Each button maps to a fixed action type, executed as an argument list with `shell=False`:

| Action | Command built on the computer | Validation |
| --- | --- | --- |
| `open_app` | `open -a <app>` | no `/`, `\`, `:`; cannot start with `-` |
| `open_url` | `open <url>` | `http://` or `https://` only |
| `whatsapp` | `open https://wa.me/<digits>[?text=...]` | 7 to 15 digits; message URL-encoded |
| `mailto` | `open mailto:<email>[?subject=...]` | email format check; subject URL-encoded |
| media, volume, dark mode, screenshot, lock screen | fixed `osascript` / `screencapture` / `pmset` commands | no user input |

On Windows the same validated buttons map to `ShellExecute` (links and Start menu apps, looked up by exact name),
fixed key presses, a fixed registry value (dark mode) and `LockWorkStation`. File permissions there come from the
user's profile folder, since Windows has no `600`/`700` modes.

There is no action that runs arbitrary commands, and no request field is ever executed.
Invalid entries are skipped when the file is read and rejected when saved from Studio.

## Logo upload

- Maximum 1 MB.
- The file type is detected from the **magic bytes**: PNG (`\x89PNG`), JPEG (`\xff\xd8\xff`),
  WebP (`RIFF....WEBP`). SVG, HTML and unknown files are rejected with `415`, which prevents stored XSS
  through scriptable image formats.
- Saved as `~/.shortpal/logo.<ext>` (600) and served from `GET /api/logo` (authenticated) with
  `X-Content-Type-Options: nosniff`.

## Browser hardening

- Content Security Policy on app pages; `Referrer-Policy: no-referrer`.
- Framing: every response sends `X-Frame-Options: DENY`, except the authenticated phone panel (`/`), which sends
  `X-Frame-Options: SAMEORIGIN` and `frame-ancestors 'self'` so the loopback-only Studio can show it as a live
  preview. Studio itself stays `frame-ancestors 'none'` and allows only same-origin frames (`frame-src 'self'`).
  The preview frame ignores pointer input.
- The web UI builds DOM nodes with `textContent` and safe DOM methods for all data coming from the server
  or from user input.
- Cookie-authenticated button presses and approval decisions require a same-origin `Origin` (or `Referer`);
  a missing or foreign one gets `403`.

## Claude Code hooks

The hook bridge talks only to `127.0.0.1` with the bearer key. If the panel is offline or nobody answers,
it returns no decision and Claude Code shows its normal terminal prompt. Approval previews are shown up to
8,000 characters; if a request is truncated, the server rejects `allow` with `409` so truncated content can
only be denied or handed back to the terminal (`terminal`). Every field of a Bash, Write or Edit call is listed,
including flags such as `dangerouslyDisableSandbox`, and control, bidirectional and zero-width characters are
printed as `[U+202E]`, so the preview matches what will run. The hook installer is a dry run by default and
backs up `~/.claude/settings.json` before writing.

## Connection limits

Each socket read or write times out after 30 seconds. Oversized and chunked request bodies are refused and the
connection is closed, so leftover bytes are never read as another request.

## No outbound traffic

The server makes no outbound network requests and has no telemetry or auto-update. Runtime dependencies:
Python 3.9+ standard library, plus the vendored QR generator `vendor/qrcode.js`
(MIT, Copyright (c) 2009 Kazuhiko Arase), which runs only in the local pairing pages.

## LAN HTTP caveat

Traffic between the phone and the computer is plain HTTP. Anyone who can capture traffic on the same
network could see the session cookie or content. Use ShortPal only on a trusted Wi-Fi network.
A future version may add HTTPS with a local certificate.
