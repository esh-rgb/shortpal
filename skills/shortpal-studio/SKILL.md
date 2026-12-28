---
name: shortpal-studio
description: Edit ShortPal Studio and the phone button board from free-language requests in Hebrew or English. Use when the user asks to change ShortPal, Studio, the phone panel, shortcuts, buttons, layout, title, colors, WhatsApp or mailto buttons, or to add, remove, rename, resize, or reorder panel buttons.
---

# ShortPal Studio

Edit the local ShortPal Studio from free language. The phone never edits buttons. All changes stay on this computer.

## Find the install

Use the first path that exists:

1. `./bin/shortpal` in the ShortPal repo
2. `shortpal` on `PATH`

## Workflow

1. Run `shortpal studio show` and read the JSON.
2. Translate the user request into a full next state.
3. Keep every existing button unless the user asked to remove or replace it.
4. Send the full `buttons` list when any button changes. Send `config` when title, subtitle, accent, columns, scale, or screensaver changes.
5. Apply with `shortpal studio apply` and JSON on stdin.
6. Run `shortpal studio show` again and report the change in the user's language.

Example:

```bash
shortpal studio show
shortpal studio apply <<'EOF'
{"config":{"columns":3},"buttons":[...]}
EOF
```

## Allowed edits

- Buttons: add, edit, remove, duplicate, reorder, resize (`1x1`, `2x1`, `1x2`, `2x2`)
- Actions only: `open_app`, `open_url`, `whatsapp`, `mailto`, `media_play_pause`, `media_next`, `media_prev`, `volume_mute`, `volume_up`, `volume_down`, `toggle_dark_mode`, `screenshot`, `screen_peek`, `lock_screen`, `zoom_mute`, `zoom_video`, `zoom_share`, `zoom_share_pause`, `zoom_chat`, `zoom_participants`, `zoom_hand`, `zoom_view`, `zoom_reactions`, `zoom_invite`, `zoom_camera`, `zoom_fullscreen`, `zoom_record`, `zoom_slide_prev`, `zoom_slide_next`, `teams_mute`, `teams_video`, `teams_share`, `teams_hand`, `teams_lobby`
- Config: `title`, `subtitle`, `accent` (`#RRGGBB`), `columns` (2, 3, 4), `scale` (`compact`, `normal`, `large`), `screensaver_minutes` (0, 1, 3, 5)
- Ids: lowercase letters, digits, `-` or `_`
- Links: `http://` or `https://` only
- WhatsApp: country code, 7 to 15 digits
- Max 60 buttons

## Forbidden

- Do not read, print, copy, or paste `token`, `pair.html`, pairing URLs, or QR contents.
- Do not call `/api/admin/pairing` or open `pair.html` unless the user asked to pair a phone.
- Do not rotate the access key unless the user explicitly asked to disconnect every device.
- Do not add shell commands, scripts, `file://`, `javascript:`, or any action outside the allowlist.
- Do not edit buttons from the phone or expose Studio on the LAN.
- Do not upload a logo unless the user provided an image file.

## If apply fails

Read the error, fix the JSON, and apply again. Do not hand-edit around validation.
