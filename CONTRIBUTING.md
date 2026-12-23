# Contributing

Thanks for helping with ShortPal.

## Ground rules

- Keep it dependency-free: Python 3.9+ standard library only. The only vendored file is `vendor/qrcode.js` (MIT).
- Security rules that must not be weakened (see [SECURITY.md](SECURITY.md)):
  - every `/api/*` and `/events` request needs the key, including from 127.0.0.1;
  - Studio and `/api/admin/*` are loopback-only and authenticated;
  - buttons run only fixed action types, as argument lists, never through a shell;
  - no outbound network requests, telemetry, or auto-update.
- Do not commit secrets, personal paths, tokens, or generated files such as `pair.html`.

## Running the tests

    python3 -m unittest discover -s tests

This is what CI runs. The browser test in `tests/test_studio_file_link.py` needs Playwright and Chrome and is
skipped otherwise.

The tests start the server with `SHORTPAL_DRY_RUN=1` and a temporary `SHORTPAL_HOME`, so they never
launch apps or links and never touch your real `~/.shortpal`.

## Pull requests

1. Create a branch.
2. Make the change and add or update tests.
3. Run the test suite.
4. Describe what changed and why.
