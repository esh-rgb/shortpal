#!/bin/bash
# Start ShortPal in the background (wrapper around the CLI).
exec "$(cd "$(dirname "$0")" && pwd)/bin/shortpal" start "$@"
