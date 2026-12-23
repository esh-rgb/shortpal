#!/bin/bash
# Stop ShortPal (wrapper around the CLI; does not delete anything).
exec "$(cd "$(dirname "$0")" && pwd)/bin/shortpal" stop "$@"
