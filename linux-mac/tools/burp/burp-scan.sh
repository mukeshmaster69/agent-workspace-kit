#!/usr/bin/env bash
# burp-scan.sh - compatibility wrapper around burp-scan.py.
set -eu
exec python3 "$(cd "$(dirname "$0")" && pwd)/burp-scan.py" "$@"
