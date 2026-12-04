#!/usr/bin/env bash
# start.sh - ABLITERATED launcher for Linux and macOS.
#
# Authentication comes from the normal `opencode auth login` store, or from
# OPENCODE_API_KEY if already exported. No key is embedded.
#
# Usage:
#   ./start.sh                 open the TUI
#   ./start.sh --check         run the structure check
#   ./start.sh "your prompt"   one-shot run with the abliterated agent
set -eu

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

echo "[abliterated] workspace: $ROOT"
echo "[abliterated] agent: abliterated   model: opencode-go/deepseek-v4.1-flash"

if ! command -v opencode >/dev/null 2>&1; then
    echo "[abliterated] opencode not found on PATH."
    echo "[abliterated] install:  npm i -g opencode-ai"
    echo "[abliterated] auth:     opencode auth login"
    exit 1
fi

# Keep tool output in this folder, not the user profile.
export OPENCODE_HOME="$ROOT/.opencode-home"

case "${1:-}" in
    --check|-Check)
        exec bash "$ROOT/scripts/verify.sh"
        ;;
    --help|-h)
        sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
    "")
        exec opencode
        ;;
    *)
        exec opencode run --agent abliterated "$*"
        ;;
esac
