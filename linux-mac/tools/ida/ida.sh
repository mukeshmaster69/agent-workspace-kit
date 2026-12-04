#!/usr/bin/env bash
# ida.sh - launch, stop, or inspect the headless IDA (idalib) MCP service.
#
# POSIX replacement for tools/ida/ida.ps1. One target per service instance;
# starting a new target stops the existing listener first because idalib holds
# an exclusive database lock.
#
# The service is loopback-only and unauthenticated:
#   http://127.0.0.1:<port>/sse
#
# Usage:
#   ./ida.sh --target /cases/sample
#   ./ida.sh --status
#   ./ida.sh --stop
#
# Options:
#   --target, -t PATH      binary to analyse
#   --status               report the listener and its pid
#   --stop                 kill the listener and any idalib-mcp process
#   --server PATH          idalib-mcp binary (default ~/.local/bin/idalib-mcp)
#   --port N               SSE port (default 8745)
#   --timeout N            readiness wait in seconds (default 90)
set -u

TARGET=""
STATUS=0
STOP=0
SERVER="${HOME}/.local/bin/idalib-mcp"
PORT=8745
TIMEOUT=90

usage() {
    sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        -t|--target|-Target) TARGET="${2:-}"; shift 2 ;;
        --status|-Status) STATUS=1; shift ;;
        --stop|-Stop) STOP=1; shift ;;
        --server|-Server) SERVER="${2:-}"; shift 2 ;;
        --port|-Port) PORT="${2:-}"; shift 2 ;;
        --timeout|--timeout-sec|-TimeoutSec) TIMEOUT="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        -*) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
        *) TARGET="$1"; shift ;;
    esac
done

listener_pid() {
    if command -v lsof >/dev/null 2>&1; then
        lsof -nP -iTCP:"$PORT" -sTCP:LISTEN -t 2>/dev/null | head -n 1
        return 0
    fi
    if command -v ss >/dev/null 2>&1; then
        ss -ltnp 2>/dev/null | awk -v p=":${PORT}" '
            $4 ~ p {
                if (match($0, /pid=[0-9]+/)) {
                    print substr($0, RSTART + 4, RLENGTH - 4)
                    exit
                }
            }'
        return 0
    fi
    return 0
}

port_open() {
    (exec 3<>"/dev/tcp/127.0.0.1/${PORT}") 2>/dev/null && exec 3>&- 3<&-
}

stop_service() {
    local pid
    pid="$(listener_pid)"
    if [ -n "$pid" ]; then
        kill "$pid" 2>/dev/null || true
    fi
    if command -v pgrep >/dev/null 2>&1; then
        pgrep -f 'idalib-mcp' 2>/dev/null | while read -r other; do
            [ -n "$other" ] && kill "$other" 2>/dev/null || true
        done
    fi
}

if [ "$STATUS" -eq 1 ]; then
    pid="$(listener_pid)"
    if [ -n "$pid" ]; then
        echo "idalib-mcp: RUNNING (pid ${pid}) -> http://127.0.0.1:${PORT}/sse"
    else
        echo "idalib-mcp: NOT RUNNING"
    fi
    exit 0
fi

if [ "$STOP" -eq 1 ]; then
    stop_service
    sleep 2
    if [ -n "$(listener_pid)" ]; then
        echo "port ${PORT} is still held by pid $(listener_pid)" >&2
        exit 1
    fi
    echo "idalib-mcp: stopped (port ${PORT} free)"
    exit 0
fi

if [ -z "$TARGET" ]; then
    echo "no target given: pass --target <binary>, or use --status / --stop" >&2
    exit 1
fi
if [ ! -f "$TARGET" ]; then
    echo "target not found: ${TARGET}" >&2
    exit 1
fi
if [ ! -x "$SERVER" ]; then
    echo "server not found or not executable: ${SERVER}" >&2
    echo "place idalib-mcp there, or pass --server <path>" >&2
    exit 1
fi

TARGET="$(cd "$(dirname "$TARGET")" && pwd)/$(basename "$TARGET")"

if [ -n "$(listener_pid)" ]; then
    echo "idalib-mcp: stopping pid $(listener_pid) on port ${PORT} before switch"
    stop_service
    sleep 2
else
    if command -v pgrep >/dev/null 2>&1; then
        pgrep -f 'idalib-mcp' 2>/dev/null | while read -r other; do
            [ -n "$other" ] && kill "$other" 2>/dev/null || true
        done
    fi
fi

LOG="${TMPDIR:-/tmp}/idalib-mcp.log"
echo "idalib-mcp: starting for ${TARGET}"
nohup "$SERVER" "$TARGET" >"$LOG" 2>&1 &
LAUNCH_PID=$!

deadline=$(( $(date +%s) + TIMEOUT ))
up=0
while [ "$(date +%s)" -lt "$deadline" ]; do
    sleep 3
    if port_open; then
        up=1
        break
    fi
    if ! kill -0 "$LAUNCH_PID" 2>/dev/null; then
        break
    fi
done

if [ "$up" -eq 1 ]; then
    pid="$(listener_pid)"
    echo "idalib-mcp: UP (pid ${pid:-$LAUNCH_PID}) -> http://127.0.0.1:${PORT}/sse ctx=${TARGET}"
    echo 'next: list tools -> "ida" namespace, then get_metadata()'
    exit 0
fi

echo "idalib-mcp failed to start for ${TARGET} within ${TIMEOUT}s (port ${PORT})" >&2
if [ -s "$LOG" ]; then
    echo "---- ${LOG} ----" >&2
    tail -n 20 "$LOG" >&2
fi
exit 1
