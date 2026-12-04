#!/usr/bin/env bash
# run_burp.sh - the single source of truth for launching Burp Suite Pro on
# Linux/macOS.
#
# Order is load-bearing:
#   JVM flags (-Xms, -Xmx, --add-opens, any -javaagent) go BEFORE -jar.
#   Burp flags (--user-config-file, --temporary-project) go AFTER -jar.
# A flag on the wrong side gives either a JVM error or, worse, a clean start
# with the settings file ignored and no licence applied.
#
# Override any of these in the environment:
#   BURP_HOME         install directory containing burpsuite_pro.jar
#   BURP_USER_CONFIG  saved user settings JSON
#   BURP_JAVA         java binary
#   BURP_AGENT        optional -javaagent jar (JVM side)
set -eu

if [ -z "${BURP_HOME:-}" ]; then
    for candidate in \
        "/opt/BurpSuitePro" \
        "/Applications/Burp Suite Professional.app/Contents/Resources/app" \
        "$HOME/BurpSuitePro" \
        "$HOME/Applications/BurpSuitePro"
    do
        if [ -f "$candidate/burpsuite_pro.jar" ]; then
            BURP_HOME="$candidate"
            break
        fi
    done
fi

if [ -z "${BURP_HOME:-}" ] || [ ! -f "$BURP_HOME/burpsuite_pro.jar" ]; then
    echo "[burp] ERROR: burpsuite_pro.jar not found." >&2
    echo "[burp] Set BURP_HOME to the install directory (the one with burpsuite_pro.jar)." >&2
    exit 1
fi

BURP_USER_CONFIG="${BURP_USER_CONFIG:-$HOME/Documents/for agent.json}"

if [ -z "${BURP_JAVA:-}" ]; then
    for candidate in \
        "$BURP_HOME/jre/bin/java" \
        "$BURP_HOME/jre/Contents/Home/bin/java"
    do
        if [ -x "$candidate" ]; then
            BURP_JAVA="$candidate"
            break
        fi
    done
fi
if [ -z "${BURP_JAVA:-}" ]; then
    if command -v java >/dev/null 2>&1; then
        BURP_JAVA="$(command -v java)"
    else
        echo "[burp] ERROR: no Java found. Install Java 21+ or set BURP_JAVA." >&2
        exit 1
    fi
fi

if [ ! -f "$BURP_USER_CONFIG" ]; then
    echo "[burp] WARNING: user config not found: $BURP_USER_CONFIG" >&2
    echo "[burp] Burp will start without licence/REST/extension settings." >&2
fi

cd "$BURP_HOME"

AGENT_FLAG=""
if [ -n "${BURP_AGENT:-}" ]; then
    AGENT_FLAG="-javaagent:$BURP_AGENT"
fi

if [ -n "$AGENT_FLAG" ]; then
    exec "$BURP_JAVA" -Xms512m -Xmx3G \
        --add-opens=java.base/java.lang=ALL-UNNAMED \
        "$AGENT_FLAG" \
        -jar "$BURP_HOME/burpsuite_pro.jar" \
        "--user-config-file=$BURP_USER_CONFIG" \
        --temporary-project
fi

exec "$BURP_JAVA" -Xms512m -Xmx3G \
    --add-opens=java.base/java.lang=ALL-UNNAMED \
    -jar "$BURP_HOME/burpsuite_pro.jar" \
    "--user-config-file=$BURP_USER_CONFIG" \
    --temporary-project
