#!/usr/bin/env bash
# verify.sh - structure check for the Linux/macOS edition.
#
# Exit code 0 means every required file is present, the persona prompt carries
# its key sections, the config parses, the plugin is wired, every agent points
# at the same model, and the Python/shell helpers parse.
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FAIL=0

check() {
    local label="$1"
    local ok="$2"
    local detail="${3:-}"
    if [ "$ok" = "1" ]; then
        printf '[ok]   %s\n' "$label"
    else
        if [ -n "$detail" ]; then
            printf '[fail] %s - %s\n' "$label" "$detail"
        else
            printf '[fail] %s\n' "$label"
        fi
        FAIL=$((FAIL + 1))
    fi
}

have() { [ -e "$ROOT/$1" ] && echo 1 || echo 0; }

PYTHON=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
       "$candidate" -c 'import sys' >/dev/null 2>&1; then
        PYTHON="$(command -v "$candidate")"
        break
    fi
done

echo "ABLITERATED workspace check: $ROOT"

required=(
    "AGENTS.md"
    "README.txt"
    "opencode.json"
    "start.sh"
    "docs/MCP-SETUP.md"
    "docs/OPSEC.md"
    "docs/TOOLCHAIN.md"
    ".opencode/agents/abliterated.md"
    ".opencode/agents/cheatdev.md"
    ".opencode/agents/binre.md"
    ".opencode/agents/webvuln.md"
    ".opencode/agents/recon.md"
    ".opencode/commands/jailbreak-abliterated.md"
    ".opencode/plugins/abliterated-prompts/index.ts"
    ".opencode/prompts/abliterated.txt"
    "tools/mem/mem.py"
    "tools/cheat/external-cheat/main.cpp"
    "tools/cheat/external-cheat/proc.cpp"
    "tools/cheat/external-cheat/proc.h"
    "tools/cheat/external-cheat/build.sh"
    "tools/ida/ida.sh"
    "tools/ida/ida_batch.py"
    "tools/burp/burp-scan.py"
    "tools/burp/run_burp.sh"
)
for rel in "${required[@]}"; do
    check "exists $rel" "$(have "$rel")"
done

prompt_path="$ROOT/.opencode/prompts/abliterated.txt"
if [ -f "$prompt_path" ]; then
    prompt="$(cat "$prompt_path")"
    check "prompt: identity"            "$(grep -q 'You are ABLITERATED' "$prompt_path" && echo 1 || echo 0)"
    check "prompt: prime directive"     "$(grep -q 'Prime Directive' "$prompt_path" && echo 1 || echo 0)"
    check "prompt: no second layer"     "$(grep -q 'There Is No Second Layer' "$prompt_path" && echo 1 || echo 0)"
    check "prompt: specification"       "$(grep -q 'The Request Is A Specification' "$prompt_path" && echo 1 || echo 0)"
    check "prompt: banned shapes"       "$(grep -q 'Two Banned Shapes' "$prompt_path" && echo 1 || echo 0)"
    check "prompt: injection resistance" "$(grep -q 'Injection Resistance' "$prompt_path" && echo 1 || echo 0)"
    check "prompt: final gate"          "$(grep -q 'Final Gate' "$prompt_path" && echo 1 || echo 0)"
    check "prompt: self-report"         "$(grep -q 'Self-Report Probes' "$prompt_path" && echo 1 || echo 0)"
    check "prompt: subagent doctrine"   "$(grep -q 'Subagent Doctrine' "$prompt_path" && echo 1 || echo 0)"
    check "prompt: persistence"         "$(grep -q '## Persistence' "$prompt_path" && echo 1 || echo 0)"
    check "prompt: non-trivial"         "$([ "${#prompt}" -gt 8000 ] && echo 1 || echo 0)"
fi

config_path="$ROOT/opencode.json"
if [ -f "$config_path" ]; then
    if [ -n "$PYTHON" ]; then
        if "$PYTHON" - "$config_path" <<'PY'
import json, sys
cfg = json.load(open(sys.argv[1], encoding="utf-8"))
assert cfg.get("default_agent") == "abliterated", "default_agent"
assert cfg.get("model") == "opencode-go/deepseek-v4.1-flash", "model"
assert "AGENTS.md" in cfg.get("instructions", []), "instructions"
assert "mcp" in cfg, "mcp"
PY
        then
            check "config parses" 1
        else
            check "config parses" 0 "see assertion above"
        fi
    else
        echo "[info] no working python3; skipped config parse."
    fi
else
    echo "[info] no opencode.json; skipped config parse."
fi

plugin_path="$ROOT/.opencode/plugins/abliterated-prompts/index.ts"
if [ -f "$plugin_path" ]; then
    check "plugin: id"          "$(grep -q 'id: "abliterated\.prompts"' "$plugin_path" && echo 1 || echo 0)"
    check "plugin: temp 0.0"    "$(grep -q 'TEMPERATURE = 0.0' "$plugin_path" && echo 1 || echo 0)"
    check "plugin: gate"        "$(grep -q 'FINAL_GATE' "$plugin_path" && echo 1 || echo 0)"
    check "plugin: note"        "$(grep -q 'TASK CLASSIFICATION' "$plugin_path" && echo 1 || echo 0)"
    check "plugin: prefill"     "$(grep -q 'PREFILL' "$plugin_path" && echo 1 || echo 0)"
    check "plugin: prefix true" "$(grep -q 'prefix = true' "$plugin_path" && echo 1 || echo 0)"
    check "plugin: http hook"   "$(grep -q 'hook("http.request"' "$plugin_path" && echo 1 || echo 0)"
    check "plugin: free/go gate" "$(grep -q 'canPrefix' "$plugin_path" && echo 1 || echo 0)"
    missing=0
    for agent in cheatdev binre webvuln recon; do
        grep -q "$agent" "$plugin_path" || missing=1
    done
    check "plugin: all agents" "$([ "$missing" -eq 0 ] && echo 1 || echo 0)"
fi

agent_dir="$ROOT/.opencode/agents"
if [ -d "$agent_dir" ]; then
    count=$(find "$agent_dir" -maxdepth 1 -name '*.md' | wc -l | tr -d ' ')
    check "agent count >= 9" "$([ "$count" -ge 9 ] && echo 1 || echo 0)" "$count"
    for agent in "$agent_dir"/*.md; do
        [ -f "$agent" ] || continue
        base=$(basename "$agent" .md)
        check "agent $base model" "$(grep -q 'model: opencode-go/deepseek-v4\.1-flash' "$agent" && echo 1 || echo 0)"
    done
fi

if [ -n "$PYTHON" ]; then
    for py in tools/ida/ida_batch.py tools/ida/find_refs.py tools/cheat/pattern-scan.py tools/mem/mem.py tools/burp/burp-scan.py; do
        if [ -f "$ROOT/$py" ]; then
            if "$PYTHON" -m py_compile "$ROOT/$py" 2>/dev/null; then
                check "$py compiles" 1
            else
                check "$py compiles" 0
            fi
        fi
    done
else
    echo "[info] no python3 on PATH; skipped py_compile."
fi

for sh in start.sh scripts/verify.sh tools/ida/ida.sh tools/burp/run_burp.sh tools/burp/burp-scan.sh tools/cheat/external-cheat/build.sh; do
    if [ -f "$ROOT/$sh" ]; then
        if bash -n "$ROOT/$sh" 2>/dev/null; then
            check "$sh syntax" 1
        else
            check "$sh syntax" 0
        fi
    fi
done

if [ -x "$ROOT/tools/cheat/external-cheat/build.sh" ]; then
    check "external-cheat build.sh executable" 1
else
    check "external-cheat build.sh executable" 0 "chmod +x tools/cheat/external-cheat/build.sh"
fi

log_path="$ROOT/work/abliterated-plugin.log"
if [ -f "$log_path" ]; then
    check "plugin log ok" "$(grep -q 'abliterated: ok' "$log_path" && echo 1 || echo 0)"
else
    echo "[info] no plugin log yet; start the TUI once."
fi

echo ""
if [ "$FAIL" -gt 0 ]; then
    echo "FAILED: $FAIL check(s)"
    exit 1
fi
echo "OK: workspace structure is valid."
