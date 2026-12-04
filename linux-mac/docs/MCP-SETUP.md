# MCP setup — IDA 9.4 + Burp 2025.12.5, end to end

Observed versions on the reference install: **IDA Professional 9.4** and
**Burp Suite Professional 2025.12.5**. Both auto-update by default and both break
their integrations when they do; pin them.

Ports, all loopback-only and unauthenticated:

| Port | Owner | Purpose |
|---|---|---|
| 8745 | `idalib-mcp` | IDA analysis over HTTP/SSE |
| 1337 | Burp | REST API (keyless, loopback) |
| 8080 | Burp | proxy listener |
| 9876 | Burp MCP extension | MCP server over SSE (optional) |

Nothing here needs LAN access. Block all four inbound from remote addresses:

```bash
# Linux (nftables)
sudo nft add rule inet filter input tcp dport '{ 8745, 1337, 8080, 9876 }' \
  ct state new drop

# macOS (pf) — add to /etc/pf.conf, then reload
# block in proto tcp from any to any port { 8745, 1337, 8080, 9876 }
sudo pfctl -f /etc/pf.conf
```

On macOS the same rule applies because all four listeners bind to `127.0.0.1`
only; the block is belt-and-braces.

---

## 1. Prerequisites

| Requirement | Notes |
|---|---|
| IDA Professional 9.4 | Linux: `/opt/ida-9.4/`; macOS: `/Applications/IDA Professional 9.4.app/Contents/MacOS/` |
| `idapro.hexlic` | in the install directory |
| `idalib/python/` | present in 9.0+; missing means the install predates idalib |
| Java 21+ | must match the build the Burp loader targets |
| Burp Pro 2025.12.5 | `burpsuite_pro.jar` under `BURP_HOME` |
| Heap | `-Xmx3G` is the practical ceiling on a 7–8 GB box |
| `~/.local/bin/` | home for `idalib-mcp`, `mcp-proxy` |

Files in this workspace:

```
tools/ida/ida.sh          service launch / --stop / --status
tools/ida/ida_batch.py    idat -A -S batch dump
tools/ida/find_refs.py    idat -A -S xref finder
tools/burp/run_burp.sh    the only supported Burp launcher
tools/burp/burp-scan.py   REST scanner client
tools/burp/extensions.txt extension set the settings file should carry
```

---

## 2. IDA: licence and decompiler verification

Do this before any scripting. A bad licence makes every later failure look like
a scripting bug.

```bash
IDA="${IDA_HOME:-/opt/ida-9.4}"            # macOS: "/Applications/IDA Professional 9.4.app/Contents/MacOS"

# 1. licence file present and readable; note the expiry
ls -l "$IDA/idapro.hexlic"

# 2. decompiler actually loads under the headless engine
cat >/tmp/hello.py <<'PY'
import ida_auto, ida_hexrays
ida_auto.auto_wait()
print("HELLO_FROM_IDAT")
PY
"$IDA/idat" -A -S"/tmp/hello.py" -L/tmp/hello.log /cases/sample
grep -n 'Hex-Rays Decompiler plugin has been loaded' /tmp/hello.log
```

A log line naming the plugin version means the licence is good. No line means the
licence or a binary patch is wrong — fix that first.

If the install uses patched binaries, keep the originals as `*.orig` and **do not
restore them**: restoring reverts licence handling and the decompiler stops
loading. Record SHA-256 of each patched binary and the installer so a silent
auto-update is provable:

```bash
sha256sum "$IDA/idat" "$IDA/libida.so"       # Linux
shasum -a 256 "$IDA/idat" "$IDA/libida.dylib" # macOS
```

---

## 3. Install the MCP binaries

Copy these into `~/.local/bin/` and make them executable:

```
idalib-mcp    per-target analysis server (SSE, port 8745)
ida-pro-mcp   bridge to a running GUI instance (optional)
mcp-proxy     stdio -> SSE adapter for MCP clients
```

```bash
chmod +x ~/.local/bin/idalib-mcp ~/.local/bin/mcp-proxy
```

`tools/ida/ida.sh` defaults `--server` to `~/.local/bin/idalib-mcp`; pass
`--server` if the binaries live elsewhere.

---

## 4. IDA service: `tools/ida/ida.sh`

```bash
# start for one target (stops any old listener first, waits up to 90 s)
tools/ida/ida.sh --target /cases/frozen/sample

# state
tools/ida/ida.sh --status
# idalib-mcp: RUNNING (pid 12345) -> http://127.0.0.1:8745/sse

# stop; the database lock is released
tools/ida/ida.sh --stop
```

Overrides: `--server <binary>`, `--port` (8745), `--timeout` (90).

Rules that come from the tool, not from taste:

- **One target per instance.** There is no in-place switch; re-run with a new
  `--target`.
- **Exclusive database lock.** Stop the service before opening the same file in
  the GUI, and never replace the input while analysis is running.
- **Freeze a copy.** Analyse a snapshot, not the live artefact.
- **Carve big images.** Keep the same `ImageBase` and one section at the original
  RVA, so addresses still match the original.

Full procedure: `tools/ida/README.md`.

---

## 5. Enable the `ida` MCP block

`opencode.json` in this workspace ships both MCP blocks **disabled**:

```json
"mcp": {
  "ida": {
    "type": "local",
    "command": [
      "mcp-proxy",
      "http://127.0.0.1:8745/sse"
    ],
    "enabled": false
  },
  ...
}
```

**Shape (a) — proxy to the SSE service (recommended, survives target switches)**

```json
"ida": {
  "type": "local",
  "command": [
    "mcp-proxy",
    "http://127.0.0.1:8745/sse"
  ],
  "enabled": true
}
```

**Shape (b) — spawn idalib directly against a fixed target**

```json
"ida": {
  "type": "local",
  "command": [
    "/Users/<user>/.local/bin/idalib-mcp",
    "/cases/frozen/sample"
  ],
  "enabled": true
}
```

Shape (b) is only acceptable when the target never changes: it opens one binary
per client start. Then restart the client — tool lists are resolved at start, so
a config edit never affects a running session.

---

## 6. Burp: launch and autostart

`tools/burp/run_burp.sh` is the single source of truth. Order is load-bearing:

```bash
"$BURP_JAVA" -Xms512m -Xmx3G \
  --add-opens=java.base/java.lang=ALL-UNNAMED \
  -jar "$BURP_HOME/burpsuite_pro.jar" \
  "--user-config-file=$BURP_USER_CONFIG" \
  --temporary-project
```

- JVM flags (`-Xms`, `-Xmx`, `--add-opens`, any `-javaagent`) go **before** `-jar`.
- Burp flags (`--user-config-file`, `--temporary-project`) go **after** `-jar`.

A flag on the wrong side gives either a JVM error or, worse, a clean start with the
settings file ignored and no licence applied. Placeholders at the top of the file:
`BURP_HOME` (Linux `/opt/BurpSuitePro`, macOS
`/Applications/Burp Suite Professional.app/Contents/Resources/app`) and
`BURP_USER_CONFIG` (default `~/Documents/for agent.json`). Both can be overridden
by environment variables.

Start Burp by hand only through this file. For a durable process:

**Linux — systemd user unit**

```ini
# ~/.config/systemd/user/burp.service
[Unit]
Description=Burp Suite Pro
After=graphical-session.target

[Service]
Type=simple
ExecStart=%h/agent-workspace-kit/tools/burp/run_burp.sh
Restart=on-failure
RestartSec=4

[Install]
WantedBy=graphical-session.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now burp.service
systemctl --user status burp.service
```

**macOS — launchd agent**

```xml
<!-- ~/Library/LaunchAgents/local.burp.plist -->
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>local.burp</string>
  <key>ProgramArguments</key>
  <array><string>/Users/REPLACE/agent-workspace-kit/tools/burp/run_burp.sh</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><false/>
</dict>
</plist>
```

```bash
launchctl bootstrap gui/"$(id -u)" ~/Library/LaunchAgents/local.burp.plist
launchctl print gui/"$(id -u)"/local.burp | head -20
```

Clean restart (also stops the orphaned Java process, which otherwise keeps
1337/8080):

```bash
# Linux
systemctl --user stop burp.service
pkill -f 'burpsuite_pro.jar' || true
sleep 4
systemctl --user start burp.service

# macOS
launchctl bootout gui/"$(id -u)"/local.burp || true
pkill -f 'burpsuite_pro.jar' || true
sleep 4
launchctl bootstrap gui/"$(id -u)" ~/Library/LaunchAgents/local.burp.plist
```

The settings file must carry: licence state, REST API enabled with "allow access
without API key" on and loopback only, proxy listener on 8080, the saved
extension list (jars in `~/.BurpSuite/bapps/`), and UI preferences. Typical
extension set, as listed in `tools/burp/extensions.txt`:

MCP Server, JWT Editor, JSON Web Tokens, Param Miner, Turbo Intruder,
Auth Analyzer, Backslash Powered Scanner, Active Scan++, HTTP Request Smuggler,
Collaborator Everywhere, Hackvertor, Logger++, JS Miner, Retire.js,
Content Type Converter.

User settings are only written on a graceful save
(Settings → Manage global settings → **Save user settings**). Killing the process
loses unsaved changes.

---

## 7. Enable the `burp` MCP block

The Burp MCP extension listens on 9876 (SSE) once enabled. The shipped block:

```json
"burp": {
  "type": "local",
  "command": [
    "npx",
    "-y",
    "@modelcontextprotocol/server-sse-client",
    "http://127.0.0.1:9876/sse"
  ],
  "enabled": false
}
```

Set `"enabled": true` and restart the client. UNVERIFIED: that the `npx`
`@modelcontextprotocol/server-sse-client` package is the right bridge for this
Burp extension build; the workspace ships it as the default. If the namespace
stays absent while 9876 is listening, that package is the first suspect — an
`mcp-proxy http://127.0.0.1:9876/sse` entry is the fallback shape.

The extension's enable flag is not fully persisted: after a Burp restart the MCP
extension typically comes back disabled and 9876 is closed. Toggling it off→on in
the Burp UI re-arms it, and the MCP client entry reconnects once it is listening.

---

## 8. Smoke tests

```bash
# port probes (bash /dev/tcp, no netcat dependency)
for p in 8745 1337 8080 9876; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
    echo "$p OPEN"; exec 3>&- 3<&-
  else
    echo "$p CLOSED"
  fi
done

# IDA
tools/ida/ida.sh --status

# Burp REST
curl -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:1337/v0.1/
```

From a client that loaded the config:

```
list tools     -> an "ida" namespace should appear
get_metadata() -> path, module, hashes
```

Scan smoke test (writes `work/runs/<slug>/issues.json` and `issues.md`):

```bash
python3 tools/burp/burp-scan.py --url "https://target/,https://api.target/x" --name smoke
```

The status bar should read `Memory: … of 3.00GB`.

---

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| MCP extension is disabled again after a Burp restart; 9876 closed | Extension enable flags are not fully persisted | Burp UI → Extensions → MCP Server: toggle off→on. The MCP client reconnects once it is listening. Re-save user settings. |
| Scan sits at 0 % audit, API returns `paused` | Global "Task execution is paused" banner is up | Resume on the Dashboard (the script warns when it sees `paused`) |
| Proxy history and scan results gone after restart | `--temporary-project`: state is disposable | Export into `work/runs/<slug>/` every run; `burp-scan.py` already writes `issues.json` / `issues.md` |
| `ida.sh` reports port 8745 held, or Burp start fails "address in use" | Orphaned `idalib-mcp` or Java process from a previous session | `tools/ida/ida.sh --stop`; for Burp use the clean-restart block in §6; confirm with `lsof -nP -iTCP:8745,1337,8080,9876 -sTCP:LISTEN` |
| `ida` / `burp` namespace missing after a config edit | Tool lists are resolved at client start | Restart the client; a config edit never affects a running session. Touch the config file to force a reload if the restart is not enough. |
| REST API returns 401 | API key requirement on | Settings → Suite → REST API: enable API, turn on "allow access without API key", loopback only |
| Scan poll returns 404 mid-run | Burp restarted; temporary project dropped the task ID | Re-run the scan; task IDs are never persisted between runs for this reason |
| Decompiler missing / `decompile()` fails everywhere | Licence or patched-binary handling broken | Re-run the `-L` log check in §2 before debugging scripts |
| `ida.sh --target` fails: target not found / DB locked | Wrong path, or the database is open in the GUI | Analyse a frozen copy; stop the service before GUI inspection |
| `idat` gets no functions for a carved blob | No entry point and nobody told IDA the bytes are code | Force `del_items` → `create_insn` → `add_func`; in 9.4 `add_func` returns `bool`, so re-fetch with `get_func()` |
| `task_for_pid` / ptrace denied | SIP or Yama restricting the debugger | macOS: run with `sudo`; Linux: check `/proc/sys/kernel/yama/ptrace_scope` |

---

## 10. Order of bring-up on a fresh machine

1. Install Java, then Burp; drop the settings file; enable the user unit or
   launchd agent; verify 1337/8080.
2. Install IDA 9.4; confirm licence and that the decompiler plugin loads under
   `idat`.
3. Place `idalib-mcp` / `mcp-proxy`; `chmod +x tools/ida/ida.sh`; register
   the MCP entry; verify `get_metadata()` on a small ELF/Mach-O.
4. Record hashes of every binary and installer used.
5. Run both verification checklists in `tools/ida/README.md` §7 and this file §8
   before starting real work.
