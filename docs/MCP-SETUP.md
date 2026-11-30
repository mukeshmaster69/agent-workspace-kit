# MCP setup — IDA 9.4 + Burp 2025.12.5, end to end

Observed versions on the reference install: **IDA Professional 9.4** and
**Burp Suite Professional 2025.12.5**. Both auto-update by default and both break
their integrations when they do; pin them.

Ports, all loopback-only and unauthenticated:

| Port | Owner | Purpose |
|---|---|---|
| 8745 | `idalib-mcp.exe` | IDA analysis over HTTP/SSE |
| 1337 | Burp | REST API (keyless, loopback) |
| 8080 | Burp | proxy listener |
| 9876 | Burp MCP extension | MCP server over SSE (optional) |

Nothing here needs LAN access. Block all four inbound from remote addresses.

---

## 1. Prerequisites

| Requirement | Notes |
|---|---|
| IDA Professional 9.4 | `C:\Program Files\IDA Professional 9.4\` by default |
| `idapro.hexlic` | in the install directory |
| `idalib\python\` | present in 9.0+; missing means the install predates idalib |
| Java 21+ | must match the build the Burp loader targets |
| Burp Pro 2025.12.5 | `C:\Program Files\BurpSuitePro\burpsuite_pro.jar` |
| Heap | `-Xmx3G` is the practical ceiling on a 7–8 GB box |
| `%USERPROFILE%\.local\bin\` | home for `idalib-mcp.exe`, `mcp-proxy.exe` |

Files in this workspace:

```
tools\ida\ida.ps1          service launch / -Stop / -Status
tools\ida\ida_batch.py     idat.exe -A -S batch dump
tools\ida\find_refs.py     idat.exe -A -S xref finder
tools\burp\run_burp.cmd    the only supported Burp launcher
tools\burp\burp-scan.ps1   REST scanner client
tools\burp\extensions.txt  extension set the settings file should carry
```

---

## 2. IDA: licence and decompiler verification

Do this before any scripting. A bad licence makes every later failure look like
a scripting bug.

```powershell
$ida = 'C:\Program Files\IDA Professional 9.4'

# 1. licence registry key points at the 9.4 licence
Get-ItemProperty 'HKCU:\Software\Hex-Rays\IDA\Licenses' |
  Select-Object -Property IDAPRO*

# 2. licence file present and readable; note the expiry
Get-Item "$ida\idapro.hexlic" | Select-Object FullName, Length, LastWriteTime

# 3. decompiler actually loads under the headless engine
& "$ida\idat.exe" -A -S"$env:TEMP\hello.py" -L"$env:TEMP\hello.log" C:\cases\sample.exe
Select-String -Path "$env:TEMP\hello.log" -Pattern 'Hex-Rays Decompiler plugin has been loaded'
```

A log line naming the plugin version means the licence is good. No line means the
licence or a binary patch is wrong — fix that first.

If the install uses patched binaries, keep the originals as `*.orig` and **do not
restore them**: restoring reverts licence handling and the decompiler stops
loading. Record SHA-256 of each patched DLL and the installer so a silent
auto-update is provable:

```powershell
Get-FileHash "$ida\ida.exe", "$ida\idat.exe" -Algorithm SHA256
```

---

## 3. Install the MCP binaries

Copy these into `%USERPROFILE%\.local\bin\`:

```
idalib-mcp.exe    per-target analysis server (SSE, port 8745)
ida-pro-mcp.exe   bridge to a running GUI instance (optional)
mcp-proxy.exe     stdio -> SSE adapter for MCP clients
```

`tools\ida\ida.ps1` defaults `-Server` to
`%USERPROFILE%\.local\bin\idalib-mcp.exe`; pass `-Server` if the binaries live
elsewhere.

---

## 4. IDA service: `tools\ida\ida.ps1`

```powershell
# start for one target (stops any old listener first, waits up to 90 s)
tools\ida\ida.ps1 -Target C:\cases\frozen\sample.exe

# state
tools\ida\ida.ps1 -Status
# idalib-mcp: RUNNING (pid 12345, idalib-mcp) -> http://127.0.0.1:8745/sse

# stop; the database lock is released
tools\ida\ida.ps1 -Stop
```

Overrides: `-Server <exe>`, `-Port` (8745), `-TimeoutSec` (90).

Rules that come from the tool, not from taste:

- **One target per instance.** There is no in-place switch; re-run with a new
  `-Target`.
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
      "C:\\Users\\<user>\\.local\\bin\\mcp-proxy.exe",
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
    "C:\\Users\\<user>\\.local\\bin\\mcp-proxy.exe",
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
    "C:\\Users\\<user>\\.local\\bin\\idalib-mcp.exe",
    "C:\\path\\to\\binary.exe"
  ],
  "enabled": true
}
```

Shape (b) is only acceptable when the target never changes: it opens one binary
per client start. Then restart the client — tool lists are resolved at start, so
a config edit never affects a running session.

---

## 6. Burp: launch and scheduled task

`tools\burp\run_burp.cmd` is the single source of truth. Order is load-bearing:

```cmd
"%BURP_JAVA%" -Xms512m -Xmx3G ^
  --add-opens=java.base/java.lang=ALL-UNNAMED ^
  -jar "%BURP_HOME%\burpsuite_pro.jar" ^
  "--user-config-file=%BURP_USER_CONFIG%" ^
  --temporary-project
```

- JVM flags (`-Xms`, `-Xmx`, `--add-opens`, any `-javaagent`) go **before** `-jar`.
- Burp flags (`--user-config-file`, `--temporary-project`) go **after** `-jar`.

A flag on the wrong side gives either a JVM error or, worse, a clean start with the
settings file ignored and no licence applied. Placeholders at the top of the file:
`BURP_HOME` (default `C:\Program Files\BurpSuitePro`) and `BURP_USER_CONFIG`
(default `%USERPROFILE%\Documents\for agent.json`). Both can be overridden by
environment variables.

Start Burp by hand only through this file. For a durable process:

```powershell
$root   = Join-Path $env:USERPROFILE 'tools'
$action = New-ScheduledTaskAction -Execute "$root\tools\burp\run_burp.cmd"
$trigger = New-ScheduledTaskTrigger -AtLogOn
Register-ScheduledTask -TaskName BurpRun -Action $action -Trigger $trigger -RunLevel Highest

Start-ScheduledTask -TaskName BurpRun
(Get-ScheduledTask -TaskName BurpRun).State                 # Running
(Get-ScheduledTaskInfo -TaskName BurpRun).LastTaskResult    # 0 = ok
```

Clean restart (also stops the orphaned Java process, which otherwise keeps
1337/8080):

```powershell
Stop-ScheduledTask -TaskName BurpRun
Get-CimInstance Win32_Process -Filter "Name='java.exe'" |
  Where-Object { $_.CommandLine -match 'burpsuite_pro.jar' } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
Start-Sleep 4
Start-ScheduledTask -TaskName BurpRun
```

The settings file must carry: licence state, REST API enabled with "allow access
without API key" on and loopback only, proxy listener on 8080, the saved
extension list (jars in `%APPDATA%\BurpSuite\bapps\`), and UI preferences. Typical
extension set, as listed in `tools\burp\extensions.txt`:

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
`mcp-proxy.exe http://127.0.0.1:9876/sse` entry is the fallback shape.

The extension's enable flag is not fully persisted: after a Burp restart the MCP
extension typically comes back disabled and 9876 is closed. Toggling it off→on in
the Burp UI re-arms it, and the MCP client entry reconnects once it is listening.

---

## 8. Smoke tests

```powershell
# IDA
Test-NetConnection 127.0.0.1 -Port 8745          # TcpTestSucceeded : True
tools\ida\ida.ps1 -Status

# Burp
Test-NetConnection 127.0.0.1 -Port 1337          # True
Test-NetConnection 127.0.0.1 -Port 8080          # True
Invoke-RestMethod http://127.0.0.1:1337/v0.1/    # 200 => API docs
```

From a client that loaded the config:

```
list tools     -> an "ida" namespace should appear
get_metadata() -> path, module, hashes
```

Scan smoke test (writes `work\runs\<slug>\issues.json` and `issues.md`):

```powershell
tools\burp\burp-scan.ps1 -Url "https://target/,https://api.target/x" -Name smoke
```

The status bar should read `Memory: … of 3.00GB`.

---

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| MCP extension is disabled again after a Burp restart; 9876 closed | Extension enable flags are not fully persisted | Burp UI → Extensions → MCP Server: toggle off→on. The MCP client reconnects once it is listening. Re-save user settings. |
| Scan sits at 0 % audit, API returns `paused` | Global "Task execution is paused" banner is up | Resume on the Dashboard (the script warns when it sees `paused`) |
| Proxy history and scan results gone after restart | `--temporary-project`: state is disposable | Export into `work\runs\<slug>\` every run; `burp-scan.ps1` already writes `issues.json` / `issues.md` |
| `ida.ps1` reports port 8745 held, or Burp start fails "address in use" | Orphaned `idalib-mcp.exe` or Java process from a previous session | `tools\ida\ida.ps1 -Stop`; for Burp use the clean-restart block in §6; confirm with `Get-NetTCPConnection -LocalPort 8745,1337,8080,9876 -State Listen` |
| `ida` / `burp` namespace missing after a config edit | Tool lists are resolved at client start | Restart the client; a config edit never affects a running session. Touch the config file to force a reload if the restart is not enough. |
| REST API returns 401 | API key requirement on | Settings → Suite → REST API: enable API, turn on "allow access without API key", loopback only |
| Scan poll returns 404 mid-run | Burp restarted; temporary project dropped the task ID | Re-run the scan; task IDs are never persisted between runs for this reason |
| Decompiler missing / `decompile()` fails everywhere | Licence or patched-binary handling broken | Re-run the `-L` log check in §2 before debugging scripts |
| `ida.ps1 -Target` fails: target not found / DB locked | Wrong path, or the database is open in the GUI | Analyse a frozen copy; stop the service before GUI inspection |
| `idat.exe` gets no functions for a carved blob | No entry point and nobody told IDA the bytes are code | Force `del_items` → `create_insn` → `add_func`; in 9.4 `add_func` returns `bool`, so re-fetch with `get_func()` |

---

## 10. Order of bring-up on a fresh machine

1. Install Java, then Burp; drop the settings file; register `BurpRun`; verify
   1337/8080.
2. Install IDA 9.4; confirm licence and that the decompiler plugin loads under
   `idat.exe`.
3. Place `idalib-mcp.exe` / `mcp-proxy.exe`; create `tools\ida\ida.ps1`; register
   the MCP entry; verify `get_metadata()` on a small PE.
4. Record hashes of every binary and installer used.
5. Run both verification checklists in `tools/ida/README.md` §7 and this file §8
   before starting real work.
