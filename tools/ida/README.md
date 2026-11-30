# tools/ida — headless IDA 9.4 procedure

Automation never drives `ida.exe`. It drives `idalib-mcp.exe`, which opens a
binary through Hex-Rays' `idalib` Python API and serves analysis over HTTP/SSE
on **127.0.0.1:8745**. The GUI is for light inspection only: on remote/VM
sessions its loader can hang forever at "Applying fixups", while the headless
runtime has never hung.

```
tools/ida/ida.ps1        launch / -Stop / -Status wrapper
tools/ida/ida_batch.py   idat.exe -A -S batch dump (functions, strings, imports, exports, segments)
tools/ida/find_refs.py   idat.exe -A -S xref finder (needle -> xrefs -> function -> callers)
```

## 1. Prerequisites

| Requirement | Notes |
|---|---|
| IDA Professional 9.4 | `C:\Program Files\IDA Professional 9.4\` by default |
| Valid licence | `idapro.hexlic` in the install directory |
| `idalib\python\` | present in 9.0+; if missing, the install predates idalib |
| `idat.exe` | text-mode engine, this is what batch scripts run under |
| Port 8745 | loopback only, never exposed |

Verify the decompiler actually loads **before** trusting any batch job:

```powershell
$ida = 'C:\Program Files\IDA Professional 9.4'
& "$ida\idat.exe" -A -S"$env:TEMP\hello.py" -L"$env:TEMP\hello.log" C:\cases\sample.exe
Select-String -Path "$env:TEMP\hello.log" -Pattern 'Hex-Rays Decompiler plugin has been loaded'
```

A log line naming the plugin version means the licence is good. No line means the
licence or a binary patch is wrong — fix that first, because every downstream
failure will look like a scripting bug. If the install uses patched binaries,
keep the originals as `*.orig` and **do not restore them**: restoring reverts
licence handling and the decompiler stops loading. Record SHA-256 of every
patched DLL so a silent auto-update is detectable.

## 2. Service lifecycle

```powershell
# start (90 s readiness wait; switching target stops the old instance first)
tools\ida\ida.ps1 -Target C:\cases\frozen\sample.exe

# state
tools\ida\ida.ps1 -Status
# idalib-mcp: RUNNING (pid 12345, idalib-mcp) -> http://127.0.0.1:8745/sse

# stop (no listener, no idalib-mcp process left)
tools\ida\ida.ps1 -Stop
```

Overrides: `-Server <path to idalib-mcp.exe>`, `-Port`, `-TimeoutSec`.
Default server path is `%USERPROFILE%\.local\bin\idalib-mcp.exe`.

## 3. Operating rules that prevent wasted days

1. **One target per service instance.** There is no in-place switch. Changing
   binaries means re-running `ida.ps1 -Target ...`; the wrapper stops the old
   listener because two instances cannot both own 8745.
2. **idalib holds an exclusive database lock.** Stop the service before opening
   the same file in the GUI. Never replace the input file while a service is
   analysing it — the analysis dies and leaves an inconsistent database. If you
   must re-dump a target, analyse a **frozen copy**.
3. **Freeze before analysis.** Copy the artefact to a snapshot directory, hash
   it, then analyse the snapshot. Neither IDA's database nor Burp's project
   tolerates its input changing underneath it.
4. **Big images do not belong in one analysis.** A 150 MB dump can take tens of
   minutes to hours and several GB of RAM. Carve the function you need into a
   small window and analyse that.
5. **Carver contract.** The carved file must keep the same `ImageBase` and place
   its one section at the original RVA. Then every address in the carved file
   still matches the original and the dump is directly comparable.
6. **Loopback only.** The service has no authentication. Bind it to `127.0.0.1`
   and block 8745 inbound from any remote address.
7. **Stop cleanly.** An abandoned `idalib-mcp` holds a database lock and makes
   the next session look broken.

## 4. MCP registration

Two supported shapes. Pick one; shape (a) is recommended because it survives
target switches.

**(a) proxy to the SSE service — recommended**

```json
"mcp": {
  "ida": {
    "type": "local",
    "command": [
      "C:\\Users\\<user>\\.local\\bin\\mcp-proxy.exe",
      "http://127.0.0.1:8745/sse"
    ],
    "enabled": true
  }
}
```

**(b) spawn idalib directly against a fixed target — one binary per client start**

```json
"mcp": {
  "ida": {
    "type": "local",
    "command": [
      "C:\\Users\\<user>\\.local\\bin\\idalib-mcp.exe",
      "C:\\path\\to\\binary.exe"
    ],
    "enabled": true
  }
}
```

Shape (b) is only acceptable when the target never changes. In both shapes the
block ships **disabled** in this workspace's `opencode.json`; the client resolves
its tool list at start, so a config edit never affects a running session —
restart the client after enabling.

## 5. Batch dumps

```powershell
$ida = 'C:\Program Files\IDA Professional 9.4'
& "$ida\idat.exe" -A -S"tools\ida\ida_batch.py C:\cases\out" `
  C:\cases\frozen\sample.exe
```

Order matters: `-S` carries the script **and its arguments**, and the input
binary follows it as a separate operand. Arguments read from `idc.ARGV[1:]` are:

1. output directory (default `<cwd>\<binary>_idabatch`)
2. optional function cap (`500` = first 500 functions, `0`/absent = all)

Output: `report.json` (machine) and `report.md` (per-function C). Each record
carries both `ea` (relocated, absolute) and `rva` (`ea - ida_nalt.get_imagebase()`),
so an address maps back to a static offset. Functions whose decompilation fails
fall back to capped disassembly with the reason recorded in `decompiler_error`.

`find_refs.py`:

```powershell
& "$ida\idat.exe" -A -S"tools\ida\find_refs.py CreateFileW" C:\cases\frozen\sample.exe
& "$ida\idat.exe" -A -S"tools\ida\find_refs.py 0x140001230 -o C:\cases\refs.json" C:\cases\frozen\sample.exe
```

Prints every string/name hit, its xrefs, the containing function, and one level
of callers. Hex addresses use `0x`; bare 6+ hex-digit tokens are accepted as hex,
and pure digits are read as decimal. `-o <file>.json` also writes the report.

## 6. Gotcha that bites every new script

- **Addresses are relocated.** An RVA from a disassembler or a file offset is
  not an IDA EA; add `ida_nalt.get_imagebase()`.
- **`ida_funcs.add_func()` returns `bool` in 9.4.** Re-fetch with `get_func()`
  instead of using the return value as an address.
- **A raw code blob has zero functions** until you force one
  (`del_items` → `create_insn` → `add_func`). "No function at 0x…" usually means
  nobody told IDA it was code.

## 7. Verification checklist

```
[ ] idat.exe -A -S… logs "Hex-Rays Decompiler plugin … loaded"
[ ] ida.ps1 -Target <small.exe> reports UP within 90 s
[ ] get_metadata() returns the expected path and hash
[ ] decompile of a known function returns plausible C
[ ] ida.ps1 -Stop leaves no listener on 8745 and no idalib-mcp process
```
