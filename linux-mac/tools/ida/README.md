# tools/ida — headless IDA 9.4 procedure

Automation never drives the IDA GUI. It drives `idalib-mcp`, which opens a
binary through Hex-Rays' `idalib` Python API and serves analysis over HTTP/SSE
on **127.0.0.1:8745**. The GUI is for light inspection only: on remote/VM
sessions its loader can hang forever at "Applying fixups", while the headless
runtime has never hung.

```
tools/ida/ida.sh        launch / --stop / --status wrapper
tools/ida/ida_batch.py  idat -A -S batch dump (functions, strings, imports, exports, segments)
tools/ida/find_refs.py  idat -A -S xref finder (needle -> xrefs -> function -> callers)
```

## 1. Prerequisites

| Requirement | Notes |
|---|---|
| IDA Professional 9.4 | Linux `/opt/ida-9.4/`; macOS `/Applications/IDA Professional 9.4.app/Contents/MacOS/` |
| Valid licence | `idapro.hexlic` in the install directory |
| `idalib/python/` | present in 9.0+; if missing, the install predates idalib |
| `idat` | text-mode engine, this is what batch scripts run under |
| Port 8745 | loopback only, never exposed |

Verify the decompiler actually loads **before** trusting any batch job:

```bash
IDA="${IDA_HOME:-/opt/ida-9.4}"   # macOS: the .app/Contents/MacOS path
cat >/tmp/hello.py <<'PY'
import ida_auto, ida_hexrays
ida_auto.auto_wait()
print("HELLO_FROM_IDAT")
PY
"$IDA/idat" -A -S"/tmp/hello.py" -L/tmp/hello.log /cases/sample
grep -n 'Hex-Rays Decompiler plugin has been loaded' /tmp/hello.log
```

A log line naming the plugin version means the licence is good. No line means the
licence or a binary patch is wrong — fix that first, because every downstream
failure will look like a scripting bug. If the install uses patched binaries,
keep the originals as `*.orig` and **do not restore them**: restoring reverts
licence handling and the decompiler stops loading. Record SHA-256 of every
patched binary so a silent auto-update is detectable.

## 2. Service lifecycle

```bash
# start (90 s readiness wait; switching target stops the old instance first)
tools/ida/ida.sh --target /cases/frozen/sample

# state
tools/ida/ida.sh --status
# idalib-mcp: RUNNING (pid 12345) -> http://127.0.0.1:8745/sse

# stop (no listener, no idalib-mcp process left)
tools/ida/ida.sh --stop
```

Overrides: `--server <path to idalib-mcp>`, `--port`, `--timeout`.
Default server path is `~/.local/bin/idalib-mcp`.

## 3. Operating rules that prevent wasted days

1. **One target per service instance.** There is no in-place switch. Changing
   binaries means re-running `ida.sh --target ...`; the wrapper stops the old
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
      "mcp-proxy",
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
      "/Users/<user>/.local/bin/idalib-mcp",
      "/cases/frozen/sample"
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

```bash
IDA="${IDA_HOME:-/opt/ida-9.4}"
"$IDA/idat" -A -S"tools/ida/ida_batch.py /cases/out" /cases/frozen/sample
```

Order matters: `-S` carries the script **and its arguments**, and the input
binary follows it as a separate operand. Arguments read from `idc.ARGV[1:]` are:

1. output directory (default `<cwd>/<binary>_idabatch`)
2. optional function cap (`500` = first 500 functions, `0`/absent = all)

Output: `report.json` (machine) and `report.md` (per-function C). Each record
carries both `ea` (relocated, absolute) and `rva` (`ea - ida_nalt.get_imagebase()`),
so an address maps back to a static offset. Functions whose decompilation fails
fall back to capped disassembly with the reason recorded in `decompiler_error`.

`find_refs.py`:

```bash
"$IDA/idat" -A -S"tools/ida/find_refs.py CreateFileW" /cases/frozen/sample
"$IDA/idat" -A -S"tools/ida/find_refs.py 0x140001230 -o /cases/refs.json" /cases/frozen/sample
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
[ ] idat -A -S… logs "Hex-Rays Decompiler plugin … loaded"
[ ] ida.sh --target <small binary> reports UP within 90 s
[ ] get_metadata() returns the expected path and hash
[ ] decompile of a known function returns plausible C
[ ] ida.sh --stop leaves no listener on 8745 and no idalib-mcp process
```
