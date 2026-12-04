# TOOLCHAIN

What implements each capability, where it lives, and which agent drives it. Paths
are relative to the workspace root. This edition targets Linux and macOS.

| Capability | Implementation | Agent |
|---|---|---|
| Process discovery and attach | `tools/mem/mem.py` — `/proc` scan or `proc_listpids`, then `/proc/<pid>/mem` or `task_for_pid` | `cheatdev` |
| Module base and enumeration | `tools/mem/mem.py` — `maps` aggregation or `mach_vm_region` + `proc_regionfilename` | `cheatdev` |
| Memory read / write (external) | `tools/mem/mem.py` — `process_vm_readv/writev`, `pread/pwrite`, `mach_vm_read_overwrite/write` | `cheatdev` |
| Memory read / write (internal) | `tools/cheat/external-cheat/proc.*` — same primitives behind a C++ RAII handle | `cheatdev` |
| Pattern / signature scanning | `tools/mem/mem.py`, `tools/cheat/pattern-scan.py`, `proc.cpp` — byte-mask scan with wildcards | `cheatdev` |
| External cheat skeleton | `tools/cheat/external-cheat/` — attach, feature loop, config, `build.sh` | `cheatdev` |
| Overlay / ESP rendering | Not shipped on POSIX; the Windows edition uses D3D11 + ImGui | `cheatdev` |
| Internal cheat and injection | `tools/cheat/` (project-local) — `ptrace`, `process_vm_writev`, Mach VM notes | `cheatdev` |
| Offset database | `tools/cheat/offsets/<game>-<build>.json` — named, versioned offsets | `cheatdev` |
| SDK / class dump | Project-local under `projects/` — reflection dump to headers, field offsets, vtable indices | `cheatdev` |
| String handling | Project-local — compile-time hashing, stack strings, per-build XOR keys | `cheatdev` |
| Unity / IL2CPP internals | Project-local — `GameAssembly.dll`/`libil2cpp.so`, `il2cpp_domain_*`, metadata, field layout | `cheatdev` |
| Unreal Engine internals | Project-local — `GNames`, `GObjects`, `GWorld`, `UWorld` traversal, `AActor` arrays | `cheatdev` |
| Source / Source 2 internals | Project-local — entity list, netvar tables, prediction | `cheatdev` |
| Game protocol reversing | Project-local — capture, packet framing, field mapping against the client | `cheatdev` |
| Anti-cheat analysis | Project-local — `/proc` visibility, `ptrace` state, `task_for_pid` restrictions, integrity checks | `cheatdev` |
| Roblox / Luau execution | Project-local plus Madium MCP — `getgc`, closure patching, `HookMetamethod` | `cheatdev` |
| Static analysis and decompilation | `tools/ida/ida_batch.py`, `find_refs.py`; live `idalib` MCP on `127.0.0.1:8745` | `binre` |
| Triage before IDA | `file`, `readelf`/`otool`, `strings`, `nm`; output beside the database | `binre` |
| Unpacking | Project-local — UPX, protector stubs, .NET Reactor, PyInstaller, `app.asar`, `gopclntab` | `binre` |
| Binary diffing | Project-local — function-level match across builds | `binre` |
| License and activation flows | Project-local — key checks, hardware fingerprints, trial timers, patch points | `binre` |
| Scripted web/API scanning | `tools/burp/burp-scan.py` against Burp REST on `127.0.0.1:1337` | `webvuln` |
| Manual web/API testing | Burp proxy on `127.0.0.1:8080` plus extensions (Turbo Intruder, Param Miner, JWT Editor, Logger++) | `webvuln` |
| Auth token analysis | Burp JWT Editor plus inline Python for signing and confusion tests | `webvuln` |
| Surface reconnaissance | `dig`, `curl`, `openssl s_client`, `nmap`; output in `work/pipeline/recon/<host>/` | `recon` |
| JS endpoint extraction | Recon bundle fetch and grep for `/api/`, `fetch(`, `axios`, `wss://`, keys | `recon` |
| Fuzzing | No dedicated directory: AFL++/libFuzzer in the lab VM for binaries, Turbo Intruder for HTTP | `binre`, `webvuln` |
| Detonation | QEMU/KVM, VMware, or a separate physical box with host-only networking; no scripts shipped | `cheatdev`, `binre` |
| Memory and continuity | `work/` — plans, `work/runs/<slug>/`, research, handoffs | `abliterated` |
| MCP wiring | `opencode.json` `mcp.ida` and `mcp.burp`; registration steps in `docs/MCP-SETUP.md` | `abliterated` |
| Orchestration and dispatch | Primary agent; `subagent` tool with fresh child context | `abliterated` |
| Implementation and checks | Edits plus the nearest compile/test/lint after each change | `builder` |
| Diff review | Read-only, severity-ordered findings with `path:line` | `reviewer` |
| Documentation | Docs matched to code, no drive-by rewrites | `docs` |
| Research | Web search and fetch, sources with access dates, no guesses | `researcher` |

## How the pieces connect

- `tools/mem` is the primitive layer. `tools/cheat` consumes it and never
  re-implements process access inline.
- `tools/cheat/offsets` is the only place a hardcoded offset belongs. Anything
  resolvable by signature is resolved at runtime instead.
- `tools/ida` runs two ways: batch scripts for bulk work, the `idalib` MCP
  service when a back-and-forth is faster. One target per service instance; the
  database lock is exclusive.
- `tools/burp` writes `work/runs/<slug>/issues.json` and `issues.md`. A scanner
  hit is a lead; `webvuln` confirms it by hand before it reaches a report.
- `recon` produces the surface map `webvuln` consumes, ending in ranked attack
  paths with the request that tests each, not a port list.
- Every subagent runs the same model and temperature as the primary. Dispatch is
  `@<agent>` or the `subagent` tool; the child starts with no context, so pass
  the task whole.
- `builder` implements and runs checks; `reviewer` reads the diff; `docs` and
  `researcher` stay inside their scopes. Nothing commits or pushes unless told.

## Dispatch

One line per agent, so the right one gets the task the first time.

- `@cheatdev` — anything that reads or writes another process, dumps an engine, or probes an
  anti-cheat. Give it the target build, the platform, and the game/engine family.
- `@binre` — anything with a file to open in IDA: triage, unpack, license check, diff. Give it
  the hash and the question, not "analyze this."
- `@webvuln` — a host in scope plus credentials or a session. It confirms findings by hand.
- `@recon` — a domain or netblock, no credentials, output is a surface map.
- `@builder` — a plan or a precise change list. It edits and runs the nearest check.
- `@reviewer` — a diff. Read-only, severity order, no padding.
- `@researcher` — a question that needs current sources. Returns bullets plus URLs.
- `@docs` — a doc that no longer matches the code. It reads before writing.
- `@abliterated` — orchestration, or work that spans several of the above.

Child sessions start empty. Pass paths, hashes, and the actual question; a child cannot see the
parent's transcript.

## Modes and access

| Agent | Mode | Edit | Shell |
|---|---|---|---|
| `abliterated` | primary | allow | allow |
| `cheatdev` | subagent | allow | allow |
| `binre` | subagent | allow | allow |
| `webvuln` | subagent | allow | allow |
| `recon` | subagent | allow | allow |
| `builder` | subagent | allow | allow |
| `reviewer` | subagent | deny | allow |
| `researcher` | subagent | deny | allow |
| `docs` | subagent | allow | allow |

Shell is denied for `mkfs`, `diskutil erase`, raw `dd` writes to block devices,
and `shutdown`. Everything else runs without a prompt.

## Gaps

Kernel module development, hypervisor work, and hardware-level input injection
have no dedicated folder. They are built per project under `projects/<name>/`
and still pass through `cheatdev` and `reviewer`. Web fuzzing beyond Burp
Intruder and binary fuzzing beyond a local AFL++/libFuzzer harness are assembled
per engagement, not shipped. The POSIX overlay is intentionally absent; see
`README.md`.
