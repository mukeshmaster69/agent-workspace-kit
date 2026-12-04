# agent-workspace-kit — Linux / macOS edition

A portable OpenCode workspace you can copy and run. It ships a default agent,
specialist subagents, and local tooling for binary analysis, HTTP testing, and
Linux/macOS process work.

This is the POSIX edition of the Windows-first kit. The agent layer is unchanged;
the launchers, structure check, memory helper, pattern scanner, IDA/Burp drivers,
and C++ skeleton have been ported to bash and Python.

## Contents

```
.
├── opencode.json              workspace config (default agent, model, MCP)
├── AGENTS.md                  workspace rules
├── start.sh                   launcher (TUI / --check / one-shot prompt)
├── .opencode/
│   ├── agents/                primary agent + specialist subagents
│   ├── commands/              slash commands
│   ├── plugins/               prompt layer plugin
│   └── prompts/               system persona
├── tools/
│   ├── mem/                   portable process memory (mem.py)
│   ├── cheat/                 POSIX C++20 process skeleton + scanner
│   ├── ida/                   headless IDA batch scripts + ida.sh
│   └── burp/                  Burp launcher + REST scan driver
├── docs/                      setup, toolchain, and operational notes
├── scripts/verify.sh          structure check
├── projects/                  new project work
└── work/                      scratch space and run output
```

## Requirements

- OpenCode 2.x (`npm i -g opencode-ai`)
- Node 20+ (for the plugin)
- Bash 4+ (Linux, macOS; macOS ships 3.2, install bash 5 with Homebrew if you
  use the array-heavy paths, or run the scripts with `/usr/bin/env bash`)
- Python 3.10+ (stdlib only; used by `tools/mem`, the scanner, IDA helpers and
  the Burp driver)
- Optional: IDA Pro 9.x with `idalib`, Burp Suite Pro, a C++20 compiler
  (`g++` 10+ or `clang++` 13+)

## Quick start

```bash
chmod +x start.sh scripts/verify.sh \
  tools/ida/ida.sh tools/burp/run_burp.sh tools/burp/burp-scan.sh \
  tools/cheat/external-cheat/build.sh

./start.sh            # TUI
./start.sh --check    # structure check
./start.sh "prompt"   # one-shot run with the abliterated agent
```

`scripts/verify.sh` checks the file tree, the persona prompt markers, the
config, the plugin wiring, every agent's model line, Python syntax and shell
syntax.

## Configuration

`opencode.json` selects the default agent and model. The model is
`opencode-go/deepseek-v4.1-flash`; change it there and in the agent frontmatter
if you use a different provider. Authentication is the normal OpenCode store
(`opencode auth login`); no keys are committed.

MCP blocks for IDA and Burp ship disabled because they need a local binary and a
running service. The IDA entry expects `mcp-proxy` on `PATH` (usually
`~/.local/bin`). See `docs/MCP-SETUP.md`.

## Platform notes

### Linux process access

`tools/mem/mem.py` and `pattern-scan.py` use `process_vm_readv` and
`/proc/<pid>/mem`, with a `pread`/`pwrite` fallback. Reading another user's
process needs `CAP_SYS_PTRACE` or a permissive Yama setting:

```bash
# same-UID targets, current boot
sudo sysctl -w kernel.yama.ptrace_scope=0
```

Writing always needs an attach-capable handle. Run the tools as the target's
owner or with `sudo`.

### macOS process access

`task_for_pid` needs root or a signed helper carrying
`com.apple.security.cs.debugger`. SIP protects Apple platform binaries. Run the
memory tools with `sudo` for same-user targets you own:

```bash
sudo python3 tools/mem/mem.py ps game
```

Modules are recovered from a `mach_vm_region` walk and named with
`proc_regionfilename`; `mach_vm_read_overwrite` / `mach_vm_write` move bytes.

### Overlay

The Windows edition's D3D11/ImGui overlay is not part of this build. The C++
skeleton is console-only. A POSIX overlay would need X11/Wayland (Linux) or
Cocoa/Metal (macOS) plus a vendored ImGui; that is a project, not a port.

## Memory and scan examples

```bash
# find the process
python3 tools/mem/mem.py ps example-game

# modules and a typed read
python3 tools/mem/mem.py modules "$(python3 tools/mem/mem.py ps example-game)"
python3 tools/mem/mem.py read 1234 0x7f0000000000 --type i32

# signature scan (same result as the C++ skeleton)
python3 tools/cheat/pattern-scan.py --process example-game --module example-game \
  "48 8B 05 ?? ?? ?? ?? 48 8B 0C C8"

# pointer chain
python3 tools/mem/mem.py chain 1234 --base 0x7f0000000000 --offsets 0x10,0x20,0x1F8
```

## C++ skeleton

```bash
cd tools/cheat/external-cheat
./build.sh
./external-cheat            # uses cfg::kDefaultBuild
./external-cheat 1.1.0
./external-cheat --list-builds
```

Keys: `2` dump entities, `3` write health, `q` quit. Set `cfg::kProcessName`
and `cfg::kModuleName` in `config.h` first.

## Subagents

| Name | Role |
|---|---|
| `cheatdev` | process memory, offsets, engine internals |
| `binre` | binary analysis, decompilation, unpacking |
| `webvuln` | HTTP/API testing, auth, access control |
| `recon` | DNS, headers, TLS, JS endpoint mapping |
| `builder` | focused implementation |
| `reviewer` | diff review |
| `researcher` | web research with sources |
| `docs` | documentation |

## Differences from the Windows edition

| Windows file | POSIX replacement |
|---|---|
| `start.cmd`, `start.ps1` | `start.sh` |
| `scripts/verify.ps1` | `scripts/verify.sh` |
| `tools/mem/mem.ps1` (P/Invoke) | `tools/mem/mem.py` (`/proc`, Mach VM) |
| `tools/cheat/pattern-scan.py` (ctypes Win32) | rewritten on `mem.py` |
| `tools/ida/ida.ps1` | `tools/ida/ida.sh` |
| `tools/burp/run_burp.cmd` | `tools/burp/run_burp.sh` |
| `tools/burp/burp-scan.ps1` | `tools/burp/burp-scan.py` (+ `.sh` wrapper) |
| `external-cheat/build.bat` | `external-cheat/build.sh` |
| `proc.cpp` Win32 calls | `process_vm_*` / `mach_vm_*` backends |
| D3D11/ImGui overlay | not shipped (documented above) |

The agent config, prompt, plugin, commands, offsets schema and documentation
structure are shared with the Windows edition.

## Notes

- Everything is project-local. Delete the folder and nothing remains installed.
- `work/` is scratch space and is git-ignored.
- `docs/OPSEC.md` covers environment separation and hygiene for lab work.

## License

MIT. See `LICENSE`.
