# agent-workspace-kit

A portable OpenCode workspace you can unzip and run. It ships a default agent,
specialist subagents, and a set of local tooling scripts for binary analysis,
HTTP testing, and Windows process work.

Think of it as a dotfiles repo for an agent: the config, the prompts, the
helper scripts, and the docs live together so the environment is reproducible
on any machine.

## Linux / macOS edition

[`linux-mac/`](linux-mac/) is the same workspace ported to Linux and macOS:
bash launchers, a Bash structure check, a Python memory layer built on
`/proc` and Mach VM, a POSIX C++20 skeleton with `build.sh`, and shell/Python
IDA and Burp drivers. See [`linux-mac/README.md`](linux-mac/README.md) for the
platform notes and the file-by-file mapping from the Windows edition.

## Contents

```
.
├── opencode.json              workspace config (default agent, model, MCP)
├── AGENTS.md                  workspace rules
├── start.cmd / start.ps1      launchers
├── .opencode/
│   ├── agents/                primary agent + specialist subagents
│   ├── commands/              slash commands
│   ├── plugins/               prompt layer plugin
│   └── prompts/               system persona
├── tools/
│   ├── mem/                   PowerShell process memory helpers
│   ├── cheat/                 C++20 process-inspection skeleton + scanner
│   ├── ida/                   headless IDA batch scripts
│   └── burp/                  Burp launcher + REST driver
├── docs/                      setup, toolchain, and operational notes
└── scripts/verify.ps1         structure check
```

## Requirements

- OpenCode 2.x (`npm i -g opencode-ai`)
- Node 20+ (for the plugin)
- PowerShell 7 (Windows) or PowerShell 5.1
- Optional: IDA Pro 9.x with `idalib`, Burp Suite Pro, Python 3.10+, MSVC

## Quick start

```powershell
# Windows
.\start.cmd

# or
pwsh -File .\start.ps1
```

Then run the checker:

```powershell
pwsh -NoProfile -File scripts/verify.ps1
```

`-SmokeTest` additionally runs one request against the free model to confirm the
plugin loaded.

## Configuration

`opencode.json` selects the default agent and model. The model is set to
`opencode-go/deepseek-v4.1-flash`; change it there and in the agent frontmatter
if you use a different provider. Authentication is the normal OpenCode store
(`opencode auth login`); no keys are committed.

MCP blocks for IDA and Burp ship disabled because they need a local binary and a
running service. See `docs/MCP-SETUP.md` before enabling them.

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

## Notes

- Everything is project-local. Delete the folder and nothing remains installed.
- `work/` is scratch space and is git-ignored.
- `docs/OPSEC.md` covers environment separation and hygiene for lab work.

## License

MIT. See `LICENSE`.
