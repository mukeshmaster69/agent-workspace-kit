# Contributing

Small, focused PRs. One change per PR.

## Before you open one

1. Run the structure check:

   ```bash
   bash scripts/verify.sh
   ```

2. If you touched Python, confirm it compiles:

   ```bash
   python3 -m py_compile tools/mem/mem.py tools/cheat/pattern-scan.py
   ```

3. If you touched C++, confirm the console build compiles:

   ```bash
   bash tools/cheat/external-cheat/build.sh
   ```

## Style

- Shell: bash, `set -eu`, quoted expansions, `#!/usr/bin/env bash`.
- Python: stdlib only unless a dependency is justified in the PR.
- C++: C++20, g++/clang++ x64/arm64, no third-party libs in the default target.
- Docs: match the existing heading depth; every command must run as written.
- Keep `.sh` files executable (`chmod +x`).

## Scope

The kit is deliberately generic: helper scripts and agent configuration, not a
product. Keep additions self-contained and project-local.
