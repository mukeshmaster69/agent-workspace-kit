# Contributing

Small, focused PRs. One change per PR.

## Before you open one

1. Run the structure check:

   ```powershell
   pwsh -NoProfile -File scripts/verify.ps1
   ```

2. If you touched Python, confirm it compiles:

   ```powershell
   python -m py_compile tools/ida/ida_batch.py
   ```

3. If you touched C++, confirm the non-overlay build compiles with `cl.exe`.

## Style

- PowerShell: 4-space indent, `Verb-Noun` functions, comment-based help.
- Python: stdlib only unless a dependency is justified in the PR.
- C++: C++20, MSVC x64, no third-party libs in the default target.
- Docs: match the existing heading depth; every command must run as written.

## Scope

The kit is deliberately generic: helper scripts and agent configuration, not a
product. Keep additions self-contained and project-local.
