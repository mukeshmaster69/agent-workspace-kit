# external-cheat

Minimal, dependency-free external cheat skeleton for Linux and macOS targets.

It is a working memory client, not a sample: it opens a process, enumerates
modules, pattern-scans a module, resolves static pointers from an offset table
(with signature fallbacks), reads typed values, walks an entity list, writes a
value on a hotkey and detaches cleanly. It is console-only; the Windows edition's
D3D11/ImGui overlay is not part of this port.

```
main.cpp     attach -> module -> statics -> entity walk -> hotkeys -> detach
proc.h/.cpp  Process: /proc + process_vm_* (Linux) / task_for_pid + mach_vm_* (macOS)
config.h     target names, per-build offset table, signature fallbacks
build.sh     plain build (g++/clang++, C++20, nothing else)
```

## Build

```bash
cd tools/cheat/external-cheat
./build.sh
```

`build.sh` runs:

```bash
c++ -std=c++20 -O2 -Wall -Wextra -Wpedantic -o external-cheat main.cpp proc.cpp
```

Set `CXX` to pick a compiler (`CXX=clang++ ./build.sh`). No third-party headers,
no libraries beyond libc/libmach, so the binary runs with nothing installed.

## Run

```bash
./external-cheat              # uses cfg::kDefaultBuild
./external-cheat 1.1.0        # select another offset table
./external-cheat --list-builds
```

On Linux, run as the target's owner with a permissive Yama setting, or with
`sudo`:

```bash
sudo sysctl -w kernel.yama.ptrace_scope=0   # same-UID targets
sudo ./external-cheat
```

On macOS, `task_for_pid` needs root or a signed helper with
`com.apple.security.cs.debugger`; SIP protects platform binaries:

```bash
sudo ./external-cheat
```

Change `cfg::kProcessName` / `cfg::kModuleName` in `config.h` first.

Hotkeys (read from the terminal, edge-triggered):

| Key | Action |
|-----|--------|
| 2   | print the current entity list |
| 3   | write health 1337 into living entities |
| q   | detach and exit |

## Memory layout assumed

```
module + offsets.entity_list    -> pointer to the entity array
module + offsets.entity_count   -> int32 slot count
entity_array + i*entity_stride  -> pointer to entity i
entity + offsets.health         -> int32
entity + offsets.team           -> int32
entity + offsets.position       -> float[3]
module + offsets.local_player   -> pointer to the local player
```

`resolve_static()` tries `module + rva` first. If that does not yield a non-null
pointer (patched game, stale table), it falls back to the signature scan:
`disp_offset`/`instr_length` describe the `mov reg,[rip+disp32]` instruction so
the pointer slot is `hit + instr_length + disp32`.

## Finding offsets

Use `tools/mem/mem.py` or `tools/cheat/pattern-scan.py`. Both scan readable
regions only and report absolute addresses; subtract the module base for the RVA
that goes into `config.h` and `tools/cheat/offsets/*.json`.

```bash
PID=$(python3 ../../mem/mem.py ps example-game | head -1)
python3 ../../mem/mem.py modules "$PID" --name example-game

# 1. stable code anchor -> RVA of the instruction
python3 ../pattern-scan.py --pid "$PID" --module example-game \
  "48 8B 05 ?? ?? ?? ?? 48 8B 0C C8" --limit 5

# 2. decode the displacement by hand: slot = hit + 7 + *(int32*)(hit+3)
python3 ../../mem/mem.py read "$PID" 0x7f0000000000 --type i32

# 3. walk pointers until you reach the field, then read it
python3 ../../mem/mem.py chain "$PID" --base 0x7f0000000000 \
  --offsets 0x02A1B3C0,0x1D0,0x0F8

python3 ../../mem/mem.py read "$PID" 0x7f0000001234 --type i32
python3 ../../mem/mem.py read "$PID" 0x7f000000127C --type f32
```

```bash
python3 ../pattern-scan.py --process example-game --module example-game \
  "48 8B 05 ?? ?? ?? ?? 48 8B 0C C8" --limit 5
python3 ../pattern-scan.py --pid 1234 --module example-game --signature "E8 ? ? ? ?" --json
```

Workflow that survives patches:

1. Find the anchor signature in `.text`, record the RVA **and** the signature.
2. Resolve the static pointer once; record the resulting heap pointer chain.
3. Convert the static RVA into `offsets.*_list` and the field deltas into
   `offsets.health/team/position`.
4. Record the build string and the timestamp in
   `tools/cheat/offsets/<module>-<build>.json`.
5. On patch day, re-run step 1: if the static moved, the signature still finds
   it; update only the JSON and `config.h`.

Validation before trusting an offset: read it twice a second apart and check the
value is stable and plausible (health in `0..1000`, position inside the map
bounds, pointers aligned to 8). A pointer that ends in `0x...004D5A` ("MZ" on
Windows) or `0x...464C457F` (`\x7fELF`) means you read a module header instead of
a pointer.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `could not attach` | wrong image name, target not running, or no ptrace/task_for_pid rights |
| `entity list unresolved` | stale offsets for this build; rescan the signature |
| every read fails after attach | pointer chain is wrong, or the target is 32-bit while the offsets assume 64-bit |
| `task_for_pid(...) failed` | run with `sudo`; SIP blocks some platform binaries |
| `process_vm_readv ... errno 1` | Yama or a different UID; check `ptrace_scope` |
| anti-cheat blocks access | out of scope for this skeleton; every bypass is its own project |

## Notes

- `tools/cheat/offsets/` holds the JSON record of every captured build;
  `config.h` is the compiled-in copy the exe actually reads.
- The offset values in `config.h` are illustrative for a `1.0.0` layout. Nothing
  is stubbed: if they do not resolve, the signature fallback runs and the tool
  says so.
- Detach is explicit (`proc.detach()` / destructor) and closes the handle, so the
  target is not left with a dangling handle if the cheat exits normally.
