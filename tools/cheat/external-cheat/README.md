# external-cheat

Minimal, dependency-free external cheat skeleton for x64 Windows targets.

It is a working memory client, not a sample: it opens a process, enumerates
modules, pattern-scans a module, resolves static pointers from an offset table
(with signature fallbacks), reads typed values, walks an entity list, writes a
value on a hotkey and detaches cleanly. The optional overlay is a real layered
D3D11 window with ImGui.

```
main.cpp     attach -> module -> statics -> entity walk -> hotkeys -> detach
proc.h/.cpp  Process: OpenProcess/Toolhelp32/VirtualQueryEx/RPM/WPM/scan
config.h     target names, per-build offset table, signature fallbacks
overlay.h    optional overlay interface (OVERLAY builds only)
overlay.cpp  layered click-through window + D3D11 + ImGui status window
build.bat    plain build (cl.exe + user32.lib, nothing else)
build-overlay.bat  OVERLAY build (requires vendored imgui)
```

## Build

Open **x64 Native Tools Command Prompt for VS 2022** (or call `vcvars64.bat`),
then:

```bat
cd tools\cheat\external-cheat
build.bat
```

`build.bat` runs:

```bat
cl /nologo /std:c++20 /O2 /EHsc /MT /W4 /utf-8 /DNDEBUG /DNOMINMAX /DWIN32_LEAN_AND_MEAN ^
   /Fe:external-cheat.exe main.cpp proc.cpp /link user32.lib
```

No third-party headers, no import libraries beyond `user32.lib`, static CRT
(`/MT`), so the exe runs without a VC++ redistributable.

Overlay build:

```bat
git clone --depth 1 https://github.com/ocornut/imgui third_party\imgui
build-overlay.bat
```

`build-overlay.bat` refuses to run without `third_party\imgui\imgui.h` (or an
`IMGUI_DIR` pointing at a checkout), compiles the four imgui cores plus the
`imgui_impl_win32` / `imgui_impl_dx11` backends, and links
`d3d11.lib dxgi.lib d3dcompiler.lib`. `overlay.cpp` detects the headers with
`__has_include`; without them an OVERLAY build still compiles and presents a
transparent frame, and the console reports `imgui: no` so the difference is
visible instead of silent.

## Run

```bat
external-cheat.exe            rem uses cfg::kDefaultBuild
external-cheat.exe 1.1.0      rem select another offset table
external-cheat.exe --list-builds
```

Run elevated if the target is elevated or owned by another user
(`SeDebugPrivilege`). Change `cfg::kProcessName` / `cfg::kModuleName` in
`config.h` first.

Hotkeys (polled with `GetAsyncKeyState`, edge-triggered):

| Key | Action |
|-----|--------|
| F2  | print the current entity list |
| F3  | write health 1337 into living entities |
| F6  | toggle the overlay (OVERLAY build) |
| END | detach and exit |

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

Use `tools/mem` (PowerShell) or `tools/cheat/pattern-scan.py`. Both scan
readable regions only and report absolute addresses; subtract the module base
for the RVA that goes into `config.h` and `tools/cheat/offsets/*.json`.

```powershell
. ..\..\mem\mem.ps1
Enable-DebugPrivilege
$p    = Get-ProcessIdByName -Name example-game
$info = Get-ModuleInfo -ProcessId $p -ModuleName example-game.exe

# 1. stable code anchor -> RVA of the instruction
$hits = Find-Pattern -ProcessId $p -ModuleName example-game.exe `
                     -Signature '48 8B 05 ?? ?? ?? ?? 48 8B 0C C8'
$hits | ForEach-Object { '{0:X}  +0x{1:X}' -f $_, ($_ - $info.BaseAddress) }

# 2. decode the displacement by hand: slot = hit + 7 + *(int32*)(hit+3)
$disp = Read-Int32 -ProcessId $p -Address ($hits[0] + 3)
$slot = $hits[0] + 7 + $disp

# 3. walk pointers until you reach the field, then read it
$entity = Resolve-PointerChain -ProcessId $p -Base $info.BaseAddress -Offsets @(0x02A1B3C0, 0x1D0, 0x0F8)
Read-Int32 -ProcessId $p -Address $entity
Read-Float -ProcessId $p -Address ($entity + 0x48)   # position.x, if the field is +0x48 from health
Close-MemHandles
```

```bat
python ..\pattern-scan.py example-game.exe example-game.exe "48 8B 05 ?? ?? ?? ?? 48 8B 0C C8" --limit 5
python ..\pattern-scan.py --pid 1234 --module example-game.exe --signature "E8 ? ? ? ?" --json
```

Workflow that survives patches:

1. Find the anchor signature in `.text`, record the RVA **and** the signature.
2. Resolve the static pointer once; record the resulting heap pointer chain.
3. Convert the static RVA into `offsets.*_list` and the field deltas into
   `offsets.health/team/position`.
4. Record the build string and the timestamp in `tools/cheat/offsets/<module>-<build>.json`.
5. On patch day, re-run step 1: if the static moved, the signature still finds
   it; update only the JSON and `config.h`.

Validation before trusting an offset: read it twice a second apart and check the
value is stable and plausible (health in `0..1000`, position inside the map
bounds, pointers aligned to 8). A pointer that ends in `0x...004D5A` ("MZ") means
you read the module header instead of a pointer.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `could not attach` | wrong image name, target not running, or not elevated |
| `entity list unresolved` | stale offsets for this build; rescan the signature |
| every read fails after attach | target is 32-bit (`ReadProcessMemory` still works) or the pointer chain is wrong |
| overlay invisible | `LWA_COLORKEY` makes black transparent; draw something, or the window is behind another topmost window |
| overlay flickers | vsync is on (`Present(1, 0)`); pass `0` for uncapped |
| anti-cheat blocks OpenProcess | out of scope for this skeleton; the handle is opened with `PROCESS_ALL_ACCESS` then `VM_READ|VM_WRITE|VM_OPERATION` |

## Notes

- `tools/cheat/offsets/` holds the JSON record of every captured build; `config.h`
  is the compiled-in copy the exe actually reads.
- The offset values in `config.h` are illustrative for a `1.0.0` layout. Nothing
  is stubbed: if they do not resolve, the signature fallback runs and the tool
  says so.
- Detach is explicit (`proc.detach()` / destructor) and closes the handle, so the
  target is not left with a dangling handle if the cheat exits normally.
