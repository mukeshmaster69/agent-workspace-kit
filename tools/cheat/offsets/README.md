# offsets

One JSON file per module + build: `offsets/<module>-<build>.json`
(`example-game-1.0.0.json`). The file is the durable record of a capture; the
compiled-in copy the cheat reads lives in `../external-cheat/config.h`.

## Contract

```jsonc
{
  "schema_version": 1,          // bump on breaking layout changes
  "game": "Example Game",
  "module": "example-game.exe", // Toolhelp32 module name
  "build": "1.0.0",             // matches cfg::Offsets::build
  "timestamp": "2026-11-29T00:00:00Z",
  "captured_by": "tools/mem",
  "module_base_example": "0x7FF7D15F0000", // context only, never hard-coded
  "image_size": 499712,

  "offsets": {
    "<name>": {
      "rva": "0x02A1B3C0",      // hex string, relative to module base
      "type": "pointer",        // pointer | int32 | int64 | float | float[3] | size
      "points_to": "entity array base",   // optional, for pointer offsets
      "notes": "clamped to 256 by the consumer",
      "signature": "48 8B 05 ?? ?? ?? ??", // optional fallback
      "signature_kind": "rip_relative",    // rip_relative | absolute
      "disp_offset": 3,         // rip_relative only: displacement byte offset
      "instr_length": 7,        // rip_relative only: instruction length
      "last_verified": "2026-11-29T00:00:00Z"
    }
  },

  "signatures": [
    { "name": "entity_list", "pattern": "...", "purpose": "...", "kind": "rip_relative" }
  ],

  "history": [ { "build": "1.0.0", "timestamp": "...", "change": "initial capture" } ]
}
```

Rules:

- `rva` is always relative to the module base, never an absolute address.
  Absolute addresses change on every launch with ASLR; RVAs survive.
- `signature_kind: "rip_relative"` means the pattern is a
  `mov reg, [rip+disp32]` instruction. The pointer slot is
  `hit + instr_length + *(int32*)(hit + disp_offset)`.
  `"absolute"` means the hit is the pointer slot (or the data field) itself, so
  the hit's RVA is stored directly.
- Every pointer offset gets a signature. A signature that only exists in the
  JSON is still useful: it is the recovery path when the RVA goes stale.
- `timestamp`/`last_verified` are the capture time, not the file mtime. Rewriting
  the table for a new build gets a new timestamp.
- Keep the old build files. `history` records what changed and when, so a
  regression (offset moved back) is visible.

## Capture procedure

```powershell
. tools\mem\mem.ps1            # from the toolkit root
Enable-DebugPrivilege
$p    = Get-ProcessIdByName example-game
$info = Get-ModuleInfo -ProcessId $p -ModuleName example-game.exe

# static pointer: anchor -> RVA
$hits = Find-Pattern -ProcessId $p -ModuleName example-game.exe `
                     -Signature '48 8B 05 ?? ?? ?? ?? 48 8B 0C C8'
$disp = Read-Int32 -ProcessId $p -Address ($hits[0] + 3)
$slot = $hits[0] + 7 + $disp
"anchor RVA 0x{0:X}  slot 0x{1:X}" -f ($hits[0] - $info.BaseAddress), $slot

# chain down to the field
$entity = Resolve-PointerChain -ProcessId $p -Base $info.BaseAddress -Offsets @(0x02A1B3C0, 0x1D0)
Read-Int32 -ProcessId $p -Address ($entity + 0x0F8)
```

Cross-check with the Python scanner (same signature dialect):

```bat
python tools\cheat\pattern-scan.py example-game.exe example-game.exe ^
       "48 8B 05 ?? ?? ?? ?? 48 8B 0C C8" --json
```

Both tools must report the same absolute address for the same signature before
the number goes into a table. `external-cheat 1.0.0` prints its own hit list at
startup, which is the third independent check.

## Promoting a capture into the cheat

1. Copy `rva` values into `cfg::kOffsetTables` in
   `../external-cheat/config.h` under the matching build string.
2. Keep `kSignatures` in sync with the `signatures` array here.
3. Run `external-cheat.exe <build>` and confirm every static resolves by offset
   (no `[!] ... trying signature` lines). If a fallback fires, the RVA is wrong.
