# offsets

One JSON file per module + build: `offsets/<module>-<build>.json`
(`example-game-1.0.0.json`). The file is the durable record of a capture; the
compiled-in copy the cheat reads lives in `../external-cheat/config.h`.

## Contract

```jsonc
{
  "schema_version": 1,          // bump on breaking layout changes
  "game": "Example Game",
  "module": "example-game",     // module basename from /proc maps or mach_vm_region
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

```bash
PID=$(python3 tools/mem/mem.py ps example-game | head -1)
BASE=$(python3 tools/mem/mem.py modules "$PID" --name example-game | \
       awk '{print $2}' | cut -d= -f2)

# static pointer: anchor -> RVA
python3 tools/cheat/pattern-scan.py --pid "$PID" --module example-game \
  "48 8B 05 ?? ?? ?? ?? 48 8B 0C C8" --limit 1

# displacement and slot: slot = hit + 7 + *(int32*)(hit + 3)
python3 tools/mem/mem.py read "$PID" $((0x<HIT> + 3)) --type i32

# chain down to the field
python3 tools/mem/mem.py chain "$PID" --base "$BASE" \
  --offsets 0x02A1B3C0,0x1D0
python3 tools/mem/mem.py read "$PID" $((0x<ENTITY> + 0x0F8)) --type i32
```

Cross-check with the Python scanner (same signature dialect):

```bash
python3 tools/cheat/pattern-scan.py --process example-game --module example-game \
  "48 8B 05 ?? ?? ?? ?? 48 8B 0C C8" --json
```

Both tools must report the same absolute address for the same signature before
the number goes into a table. `external-cheat 1.0.0` prints its own hit list at
startup, which is the third independent check. On macOS prefix the commands with
`sudo`; on Linux set `kernel.yama.ptrace_scope=0` for same-UID targets.

## Promoting a capture into the cheat

1. Copy `rva` values into `cfg::kOffsetTables` in
   `../external-cheat/config.h` under the matching build string.
2. Keep `kSignatures` in sync with the `signatures` array here.
3. Run `./external-cheat <build>` and confirm every static resolves by offset
   (no `[!] ... trying signature` lines). If a fallback fires, the RVA is wrong.
