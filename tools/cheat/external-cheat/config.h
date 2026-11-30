// config.h - target definition and per-build offset table.
//
// Everything here is data: change the process/module names and the offsets for
// the build you are reversing. The cheat itself never hard-codes an address.
//
// Layout assumed by main.cpp (documented so offsets can be re-derived):
//
//   module + offsets.entity_list   -> pointer to the entity array
//   module + offsets.entity_count  -> int32, number of live slots
//   entity_array + i * entity_stride -> pointer to entity i
//   entity + offsets.health        -> int32
//   entity + offsets.team          -> int32
//   entity + offsets.position      -> float[3]
//   module + offsets.local_player  -> pointer to the local player entity
#pragma once

#include <cstdint>
#include <string_view>

namespace cfg {

inline constexpr wchar_t kProcessName[] = L"example-game.exe";
inline constexpr wchar_t kModuleName[] = L"example-game.exe";

// Build used when the executable is started without an argument.
inline constexpr std::string_view kDefaultBuild = "1.0.0";

// Hard cap on the entity walk; a corrupted count must not walk forever.
inline constexpr std::uint32_t kMaxEntities = 256;

struct Offsets {
    std::string_view build;      // game build this table belongs to
    std::uintptr_t entity_list;  // RVA of the entity-array pointer
    std::uintptr_t local_player; // RVA of the local-player pointer
    std::uintptr_t entity_count; // RVA of the int32 slot count
    std::uintptr_t entity_stride; // bytes between entity-array slots
    std::uintptr_t health;       // int32, relative to an entity
    std::uintptr_t team;         // int32, relative to an entity
    std::uintptr_t position;     // float[3], relative to an entity
};

// The numbers below are illustrative for a 1.0.0 layout. Replace them with
// values recovered by tools/mem (see README.md) - they are treated as data at
// runtime, not as magic constants.
inline constexpr Offsets kOffsetTables[] = {
    {"1.0.0", 0x02A1B3C0, 0x02A1B3C8, 0x02A1B3D0, 0x1D0, 0x0F8, 0x0FC, 0x140},
    {"1.1.0", 0x02B4C1A0, 0x02B4C1A8, 0x02B4C1B0, 0x1E0, 0x100, 0x104, 0x150},
};

struct Signature {
    std::string_view name;
    std::string_view pattern;
    // disp_offset == 0 -> the hit is the pointer slot itself.
    // Otherwise the hit is a `mov reg, [rip+disp32]` instruction: the 32-bit
    // displacement starts disp_offset bytes into the match and the instruction
    // is instr_length bytes long, so the slot is hit + instr_length + disp32.
    std::uint8_t disp_offset;
    std::uint8_t instr_length;
};

// Signature fallbacks: used when a static offset no longer reads a valid
// pointer (game patched) or when the build is unknown.
inline constexpr Signature kSignatures[] = {
    {"entity_list",
     "48 8B 05 ?? ?? ?? ?? 48 8B 0C C8 48 85 C9 74 ?? 8B 81 ?? ?? ?? ??",
     3,
     7},
    {"local_player", "48 8B 0D ?? ?? ?? ?? 48 8B 01 FF 50 ??", 3, 7},
    {"entity_count", "8B 05 ?? ?? ?? ?? 3B C8 7D ?? 48 8B", 2, 6},
    {"health", "89 81 ?? ?? ?? ?? C3", 0, 0},
};

[[nodiscard]] constexpr const Offsets* find_offsets(std::string_view build)
{
    for (const Offsets& table : kOffsetTables) {
        if (table.build == build) {
            return &table;
        }
    }
    return nullptr;
}

[[nodiscard]] constexpr const Signature* find_signature(std::string_view name)
{
    for (const Signature& signature : kSignatures) {
        if (signature.name == name) {
            return &signature;
        }
    }
    return nullptr;
}

} // namespace cfg
