// main.cpp - external cheat skeleton.
//
// Flow: attach by image name -> resolve the module -> resolve statics by offset
// with signature fallback -> typed reads -> entity-list walk -> hotkey-driven
// writes -> detach. The overlay is optional (OVERLAY build).
//
// Hotkeys (polled with GetAsyncKeyState, edge-triggered):
//   F2  - print the current entity list
//   F3  - write a test health value into living entities
//   F6  - toggle the D3D11 overlay (OVERLAY build only)
//   END - exit and detach
#include "config.h"
#include "proc.h"

#ifdef OVERLAY
#include "overlay.h"
#endif

#include <windows.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr int kLoopHz = 30;

struct Vec3 {
    float x{};
    float y{};
    float z{};
};

struct EntitySnapshot {
    std::uintptr_t address{};
    int health{};
    int team{};
    Vec3 position{};
};

// Edge-triggered key state so a held key fires once.
class KeyEdge {
public:
    bool pressed(int key)
    {
        const bool down = (GetAsyncKeyState(key) & 0x8000) != 0;
        const bool edge = down && !previous_[static_cast<std::size_t>(key) & 0xFF];
        previous_[static_cast<std::size_t>(key) & 0xFF] = down;
        return edge;
    }

private:
    std::array<bool, 256> previous_{};
};

std::string narrow(std::wstring_view text)
{
    if (text.empty()) {
        return {};
    }
    const int size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                         nullptr, 0, nullptr, nullptr);
    if (size <= 0) {
        return {};
    }
    std::string out(static_cast<std::size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size,
                        nullptr, nullptr);
    return out;
}

void banner()
{
    std::puts("==============================================================");
    std::puts(" external-cheat skeleton  |  x64 / C++20 / MSVC");
    std::printf(" target : %s\n", narrow(cfg::kProcessName).c_str());
    std::printf(" module : %s\n", narrow(cfg::kModuleName).c_str());
    std::puts(" F2 dump entities   F3 write health");
#ifdef OVERLAY
    std::puts(" F6 toggle overlay");
#endif
    std::puts(" END detach and exit");
    std::puts("==============================================================");
}

void print_module(const ModuleInfo& info)
{
    std::printf("[+] module %s\n", narrow(info.name).c_str());
    std::printf("    base 0x%llX\n", static_cast<unsigned long long>(info.base));
    std::printf("    size 0x%zX (%zu bytes)\n", info.size, info.size);
    std::printf("    path %s\n", narrow(info.path).c_str());
}

// Resolves a static pointer slot: try the RVA first, then the signature
// fallback. Returns the pointer value (not the slot address).
std::optional<std::uintptr_t> resolve_static(const Process& proc, const ModuleInfo& module_info,
                                            std::uintptr_t rva,
                                            std::string_view signature_name, bool verbose)
{
    if (rva != 0) {
        if (const auto value = proc.read<std::uintptr_t>(module_info.base + rva);
            value.has_value() && *value != 0) {
            if (verbose) {
                std::printf("[+] %s via offset +0x%llX -> 0x%llX\n",
                            std::string(signature_name).c_str(),
                            static_cast<unsigned long long>(rva),
                            static_cast<unsigned long long>(*value));
            }
            return *value;
        }
        if (verbose) {
            std::printf("[!] %s offset +0x%llX did not yield a pointer, trying signature\n",
                        std::string(signature_name).c_str(),
                        static_cast<unsigned long long>(rva));
        }
    }

    const cfg::Signature* signature = cfg::find_signature(signature_name);
    if (signature == nullptr || signature->pattern.empty()) {
        return std::nullopt;
    }

    const std::vector<std::uintptr_t> hits = proc.find_pattern(module_info, signature->pattern, 1);
    if (hits.empty()) {
        if (verbose) {
            std::printf("[!] signature '%s' not found\n", std::string(signature_name).c_str());
        }
        return std::nullopt;
    }

    std::uintptr_t slot = hits.front();
    if (signature->disp_offset != 0) {
        const auto displacement = proc.read<std::int32_t>(slot + signature->disp_offset);
        if (!displacement.has_value()) {
            return std::nullopt;
        }
        slot = slot + signature->instr_length +
               static_cast<std::uintptr_t>(static_cast<std::intptr_t>(*displacement));
    }

    const auto value = proc.read<std::uintptr_t>(slot);
    if (!value.has_value() || *value == 0) {
        return std::nullopt;
    }
    if (verbose) {
        std::printf("[+] %s via signature at 0x%llX (slot 0x%llX) -> 0x%llX\n",
                    std::string(signature_name).c_str(),
                    static_cast<unsigned long long>(hits.front()),
                    static_cast<unsigned long long>(slot),
                    static_cast<unsigned long long>(*value));
    }
    return *value;
}

std::vector<EntitySnapshot> snapshot_entities(const Process& proc, std::uintptr_t list,
                                              const cfg::Offsets& offsets, int count,
                                              std::size_t limit)
{
    std::vector<EntitySnapshot> entities;
    if (list == 0 || count <= 0) {
        return entities;
    }

    const auto bounded = static_cast<std::uint32_t>(
        std::min<int>(count, static_cast<int>(cfg::kMaxEntities)));
    for (std::uint32_t index = 0; index < bounded && entities.size() < limit; ++index) {
        const auto slot = proc.read<std::uintptr_t>(list + index * offsets.entity_stride);
        if (!slot.has_value() || *slot == 0) {
            continue;
        }

        EntitySnapshot entity;
        entity.address = *slot;
        entity.health = proc.read<std::int32_t>(entity.address + offsets.health).value_or(0);
        entity.team = proc.read<std::int32_t>(entity.address + offsets.team).value_or(0);
        if (const auto position = proc.read<Vec3>(entity.address + offsets.position)) {
            entity.position = *position;
        }
        entities.push_back(entity);
    }
    return entities;
}

void print_entities(const std::vector<EntitySnapshot>& entities)
{
    if (entities.empty()) {
        std::puts("[-] entity list empty (no live slots)");
        return;
    }
    std::printf("[+] %zu live slot(s)\n", entities.size());
    std::printf("    %-14s %-8s %-6s %-22s\n", "entity", "health", "team", "position");
    for (const EntitySnapshot& entity : entities) {
        std::printf("    0x%012llX  %-8d %-6d %8.2f %8.2f %8.2f\n",
                    static_cast<unsigned long long>(entity.address), entity.health, entity.team,
                    entity.position.x, entity.position.y, entity.position.z);
    }
}

int write_health(const Process& proc, const std::vector<EntitySnapshot>& entities,
                 std::uintptr_t health_offset, int value)
{
    int written = 0;
    for (const EntitySnapshot& entity : entities) {
        // Only touch entities that are alive and not already patched.
        if (entity.health <= 0 || entity.health == value) {
            continue;
        }
        if (proc.write<std::int32_t>(entity.address + health_offset, value)) {
            ++written;
        }
    }
    return written;
}

void print_builds()
{
    std::puts("known builds:");
    for (const cfg::Offsets& table : cfg::kOffsetTables) {
        std::printf("  %.*s\n", static_cast<int>(table.build.size()), table.build.data());
    }
}

} // namespace

int main(int argc, char** argv)
{
    std::setvbuf(stdout, nullptr, _IONBF, 0); // keep redirected logs live
    SetConsoleOutputCP(CP_UTF8);
    banner();

    std::string build{cfg::kDefaultBuild};
    if (argc > 1) {
        build = argv[1];
        if (build == "--list-builds") {
            print_builds();
            return 0;
        }
    }

    const cfg::Offsets* offsets = cfg::find_offsets(build);
    if (offsets == nullptr) {
        std::printf("[!] no offset table for build '%s'\n", build.c_str());
        print_builds();
        return 2;
    }
    std::printf("[+] using offsets for build %s\n", build.c_str());

    Process proc;
    if (!proc.attach(cfg::kProcessName)) {
        std::printf("[!] could not attach to %s (not running, or access denied - run as admin)\n",
                    narrow(cfg::kProcessName).c_str());
        return 1;
    }
    std::printf("[+] attached pid %lu\n", static_cast<unsigned long>(proc.pid()));

    const auto module_info = proc.module(cfg::kModuleName);
    if (!module_info.has_value()) {
        std::puts("[!] target module not loaded; detaching");
        proc.detach();
        return 3;
    }
    print_module(*module_info);

    // Snapshot the whole module once: proof that the scanner reaches real
    // memory, and useful when looking for a new offset.
    const std::vector<std::uintptr_t> prologue = proc.find_pattern(
        *module_info, "48 89 5C 24 ?? 55 57 41 54", 3);
    std::printf("[+] prologue scan: %zu hit(s)\n", prologue.size());
    for (std::uintptr_t hit : prologue) {
        std::printf("    0x%llX  +0x%llX\n", static_cast<unsigned long long>(hit),
                    static_cast<unsigned long long>(hit - module_info->base));
    }

    const auto entity_list = resolve_static(proc, *module_info, offsets->entity_list,
                                            "entity_list", true);
    const auto local_player = resolve_static(proc, *module_info, offsets->local_player,
                                             "local_player", true);
    if (!entity_list.has_value()) {
        std::puts("[!] entity list unresolved: update config.h offsets or signatures");
        proc.detach();
        return 4;
    }

    // Typed reads against the local player prove the RPM path end to end.
    if (local_player.has_value()) {
        const auto health = proc.read<std::int32_t>(*local_player + offsets->health);
        const auto position = proc.read<Vec3>(*local_player + offsets->position);
        std::printf("[+] local player 0x%llX", static_cast<unsigned long long>(*local_player));
        if (health.has_value()) {
            std::printf(" health=%d", *health);
        }
        if (position.has_value()) {
            std::printf(" pos=(%.2f, %.2f, %.2f)", position->x, position->y, position->z);
        }
        std::puts("");
    }
    else {
        std::puts("[!] local player unresolved (optional for the entity walk)");
    }

    const std::uintptr_t count_address = module_info->base + offsets->entity_count;
    int entity_count = proc.read<std::int32_t>(count_address).value_or(0);
    std::printf("[+] entity count %d at 0x%llX\n", entity_count,
                static_cast<unsigned long long>(count_address));

#ifdef OVERLAY
    bool overlay_active = false;
    if (overlay::init(GetModuleHandleW(nullptr), L"external-cheat overlay")) {
        overlay_active = true;
        std::printf("[+] overlay up (imgui: %s)\n", overlay::imgui_available() ? "yes" : "no");
    }
    else {
        std::puts("[!] overlay init failed, continuing with console only");
    }
#endif

    KeyEdge keys;
    bool running = true;
    std::vector<EntitySnapshot> entities;
    auto next_refresh = std::chrono::steady_clock::now();

    while (running) {
        if (!proc.attached()) {
            std::puts("[!] process handle lost; exiting");
            break;
        }

#ifdef OVERLAY
        if (overlay_active) {
            if (!overlay::pump()) {
                running = false;
                break;
            }
            if (keys.pressed(VK_F6)) {
                overlay_active = false;
                overlay::shutdown();
                std::puts("[+] overlay off");
            }
        }
        else if (keys.pressed(VK_F6)) {
            if (overlay::init(GetModuleHandleW(nullptr), L"external-cheat overlay")) {
                overlay_active = true;
                std::puts("[+] overlay on");
            }
        }
#endif

        if (keys.pressed(VK_END)) {
            std::puts("[+] END pressed, detaching");
            running = false;
        }

        const auto now = std::chrono::steady_clock::now();
        if (now >= next_refresh) {
            entity_count = proc.read<std::int32_t>(count_address).value_or(0);
            entities = snapshot_entities(proc, *entity_list, *offsets, entity_count, 32);
            next_refresh = now + std::chrono::seconds(1);
        }

        if (keys.pressed(VK_F2)) {
            print_entities(entities);
        }

        if (keys.pressed(VK_F3)) {
            const int patched = write_health(proc, entities, offsets->health, 1337);
            std::printf("[+] health write: %d entity slot(s) patched\n", patched);
        }

#ifdef OVERLAY
        if (overlay_active) {
            overlay::begin();
            overlay::text("external-cheat  pid %lu", static_cast<unsigned long>(proc.pid()));
            overlay::text("build %s", build.c_str());
            overlay::text("module 0x%llX", static_cast<unsigned long long>(module_info->base));
            overlay::text("entity list 0x%llX", static_cast<unsigned long long>(*entity_list));
            overlay::text("entities %d (showing %zu)", entity_count, entities.size());
            overlay::text("F3 write health   F6 overlay   END exit");
            for (std::size_t i = 0; i < entities.size() && i < 12; ++i) {
                overlay::text("#%zu  hp %d  team %d  %.1f %.1f %.1f", i, entities[i].health,
                              entities[i].team, entities[i].position.x, entities[i].position.y,
                              entities[i].position.z);
            }
            overlay::end();
            // Present(1, 0) is vsync-paced; this only guards against a driver
            // that returns immediately (device removed, vsync forced off).
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        else {
            std::this_thread::sleep_for(std::chrono::milliseconds(1000 / kLoopHz));
        }
#else
        std::this_thread::sleep_for(std::chrono::milliseconds(1000 / kLoopHz));
#endif
    }

#ifdef OVERLAY
    overlay::shutdown();
#endif

    entities.clear();
    proc.detach();
    std::puts("[+] detached");
    return 0;
}
