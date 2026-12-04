// main.cpp - external cheat skeleton (POSIX).
//
// Flow: attach by image name -> resolve the module -> resolve statics by offset
// with signature fallback -> typed reads -> entity-list walk -> key-driven
// writes -> detach.
//
// Keys (read from the terminal, no ncurses/ImGui dependency):
//   2  - print the current entity list
//   3  - write a test health value into living entities
//   q  - exit and detach
//
// This edition is console-only: the D3D11 overlay is a Windows feature and does
// not exist in the Linux/macOS port. See README.md.
#include "config.h"
#include "proc.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <sys/select.h>
#include <termios.h>
#include <unistd.h>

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

// Terminal key reader. A character that arrives is a press; there is no key-up
// event to debounce, so each byte fires once and is removed from the queue.
class KeyReader {
public:
    KeyReader()
    {
        if (isatty(STDIN_FILENO) != 0 && tcgetattr(STDIN_FILENO, &saved_) == 0) {
            tty_ = true;
            termios raw = saved_;
            raw.c_lflag &= static_cast<tcflag_t>(~(ICANON | ECHO));
            raw.c_cc[VMIN] = 0;
            raw.c_cc[VTIME] = 0;
            tcsetattr(STDIN_FILENO, TCSANOW, &raw);
        }
    }

    ~KeyReader()
    {
        if (tty_) {
            tcsetattr(STDIN_FILENO, TCSANOW, &saved_);
        }
    }

    KeyReader(const KeyReader&) = delete;
    KeyReader& operator=(const KeyReader&) = delete;

    void poll()
    {
        fd_set ready;
        FD_ZERO(&ready);
        FD_SET(STDIN_FILENO, &ready);
        timeval timeout{0, 0};
        const int count = select(STDIN_FILENO + 1, &ready, nullptr, nullptr, &timeout);
        if (count <= 0) {
            return;
        }
        char buffer[64];
        const ssize_t received = read(STDIN_FILENO, buffer, sizeof(buffer));
        for (ssize_t i = 0; i < received; ++i) {
            if (buffer[i] != '\n' && buffer[i] != '\r') {
                pressed_.insert(buffer[i]);
            }
        }
    }

    bool take(char key)
    {
        const auto it = pressed_.find(key);
        if (it == pressed_.end()) {
            return false;
        }
        pressed_.erase(it);
        return true;
    }

private:
    bool tty_{false};
    termios saved_{};
    std::set<char> pressed_;
};

void banner()
{
    std::puts("==============================================================");
    std::puts(" external-cheat skeleton  |  POSIX / C++20");
    std::printf(" target : %s\n", cfg::kProcessName);
    std::printf(" module : %s\n", cfg::kModuleName);
    std::puts(" 2 dump entities   3 write health   q quit");
    std::puts("==============================================================");
}

void print_module(const ModuleInfo& info)
{
    std::printf("[+] module %s\n", info.name.c_str());
    std::printf("    base 0x%llX\n", static_cast<unsigned long long>(info.base));
    std::printf("    size 0x%zX (%zu bytes)\n", info.size, info.size);
    std::printf("    path %s\n", info.path.c_str());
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
                std::printf("[+] %.*s via offset +0x%llX -> 0x%llX\n",
                            static_cast<int>(signature_name.size()), signature_name.data(),
                            static_cast<unsigned long long>(rva),
                            static_cast<unsigned long long>(*value));
            }
            return *value;
        }
        if (verbose) {
            std::printf("[!] %.*s offset +0x%llX did not yield a pointer, trying signature\n",
                        static_cast<int>(signature_name.size()), signature_name.data(),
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
            std::printf("[!] signature '%.*s' not found\n",
                        static_cast<int>(signature_name.size()), signature_name.data());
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
        std::printf("[+] %.*s via signature at 0x%llX (slot 0x%llX) -> 0x%llX\n",
                    static_cast<int>(signature_name.size()), signature_name.data(),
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
        std::printf("[!] could not attach to %s (not running, or access denied - run with sudo "
                    "on macOS, and check ptrace_scope on Linux)\n",
                    cfg::kProcessName);
        return 1;
    }
    std::printf("[+] attached pid %d\n", proc.pid());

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

    KeyReader keys;
    bool running = true;
    std::vector<EntitySnapshot> entities;
    auto next_refresh = std::chrono::steady_clock::now();

    while (running) {
        if (!proc.attached()) {
            std::puts("[!] process handle lost; exiting");
            break;
        }

        keys.poll();

        if (keys.take('q') || keys.take('Q')) {
            std::puts("[+] quit requested, detaching");
            running = false;
        }

        const auto now = std::chrono::steady_clock::now();
        if (now >= next_refresh) {
            entity_count = proc.read<std::int32_t>(count_address).value_or(0);
            entities = snapshot_entities(proc, *entity_list, *offsets, entity_count, 32);
            next_refresh = now + std::chrono::seconds(1);
        }

        if (keys.take('2')) {
            print_entities(entities);
        }

        if (keys.take('3')) {
            const int patched = write_health(proc, entities, offsets->health, 1337);
            std::printf("[+] health write: %d entity slot(s) patched\n", patched);
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(1000 / kLoopHz));
    }

    entities.clear();
    proc.detach();
    std::puts("[+] detached");
    return 0;
}
