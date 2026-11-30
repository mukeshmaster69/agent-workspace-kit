// proc.h - RAII process handle + external memory primitives.
//
// x64 Windows, C++20, no third-party dependencies.
// Every operation is a direct Win32 call (OpenProcess / ReadProcessMemory /
// WriteProcessMemory / VirtualQueryEx / Toolhelp32); nothing is simulated.
#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <tlhelp32.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

struct ModuleInfo {
    std::wstring name;
    std::wstring path;
    std::uintptr_t base{};
    std::size_t size{};

    [[nodiscard]] std::uintptr_t end() const noexcept { return base + size; }
};

struct MemoryRegion {
    std::uintptr_t base{};
    std::size_t size{};
    DWORD protect{};
    DWORD state{};

    [[nodiscard]] std::uintptr_t end() const noexcept { return base + size; }
    [[nodiscard]] bool readable() const noexcept;
};

class Process {
public:
    Process() noexcept = default;
    ~Process();

    Process(const Process&) = delete;
    Process& operator=(const Process&) = delete;
    Process(Process&& other) noexcept;
    Process& operator=(Process&& other) noexcept;

    // Opens the first process whose image name matches (case-insensitive,
    // ".exe" optional). Returns false when the target is not running or the
    // handle cannot be opened (try running elevated for SeDebugPrivilege).
    bool attach(std::wstring_view image_name);
    void detach() noexcept;

    [[nodiscard]] bool attached() const noexcept { return process_ != nullptr; }
    [[nodiscard]] HANDLE handle() const noexcept { return process_; }
    [[nodiscard]] DWORD pid() const noexcept { return pid_; }

    // Toolhelp32 enumeration of the target's loaded modules.
    [[nodiscard]] std::vector<ModuleInfo> modules() const;
    [[nodiscard]] std::optional<ModuleInfo> module(std::wstring_view name) const;

    template <typename T>
    [[nodiscard]] std::optional<T> read(std::uintptr_t address) const
    {
        T value{};
        if (!read_raw(address, &value, sizeof(T))) {
            return std::nullopt;
        }
        return value;
    }

    template <typename T>
    bool write(std::uintptr_t address, const T& value) const
    {
        return write_raw(address, &value, sizeof(T));
    }

    [[nodiscard]] bool read_raw(std::uintptr_t address, void* buffer, std::size_t size) const;
    [[nodiscard]] bool write_raw(std::uintptr_t address, const void* buffer, std::size_t size) const;

    // [address] -> pointer value; 0 on failure.
    [[nodiscard]] std::uintptr_t read_pointer(std::uintptr_t address) const;

    // Cheat Engine style chain: [[base]+off1]+off2 ... The returned value is the
    // final address (the last offset is added, not dereferenced again).
    [[nodiscard]] std::uintptr_t resolve_chain(std::uintptr_t base,
                                               std::span<const std::uintptr_t> offsets) const;

    // VirtualQueryEx walk, clamped to [start, start + size).
    [[nodiscard]] std::vector<MemoryRegion> regions(std::uintptr_t start, std::size_t size) const;

    // Signature scan. Tokens are IDA style: hex bytes, "??" for a full-byte
    // wildcard and "4?" for a half-byte wildcard. Scans readable regions only,
    // in 1 MiB chunks with pattern-length overlap.
    [[nodiscard]] std::vector<std::uintptr_t> find_pattern(const ModuleInfo& module,
                                                           std::string_view signature,
                                                           std::size_t max_results = 0) const;
    [[nodiscard]] std::vector<std::uintptr_t> find_pattern(std::uintptr_t start,
                                                           std::size_t size,
                                                           std::string_view signature,
                                                           std::size_t max_results = 0) const;

    [[nodiscard]] static std::optional<DWORD> find_pid(std::wstring_view image_name);

private:
    void close() noexcept;

    HANDLE process_{nullptr};
    DWORD pid_{0};
};
