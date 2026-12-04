// proc.h - RAII process handle + external memory primitives (POSIX).
//
// Linux (x86_64/aarch64) and macOS, C++20, no third-party dependencies.
// Linux uses /proc/<pid>/mem plus process_vm_readv/writev; macOS uses
// task_for_pid plus mach_vm_read_overwrite/mach_vm_write.
//
// Nothing here is simulated: every operation reaches the target's memory.
#pragma once

#if !defined(__linux__) && !defined(__APPLE__)
#error "proc.h targets Linux and macOS; the Windows layer lives in the Windows edition"
#endif

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

struct ModuleInfo {
    std::string name;
    std::string path;
    std::uintptr_t base{};
    std::size_t size{};

    [[nodiscard]] std::uintptr_t end() const noexcept { return base + size; }
};

struct MemoryRegion {
    std::uintptr_t base{};
    std::size_t size{};
    bool readable{};
    bool writable{};
    bool executable{};

    [[nodiscard]] std::uintptr_t end() const noexcept { return base + size; }
};

class Process {
public:
    Process() noexcept = default;
    ~Process();

    Process(const Process&) = delete;
    Process& operator=(const Process&) = delete;
    Process(Process&& other) noexcept;
    Process& operator=(Process&& other) noexcept;

    // Opens the first process whose command/exe name matches (case-insensitive,
    // ".exe" optional). Returns false when the target is absent or the handle
    // cannot be acquired.
    bool attach(std::string_view image_name);
    void detach() noexcept;

    [[nodiscard]] bool attached() const noexcept;
    [[nodiscard]] int pid() const noexcept { return pid_; }

    // /proc/<pid>/maps (Linux) or a mach_vm_region walk (macOS).
    [[nodiscard]] std::vector<ModuleInfo> modules() const;
    [[nodiscard]] std::optional<ModuleInfo> module(std::string_view name) const;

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

    // Region walk clamped to [start, start + size).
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

    [[nodiscard]] static std::optional<int> find_pid(std::string_view image_name);

private:
    void close() noexcept;

#if defined(__APPLE__)
    unsigned int task_{0}; // mach_port_t
#else
    int mem_fd_{-1};
#endif
    int pid_{0};
};
