// proc.cpp - POSIX implementation of the external process layer.
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE // process_vm_readv/process_vm_writev live behind __USE_GNU
#endif

#include "proc.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <optional>
#include <string>
#include <vector>

#if defined(__linux__)
#include <dirent.h>
#include <fcntl.h>
#include <sys/uio.h>
#include <unistd.h>
#elif defined(__APPLE__)
#include <libproc.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/vm_region.h>
#include <unistd.h>
#endif

namespace {

constexpr std::size_t kChunkSize = 1u << 20; // 1 MiB per read call

bool iequals(std::string_view lhs, std::string_view rhs)
{
    if (lhs.size() != rhs.size()) {
        return false;
    }
    for (std::size_t i = 0; i < lhs.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(lhs[i])) !=
            std::tolower(static_cast<unsigned char>(rhs[i]))) {
            return false;
        }
    }
    return true;
}

std::string_view strip_exe(std::string_view name)
{
    if (name.size() > 4 && iequals(name.substr(name.size() - 4), ".exe")) {
        return name.substr(0, name.size() - 4);
    }
    return name;
}

std::string basename_of(std::string_view path)
{
    const std::size_t slash = path.find_last_of('/');
    if (slash == std::string_view::npos) {
        return std::string(path);
    }
    return std::string(path.substr(slash + 1));
}

int hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

struct BytePattern {
    std::vector<std::uint8_t> bytes;
    std::vector<std::uint8_t> mask;
};

// Accepts "48 8B ?? ?? 89", "488B??89", "E8 ? ? ? ?" and "4?" nibble wildcards.
std::optional<BytePattern> parse_pattern(std::string_view signature)
{
    std::vector<std::string_view> tokens;
    std::vector<std::string_view> expanded;
    std::size_t i = 0;

    while (i < signature.size()) {
        while (i < signature.size() && (std::isspace(static_cast<unsigned char>(signature[i])) ||
                                        signature[i] == ',')) {
            ++i;
        }
        if (i >= signature.size()) {
            break;
        }
        const std::size_t start = i;
        while (i < signature.size() && !std::isspace(static_cast<unsigned char>(signature[i])) &&
               signature[i] != ',') {
            ++i;
        }
        std::string_view token = signature.substr(start, i - start);
        if (token.size() > 2 && token[0] == '0' && (token[1] == 'x' || token[1] == 'X')) {
            token.remove_prefix(2);
        }
        tokens.push_back(token);
    }

    // Expand unspaced byte runs ("488B??89") into 2-character tokens.
    for (std::string_view token : tokens) {
        bool splittable = token.size() > 2 && token.size() % 2 == 0;
        for (char c : token) {
            if (hex_value(c) < 0 && c != '?' && c != '*') {
                splittable = false;
                break;
            }
        }
        if (!splittable) {
            expanded.push_back(token);
            continue;
        }
        for (std::size_t offset = 0; offset < token.size(); offset += 2) {
            expanded.push_back(token.substr(offset, 2));
        }
    }

    BytePattern pattern;
    for (std::string_view token : expanded) {
        if (token == "?" || token == "??" || token == "**") {
            pattern.bytes.push_back(0);
            pattern.mask.push_back(0);
            continue;
        }
        if (token.size() == 1) {
            // "4" means 0x04, not a nibble wildcard.
            const int v = hex_value(token[0]);
            if (v < 0) {
                return std::nullopt;
            }
            pattern.bytes.push_back(static_cast<std::uint8_t>(v));
            pattern.mask.push_back(0xFF);
            continue;
        }
        if (token.size() != 2) {
            return std::nullopt;
        }

        std::uint8_t value = 0;
        std::uint8_t mask = 0;
        if (token[0] != '?') {
            const int hi = hex_value(token[0]);
            if (hi < 0) {
                return std::nullopt;
            }
            value = static_cast<std::uint8_t>(value | (hi << 4));
            mask = static_cast<std::uint8_t>(mask | 0xF0);
        }
        if (token[1] != '?') {
            const int lo = hex_value(token[1]);
            if (lo < 0) {
                return std::nullopt;
            }
            value = static_cast<std::uint8_t>(value | lo);
            mask = static_cast<std::uint8_t>(mask | 0x0F);
        }
        pattern.bytes.push_back(value);
        pattern.mask.push_back(mask);
    }

    if (pattern.bytes.empty()) {
        return std::nullopt;
    }
    return pattern;
}

#if defined(__linux__)

struct MapEntry {
    std::uintptr_t start{};
    std::uintptr_t end{};
    bool readable{};
    bool writable{};
    bool executable{};
    std::string path;
};

std::vector<MapEntry> read_maps(int pid)
{
    std::vector<MapEntry> entries;
    const std::string path = "/proc/" + std::to_string(pid) + "/maps";
    FILE* file = std::fopen(path.c_str(), "r");
    if (file == nullptr) {
        return entries;
    }

    char line[8192];
    while (std::fgets(line, sizeof(line), file) != nullptr) {
        unsigned long long start = 0;
        unsigned long long end = 0;
        char perms[8]{};
        if (std::sscanf(line, "%llx-%llx %7s", &start, &end, perms) != 3) {
            continue;
        }
        std::string text(line);
        // The pathname is the sixth field, after start-end perms offset dev inode.
        std::size_t cursor = 0;
        for (int i = 0; i < 5 && cursor != std::string::npos; ++i) {
            cursor = text.find(' ', cursor);
            if (cursor != std::string::npos) {
                ++cursor;
            }
        }
        std::string mapped;
        if (cursor != std::string::npos && cursor < text.size()) {
            mapped = text.substr(cursor);
            while (!mapped.empty() && (mapped.back() == '\n' || mapped.back() == ' ')) {
                mapped.pop_back();
            }
        }
        constexpr std::string_view suffix = " (deleted)";
        if (mapped.size() > suffix.size() &&
            mapped.compare(mapped.size() - suffix.size(), suffix.size(), suffix) == 0) {
            mapped.resize(mapped.size() - suffix.size());
        }

        MapEntry entry;
        entry.start = static_cast<std::uintptr_t>(start);
        entry.end = static_cast<std::uintptr_t>(end);
        entry.readable = perms[0] == 'r';
        entry.writable = perms[1] == 'w';
        entry.executable = perms[2] == 'x';
        entry.path = std::move(mapped);
        entries.push_back(std::move(entry));
    }

    std::fclose(file);
    return entries;
}

std::optional<int> find_pid_linux(std::string_view image_name)
{
    const std::string wanted = basename_of(image_name);
    const std::string wanted_stem = std::string(strip_exe(wanted));

    DIR* dir = opendir("/proc");
    if (dir == nullptr) {
        return std::nullopt;
    }

    std::optional<int> result;
    while (dirent* entry = readdir(dir)) {
        const std::string name(entry->d_name);
        if (name.empty() || !std::all_of(name.begin(), name.end(), [](char c) {
                return c >= '0' && c <= '9';
            })) {
            continue;
        }
        const int pid = std::stoi(name);

        std::string comm;
        const std::string comm_path = "/proc/" + name + "/comm";
        if (FILE* file = std::fopen(comm_path.c_str(), "r")) {
            char buffer[256]{};
            if (std::fgets(buffer, sizeof(buffer), file) != nullptr) {
                comm = buffer;
                while (!comm.empty() && (comm.back() == '\n' || comm.back() == ' ')) {
                    comm.pop_back();
                }
            }
            std::fclose(file);
        }

        std::string exe;
        const std::string exe_path = "/proc/" + name + "/exe";
        char target[4096]{};
        const ssize_t length = readlink(exe_path.c_str(), target, sizeof(target) - 1);
        if (length > 0) {
            exe = basename_of(std::string_view(target, static_cast<std::size_t>(length)));
        }

        for (const std::string& candidate : {comm, exe}) {
            if (candidate.empty()) {
                continue;
            }
            if (iequals(candidate, wanted) || iequals(strip_exe(candidate), wanted_stem)) {
                result = pid;
                break;
            }
        }
        if (result.has_value()) {
            break;
        }
    }

    closedir(dir);
    return result;
}

#elif defined(__APPLE__)

std::optional<int> find_pid_macos(std::string_view image_name)
{
    const int count = proc_listpids(PROC_ALL_PIDS, 0, nullptr, 0);
    if (count <= 0) {
        return std::nullopt;
    }
    std::vector<pid_t> pids(static_cast<std::size_t>(count) / sizeof(pid_t) + 64);
    const int written = proc_listpids(PROC_ALL_PIDS, 0, pids.data(),
                                      static_cast<int>(pids.size() * sizeof(pid_t)));
    if (written <= 0) {
        return std::nullopt;
    }

    const std::string wanted = basename_of(image_name);
    const std::string wanted_stem = std::string(strip_exe(wanted));
    const std::size_t total = static_cast<std::size_t>(written) / sizeof(pid_t);

    for (std::size_t i = 0; i < total; ++i) {
        if (pids[i] <= 0) {
            continue;
        }
        char path[4096]{};
        char name[256]{};
        std::string exe_base;
        if (proc_pidpath(pids[i], path, sizeof(path)) > 0) {
            exe_base = basename_of(path);
        }
        std::string name_text;
        if (proc_name(pids[i], name, sizeof(name)) > 0) {
            name_text = name;
        }
        for (const std::string& candidate : {exe_base, name_text}) {
            if (candidate.empty()) {
                continue;
            }
            if (iequals(candidate, wanted) || iequals(strip_exe(candidate), wanted_stem)) {
                return static_cast<int>(pids[i]);
            }
        }
    }
    return std::nullopt;
}

std::vector<MemoryRegion> macos_regions(int pid, unsigned int task)
{
    std::vector<MemoryRegion> regions;
    mach_vm_address_t address = 0;

    while (true) {
        mach_vm_size_t size = 0;
        vm_region_basic_info_data_64_t info{};
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object_name = MACH_PORT_NULL;

        const kern_return_t result = mach_vm_region(
            static_cast<mach_port_t>(task), &address, &size, VM_REGION_BASIC_INFO_64,
            reinterpret_cast<vm_region_info_t>(&info), &count, &object_name);
        if (result != KERN_SUCCESS || size == 0) {
            break;
        }

        MemoryRegion region;
        region.base = static_cast<std::uintptr_t>(address);
        region.size = static_cast<std::size_t>(size);
        region.readable = (info.protection & VM_PROT_READ) != 0;
        region.writable = (info.protection & VM_PROT_WRITE) != 0;
        region.executable = (info.protection & VM_PROT_EXECUTE) != 0;
        regions.push_back(region);
        address += size;
    }

    return regions;
}

#endif

} // namespace

Process::~Process()
{
    close();
}

Process::Process(Process&& other) noexcept
{
#if defined(__APPLE__)
    task_ = other.task_;
    other.task_ = 0;
#else
    mem_fd_ = other.mem_fd_;
    other.mem_fd_ = -1;
#endif
    pid_ = other.pid_;
    other.pid_ = 0;
}

Process& Process::operator=(Process&& other) noexcept
{
    if (this != &other) {
        close();
#if defined(__APPLE__)
        task_ = other.task_;
        other.task_ = 0;
#else
        mem_fd_ = other.mem_fd_;
        other.mem_fd_ = -1;
#endif
        pid_ = other.pid_;
        other.pid_ = 0;
    }
    return *this;
}

void Process::close() noexcept
{
#if defined(__APPLE__)
    if (task_ != 0) {
        mach_port_deallocate(mach_task_self(), static_cast<mach_port_t>(task_));
        task_ = 0;
    }
#else
    if (mem_fd_ >= 0) {
        ::close(mem_fd_);
        mem_fd_ = -1;
    }
#endif
    pid_ = 0;
}

void Process::detach() noexcept
{
    close();
}

bool Process::attached() const noexcept
{
#if defined(__APPLE__)
    return task_ != 0;
#else
    return mem_fd_ >= 0;
#endif
}

std::optional<int> Process::find_pid(std::string_view image_name)
{
#if defined(__linux__)
    return find_pid_linux(image_name);
#elif defined(__APPLE__)
    return find_pid_macos(image_name);
#endif
}

bool Process::attach(std::string_view image_name)
{
    detach();

    const auto target = find_pid(image_name);
    if (!target.has_value()) {
        return false;
    }

#if defined(__linux__)
    const std::string path = "/proc/" + std::to_string(*target) + "/mem";
    int fd = ::open(path.c_str(), O_RDWR);
    if (fd < 0) {
        fd = ::open(path.c_str(), O_RDONLY);
    }
    if (fd < 0) {
        return false;
    }
    mem_fd_ = fd;
#elif defined(__APPLE__)
    mach_port_t task = MACH_PORT_NULL;
    const kern_return_t result = task_for_pid(mach_task_self(), *target, &task);
    if (result != KERN_SUCCESS) {
        return false;
    }
    task_ = static_cast<unsigned int>(task);
#endif

    pid_ = *target;
    return true;
}

std::vector<ModuleInfo> Process::modules() const
{
    std::vector<ModuleInfo> result;
    if (!attached()) {
        return result;
    }

#if defined(__linux__)
    std::map<std::string, ModuleInfo> by_path;
    for (const MapEntry& entry : read_maps(pid_)) {
        if (entry.path.empty() || entry.path.front() == '[') {
            continue;
        }
        auto [it, inserted] = by_path.try_emplace(entry.path);
        ModuleInfo& info = it->second;
        if (inserted) {
            info.name = basename_of(entry.path);
            info.path = entry.path;
            info.base = entry.start;
            info.size = entry.end - entry.start;
        }
        else {
            const std::uintptr_t base = std::min(info.base, entry.start);
            const std::uintptr_t end = std::max(info.end(), entry.end);
            info.base = base;
            info.size = static_cast<std::size_t>(end - base);
        }
    }
    for (auto& [path, info] : by_path) {
        (void)path;
        result.push_back(std::move(info));
    }
#elif defined(__APPLE__)
    std::map<std::string, ModuleInfo> by_path;
    for (const MemoryRegion& region : macos_regions(pid_, task_)) {
        char path[4096]{};
        if (proc_regionfilename(pid_, region.base, path, sizeof(path)) <= 0 || path[0] == '\0') {
            continue;
        }
        auto [it, inserted] = by_path.try_emplace(path);
        ModuleInfo& info = it->second;
        if (inserted) {
            info.name = basename_of(path);
            info.path = path;
            info.base = region.base;
            info.size = region.size;
        }
        else {
            const std::uintptr_t base = std::min(info.base, region.base);
            const std::uintptr_t end = std::max(info.end(), region.end());
            info.base = base;
            info.size = static_cast<std::size_t>(end - base);
        }
    }
    for (auto& [path, info] : by_path) {
        (void)path;
        result.push_back(std::move(info));
    }
#endif

    return result;
}

std::optional<ModuleInfo> Process::module(std::string_view name) const
{
    const std::string_view wanted_stem = strip_exe(name);
    for (const ModuleInfo& info : modules()) {
        if (iequals(info.name, name) || iequals(strip_exe(info.name), wanted_stem)) {
            return info;
        }
    }
    return std::nullopt;
}

bool Process::read_raw(std::uintptr_t address, void* buffer, std::size_t size) const
{
    if (!attached() || buffer == nullptr || size == 0) {
        return false;
    }

#if defined(__linux__)
    std::size_t done = 0;
    while (done < size) {
        iovec local{buffer ? static_cast<char*>(buffer) + done : nullptr, size - done};
        iovec remote{reinterpret_cast<void*>(address + done), size - done};
        const ssize_t received = process_vm_readv(pid_, &local, 1, &remote, 1, 0);
        if (received <= 0) {
            break;
        }
        done += static_cast<std::size_t>(received);
    }
    if (done == size) {
        return true;
    }

    done = 0;
    while (done < size) {
        const ssize_t received =
            pread(mem_fd_, static_cast<char*>(buffer) + done, size - done,
                  static_cast<off_t>(address + done));
        if (received <= 0) {
            return false;
        }
        done += static_cast<std::size_t>(received);
    }
    return true;
#elif defined(__APPLE__)
    mach_vm_size_t received = 0;
    const kern_return_t result = mach_vm_read_overwrite(
        static_cast<mach_port_t>(task_), static_cast<mach_vm_address_t>(address),
        static_cast<mach_vm_size_t>(size),
        reinterpret_cast<mach_vm_address_t>(buffer), &received);
    return result == KERN_SUCCESS && received == size;
#endif
}

bool Process::write_raw(std::uintptr_t address, const void* buffer, std::size_t size) const
{
    if (!attached() || buffer == nullptr || size == 0) {
        return false;
    }

#if defined(__linux__)
    std::size_t done = 0;
    while (done < size) {
        iovec local{const_cast<char*>(static_cast<const char*>(buffer) + done), size - done};
        iovec remote{reinterpret_cast<void*>(address + done), size - done};
        const ssize_t sent = process_vm_writev(pid_, &local, 1, &remote, 1, 0);
        if (sent > 0) {
            done += static_cast<std::size_t>(sent);
            continue;
        }
        break;
    }
    if (done == size) {
        return true;
    }

    done = 0;
    while (done < size) {
        const ssize_t sent =
            pwrite(mem_fd_, static_cast<const char*>(buffer) + done, size - done,
                   static_cast<off_t>(address + done));
        if (sent <= 0) {
            return false;
        }
        done += static_cast<std::size_t>(sent);
    }
    return true;
#elif defined(__APPLE__)
    const kern_return_t result = mach_vm_write(
        static_cast<mach_port_t>(task_), static_cast<mach_vm_address_t>(address),
        reinterpret_cast<vm_offset_t>(const_cast<void*>(buffer)),
        static_cast<mach_msg_type_number_t>(size));
    return result == KERN_SUCCESS;
#endif
}

std::uintptr_t Process::read_pointer(std::uintptr_t address) const
{
    const auto value = read<std::uintptr_t>(address);
    return value.value_or(0);
}

std::uintptr_t Process::resolve_chain(std::uintptr_t base,
                                      std::span<const std::uintptr_t> offsets) const
{
    std::uintptr_t address = base;
    for (const std::uintptr_t offset : offsets) {
        const std::uintptr_t pointer = read_pointer(address);
        if (pointer == 0) {
            return 0;
        }
        address = pointer + offset;
    }
    return address;
}

std::vector<MemoryRegion> Process::regions(std::uintptr_t start, std::size_t size) const
{
    std::vector<MemoryRegion> result;
    if (!attached() || size == 0) {
        return result;
    }

    const std::uintptr_t end = start + size;
    if (end < start) {
        return result; // overflow
    }

#if defined(__linux__)
    for (const MapEntry& entry : read_maps(pid_)) {
        if (entry.end <= start || entry.start >= end) {
            continue;
        }
        MemoryRegion region;
        region.base = entry.start;
        region.size = entry.end - entry.start;
        region.readable = entry.readable;
        region.writable = entry.writable;
        region.executable = entry.executable;
        result.push_back(region);
    }
#elif defined(__APPLE__)
    for (const MemoryRegion& region : macos_regions(pid_, task_)) {
        if (region.end() <= start || region.base >= end) {
            continue;
        }
        result.push_back(region);
    }
#endif

    return result;
}

std::vector<std::uintptr_t> Process::find_pattern(const ModuleInfo& module_info,
                                                  std::string_view signature,
                                                  std::size_t max_results) const
{
    return find_pattern(module_info.base, module_info.size, signature, max_results);
}

std::vector<std::uintptr_t> Process::find_pattern(std::uintptr_t start, std::size_t size,
                                                  std::string_view signature,
                                                  std::size_t max_results) const
{
    std::vector<std::uintptr_t> hits;
    if (!attached() || size == 0) {
        return hits;
    }

    const auto pattern = parse_pattern(signature);
    if (!pattern.has_value() || pattern->bytes.empty()) {
        return hits;
    }

    const std::size_t length = pattern->bytes.size();
    const std::size_t overlap = length - 1;
    std::vector<std::uint8_t> buffer(kChunkSize + overlap);
    const std::uintptr_t requested_end = start + size;

    for (const MemoryRegion& region : regions(start, size)) {
        if (!region.readable) {
            continue;
        }

        std::uintptr_t cursor = std::max(region.base, start);
        const std::uintptr_t region_end = std::min(region.end(), requested_end);

        while (cursor < region_end) {
            const std::size_t want = std::min<std::size_t>(
                buffer.size(), static_cast<std::size_t>(region_end - cursor));
            if (want < length) {
                break;
            }
            if (!read_raw(cursor, buffer.data(), want)) {
                // Page vanished or turned unreadable: skip a page and continue.
                cursor += 0x1000;
                continue;
            }

            for (std::size_t i = 0; i + length <= want; ++i) {
                bool match = true;
                for (std::size_t j = 0; j < length; ++j) {
                    if ((buffer[i + j] & pattern->mask[j]) != pattern->bytes[j]) {
                        match = false;
                        break;
                    }
                }
                if (match) {
                    hits.push_back(cursor + i);
                    if (max_results != 0 && hits.size() >= max_results) {
                        return hits;
                    }
                }
            }

            if (want < buffer.size()) {
                break; // reached the end of this region
            }
            cursor += want - overlap; // keep the boundary bytes for the next pass
        }
    }

    return hits;
}
