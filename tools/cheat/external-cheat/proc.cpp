// proc.cpp - implementation of the external process layer.
#include "proc.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <cwctype>

namespace {

constexpr std::size_t kChunkSize = 1u << 20; // 1 MiB per RPM call

bool iequals(std::wstring_view lhs, std::wstring_view rhs)
{
    if (lhs.size() != rhs.size()) {
        return false;
    }
    for (std::size_t i = 0; i < lhs.size(); ++i) {
        if (std::towlower(lhs[i]) != std::towlower(rhs[i])) {
            return false;
        }
    }
    return true;
}

std::wstring_view strip_exe(std::wstring_view name)
{
    if (name.size() > 4 && iequals(name.substr(name.size() - 4), L".exe")) {
        return name.substr(0, name.size() - 4);
    }
    return name;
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

} // namespace

bool MemoryRegion::readable() const noexcept
{
    if (state != MEM_COMMIT) {
        return false;
    }
    if ((protect & PAGE_GUARD) != 0 || (protect & PAGE_NOACCESS) != 0) {
        return false;
    }
    constexpr DWORD kReadable = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
                                PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    return (protect & kReadable) != 0;
}

Process::~Process()
{
    close();
}

Process::Process(Process&& other) noexcept : process_(other.process_), pid_(other.pid_)
{
    other.process_ = nullptr;
    other.pid_ = 0;
}

Process& Process::operator=(Process&& other) noexcept
{
    if (this != &other) {
        close();
        process_ = other.process_;
        pid_ = other.pid_;
        other.process_ = nullptr;
        other.pid_ = 0;
    }
    return *this;
}

void Process::close() noexcept
{
    if (process_ != nullptr) {
        CloseHandle(process_);
        process_ = nullptr;
    }
    pid_ = 0;
}

void Process::detach() noexcept
{
    close();
}

std::optional<DWORD> Process::find_pid(std::wstring_view image_name)
{
    const std::wstring wanted{image_name};
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return std::nullopt;
    }

    std::optional<DWORD> result;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry)) {
        do {
            const std::wstring_view exe{entry.szExeFile};
            if (iequals(exe, wanted) || iequals(strip_exe(exe), strip_exe(wanted))) {
                result = entry.th32ProcessID;
                break;
            }
        } while (Process32NextW(snapshot, &entry));
    }

    CloseHandle(snapshot);
    return result;
}

bool Process::attach(std::wstring_view image_name)
{
    detach();

    const auto target = find_pid(image_name);
    if (!target.has_value()) {
        return false;
    }

    HANDLE handle = OpenProcess(PROCESS_ALL_ACCESS, FALSE, *target);
    if (handle == nullptr) {
        // Fallback access mask: enough for RPM/WPM plus the queries used by
        // VirtualQueryEx. Most protected targets need SeDebugPrivilege anyway.
        handle = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                                 PROCESS_QUERY_INFORMATION,
                             FALSE, *target);
    }
    if (handle == nullptr) {
        return false;
    }

    process_ = handle;
    pid_ = *target;
    return true;
}

std::vector<ModuleInfo> Process::modules() const
{
    std::vector<ModuleInfo> result;
    if (process_ == nullptr) {
        return result;
    }

    HANDLE snapshot = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 8; ++attempt) {
        snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid_);
        if (snapshot != INVALID_HANDLE_VALUE) {
            break;
        }
        if (GetLastError() != ERROR_BAD_LENGTH) {
            return result; // access denied or dead process
        }
        Sleep(15); // module list is being mutated; retry briefly
    }
    if (snapshot == INVALID_HANDLE_VALUE) {
        return result;
    }

    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Module32FirstW(snapshot, &entry)) {
        do {
            ModuleInfo info;
            info.name = entry.szModule;
            info.path = entry.szExePath;
            info.base = reinterpret_cast<std::uintptr_t>(entry.modBaseAddr);
            info.size = static_cast<std::size_t>(entry.modBaseSize);
            result.push_back(std::move(info));
        } while (Module32NextW(snapshot, &entry));
    }

    CloseHandle(snapshot);
    return result;
}

std::optional<ModuleInfo> Process::module(std::wstring_view name) const
{
    const std::wstring_view wanted_stem = strip_exe(name);
    for (const ModuleInfo& info : modules()) {
        if (iequals(info.name, name) || iequals(strip_exe(info.name), wanted_stem)) {
            return info;
        }
    }
    return std::nullopt;
}

bool Process::read_raw(std::uintptr_t address, void* buffer, std::size_t size) const
{
    if (process_ == nullptr || buffer == nullptr || size == 0) {
        return false;
    }
    SIZE_T received = 0;
    const BOOL ok = ReadProcessMemory(process_, reinterpret_cast<LPCVOID>(address), buffer, size,
                                      &received);
    return ok != FALSE && received == size;
}

bool Process::write_raw(std::uintptr_t address, const void* buffer, std::size_t size) const
{
    if (process_ == nullptr || buffer == nullptr || size == 0) {
        return false;
    }
    SIZE_T written = 0;
    const BOOL ok = WriteProcessMemory(process_, reinterpret_cast<LPVOID>(address), buffer, size,
                                       &written);
    return ok != FALSE && written == size;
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
    if (process_ == nullptr || size == 0) {
        return result;
    }

    const std::uintptr_t end = start + size;
    if (end < start) {
        return result; // overflow
    }

    std::uintptr_t cursor = start;
    while (cursor < end) {
        MEMORY_BASIC_INFORMATION info{};
        if (VirtualQueryEx(process_, reinterpret_cast<LPCVOID>(cursor), &info, sizeof(info)) == 0) {
            break;
        }
        MemoryRegion region;
        region.base = reinterpret_cast<std::uintptr_t>(info.BaseAddress);
        region.size = static_cast<std::size_t>(info.RegionSize);
        region.protect = info.Protect;
        region.state = info.State;
        if (region.size == 0 || region.end() <= cursor) {
            break;
        }
        result.push_back(region);
        cursor = region.end();
    }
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
    if (process_ == nullptr || size == 0) {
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
        if (!region.readable()) {
            continue;
        }

        std::uintptr_t cursor = std::max(region.base, start);
        const std::uintptr_t region_end = std::min(region.end(), requested_end);

        while (cursor < region_end) {
            const std::size_t want = std::min<std::size_t>(buffer.size(),
                                                          static_cast<std::size_t>(region_end - cursor));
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
