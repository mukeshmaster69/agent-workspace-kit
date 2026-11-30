#!/usr/bin/env python3
"""pattern-scan.py - IDA-style signature scanner for live Windows processes.

Requires Python 3.10+ (64-bit) and nothing else: ctypes only, no pip packages.
Walks the target's module list with Toolhelp32, clamps the scan range with
VirtualQueryEx, skips non-committed / guard / no-access pages and scans readable
regions in 1 MiB chunks with pattern-length overlap, so matches on a chunk
boundary are found.

Signature syntax matches tools/mem/mem.ps1:
    "48 8B ?? ?? 89"   full-byte wildcards
    "488B??89"         unspaced runs are accepted
    "4?"               half-byte (high nibble) wildcard
    "E8 ? ? ? ?"       IDA copy/paste form

Examples:
    python pattern-scan.py notepad.exe notepad.exe "48 89 5C 24 ?? 55"
    python pattern-scan.py --pid 1234 --module client.dll --signature "E8 ? ? ? ?" --limit 5
    python pattern-scan.py game.exe game.exe "48 8B 05 ?? ?? ?? ??" --json
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import json
import sys
from dataclasses import dataclass
from typing import Iterator, Sequence

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

PROCESS_ALL_ACCESS = 0x001F0FFF
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_VM_OPERATION = 0x0008
PROCESS_QUERY_INFORMATION = 0x0400

TH32CS_SNAPPROCESS = 0x00000002
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010

MEM_COMMIT = 0x1000
PAGE_NOACCESS = 0x0001
PAGE_GUARD = 0x0100
READABLE_PROTECTIONS = (
    0x0002  # PAGE_READONLY
    | 0x0004  # PAGE_READWRITE
    | 0x0008  # PAGE_WRITECOPY
    | 0x0020  # PAGE_EXECUTE_READ
    | 0x0040  # PAGE_EXECUTE_READWRITE
    | 0x0080  # PAGE_EXECUTE_WRITECOPY
)
ERROR_BAD_LENGTH = 24
ERROR_NO_MORE_FILES = 18
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

CHUNK_SIZE = 1 << 20

MAX_PATH = 260


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wt.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
    ]


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD),
        ("th32ModuleID", wt.DWORD),
        ("th32ProcessID", wt.DWORD),
        ("GlblcntUsage", wt.DWORD),
        ("ProccntUsage", wt.DWORD),
        ("modBaseAddr", ctypes.c_void_p),
        ("modBaseSize", wt.DWORD),
        ("hModule", ctypes.c_void_p),
        ("szModule", ctypes.c_wchar * 256),
        ("szExePath", ctypes.c_wchar * MAX_PATH),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD),
        ("cntUsage", wt.DWORD),
        ("th32ProcessID", wt.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wt.DWORD),
        ("cntThreads", wt.DWORD),
        ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wt.DWORD),
        ("szExeFile", ctypes.c_wchar * MAX_PATH),
    ]


kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenProcess.restype = ctypes.c_void_p
kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
kernel32.CloseHandle.restype = wt.BOOL
kernel32.ReadProcessMemory.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
kernel32.ReadProcessMemory.restype = wt.BOOL
kernel32.VirtualQueryEx.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.POINTER(MEMORY_BASIC_INFORMATION),
    ctypes.c_size_t,
]
kernel32.VirtualQueryEx.restype = ctypes.c_size_t
kernel32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
kernel32.Module32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(MODULEENTRY32W)]
kernel32.Module32FirstW.restype = wt.BOOL
kernel32.Module32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(MODULEENTRY32W)]
kernel32.Module32NextW.restype = wt.BOOL
kernel32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32FirstW.restype = wt.BOOL
kernel32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.restype = wt.BOOL


class ScanError(RuntimeError):
    """Any failure that should end the run with a non-zero exit code."""


@dataclass
class Module:
    name: str
    path: str
    base: int
    size: int

    @property
    def end(self) -> int:
        return self.base + self.size


def find_pids(image_name: str) -> list[int]:
    wanted = image_name.strip().lower()
    if not wanted.endswith(".exe"):
        wanted += ".exe"

    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot == INVALID_HANDLE_VALUE or snapshot is None:
        raise ScanError("CreateToolhelp32Snapshot(processes) failed")

    pids: list[int] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
            while True:
                if entry.szExeFile.lower() == wanted:
                    pids.append(int(entry.th32ProcessID))
                if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snapshot)

    return pids


def open_process(pid: int) -> int:
    handle = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not handle:
        handle = kernel32.OpenProcess(
            PROCESS_VM_READ
            | PROCESS_VM_WRITE
            | PROCESS_VM_OPERATION
            | PROCESS_QUERY_INFORMATION,
            False,
            pid,
        )
    if not handle:
        raise ScanError(
            f"OpenProcess failed for pid {pid} (Win32 error {ctypes.get_last_error()}); "
            "run elevated for processes you do not own"
        )
    return handle


def list_modules(pid: int) -> list[Module]:
    snapshot = None
    for _ in range(8):
        snapshot = kernel32.CreateToolhelp32Snapshot(
            TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid
        )
        if snapshot != INVALID_HANDLE_VALUE and snapshot is not None:
            break
        if ctypes.get_last_error() != ERROR_BAD_LENGTH:
            break
        ctypes.windll.kernel32.Sleep(15)

    if snapshot == INVALID_HANDLE_VALUE or snapshot is None:
        raise ScanError(
            f"CreateToolhelp32Snapshot(modules) failed for pid {pid} "
            f"(Win32 error {ctypes.get_last_error()})"
        )

    modules: list[Module] = []
    try:
        entry = MODULEENTRY32W()
        entry.dwSize = ctypes.sizeof(MODULEENTRY32W)
        if kernel32.Module32FirstW(snapshot, ctypes.byref(entry)):
            while True:
                modules.append(
                    Module(
                        name=entry.szModule,
                        path=entry.szExePath,
                        base=int(entry.modBaseAddr or 0),
                        size=int(entry.modBaseSize),
                    )
                )
                if not kernel32.Module32NextW(snapshot, ctypes.byref(entry)):
                    break
        elif ctypes.get_last_error() != ERROR_NO_MORE_FILES:
            raise ScanError(
                f"Module32FirstW failed (Win32 error {ctypes.get_last_error()})"
            )
    finally:
        kernel32.CloseHandle(snapshot)

    return modules


def pick_module(modules: Sequence[Module], name: str) -> Module:
    wanted = name.lower()
    stem = wanted[:-4] if wanted.endswith(".exe") else wanted
    for module in modules:
        if module.name.lower() == wanted:
            return module
    for module in modules:
        if module.name.lower().rsplit(".", 1)[0] == stem:
            return module
    loaded = ", ".join(m.name for m in modules[:12])
    raise ScanError(f"module '{name}' is not loaded (loaded: {loaded} ...)")


def read_memory(handle: int, address: int, size: int) -> bytes | None:
    buffer = ctypes.create_string_buffer(size)
    received = ctypes.c_size_t(0)
    ok = kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(address), buffer, size, ctypes.byref(received)
    )
    if not ok or received.value != size:
        return None
    return buffer.raw


def iter_regions(
    handle: int, start: int, size: int
) -> Iterator[MEMORY_BASIC_INFORMATION]:
    mbi = MEMORY_BASIC_INFORMATION()
    cursor = start
    end = start + size
    while cursor < end:
        written = kernel32.VirtualQueryEx(
            handle, ctypes.c_void_p(cursor), ctypes.byref(mbi), ctypes.sizeof(mbi)
        )
        if written != ctypes.sizeof(mbi):
            break
        region_base = int(mbi.BaseAddress or 0)
        region_end = region_base + int(mbi.RegionSize)
        if region_end <= cursor:
            break
        yield mbi
        cursor = region_end


def region_is_readable(mbi: MEMORY_BASIC_INFORMATION) -> bool:
    if mbi.State != MEM_COMMIT:
        return False
    if mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS):
        return False
    return bool(mbi.Protect & READABLE_PROTECTIONS)


def hex_value(char: str) -> int:
    try:
        return int(char, 16)
    except ValueError as error:
        raise ScanError(f"invalid hex digit '{char}' in signature") from error


def parse_signature(signature: str) -> tuple[bytes, bytes]:
    raw_tokens = [token for token in signature.replace(",", " ").split() if token]
    tokens: list[str] = []
    for token in raw_tokens:
        if token.lower().startswith("0x"):
            token = token[2:]
        if (
            len(token) > 2
            and len(token) % 2 == 0
            and all(c in "0123456789abcdefABCDEF?*" for c in token)
        ):
            tokens.extend(token[i : i + 2] for i in range(0, len(token), 2))
        else:
            tokens.append(token)

    pattern = bytearray()
    mask = bytearray()
    for token in tokens:
        if token in ("?", "??", "**"):
            pattern.append(0)
            mask.append(0)
            continue
        if len(token) == 1:
            if token == "?":
                pattern.append(0)
                mask.append(0)
                continue
            pattern.append(hex_value(token))
            mask.append(0xFF)
            continue
        if len(token) != 2:
            raise ScanError(f"invalid signature token '{token}'")
        value = 0
        bits = 0
        if token[0] != "?":
            value |= hex_value(token[0]) << 4
            bits |= 0xF0
        if token[1] != "?":
            value |= hex_value(token[1])
            bits |= 0x0F
        pattern.append(value)
        mask.append(bits)

    if not pattern:
        raise ScanError(f"signature '{signature}' contains no bytes")
    return bytes(pattern), bytes(mask)


def scan(
    handle: int,
    start: int,
    size: int,
    pattern: bytes,
    mask: bytes,
    limit: int = 0,
) -> list[int]:
    hits: list[int] = []
    length = len(pattern)
    overlap = length - 1
    end = start + size

    for mbi in iter_regions(handle, start, size):
        if not region_is_readable(mbi):
            continue
        cursor = max(int(mbi.BaseAddress or 0), start)
        region_end = min(int(mbi.BaseAddress or 0) + int(mbi.RegionSize), end)

        while cursor < region_end:
            want = min(CHUNK_SIZE + overlap, region_end - cursor)
            if want < length:
                break
            chunk = read_memory(handle, cursor, want)
            if chunk is None:
                cursor += 0x1000
                continue

            for offset in range(0, want - length + 1):
                for index in range(length):
                    if (chunk[offset + index] & mask[index]) != pattern[index]:
                        break
                else:
                    hits.append(cursor + offset)
                    if limit and len(hits) >= limit:
                        return hits

            if want < CHUNK_SIZE + overlap:
                break
            cursor += want - overlap

    return hits


def format_hit(
    address: int, module: Module | None, as_json: bool
) -> str | dict[str, object]:
    if as_json:
        payload: dict[str, object] = {
            "address": address,
            "address_hex": f"0x{address:X}",
        }
        if module is not None:
            payload["rva"] = address - module.base
        return payload
    if module is None:
        return f"0x{address:016X}"
    return f"0x{address:016X}  {module.name}+0x{address - module.base:X}"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan a live Windows process for an IDA-style byte signature.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Examples:", 1)[1] if "Examples:" in __doc__ else "",
    )
    parser.add_argument("process", nargs="?", help="process image name, e.g. game.exe")
    parser.add_argument(
        "module", nargs="?", help="module to scan, e.g. game.exe or client.dll"
    )
    parser.add_argument(
        "signature", nargs="?", help='byte signature, e.g. "48 8B ?? ?? 89"'
    )
    parser.add_argument("--pid", type=int, help="explicit PID (skips name lookup)")
    parser.add_argument(
        "--module", dest="module_opt", help="module name (alternative to positional)"
    )
    parser.add_argument(
        "--signature",
        dest="signature_opt",
        help="signature (alternative to positional)",
    )
    parser.add_argument(
        "--address",
        type=lambda value: int(value, 0),
        help="scan from this absolute address instead of a module base",
    )
    parser.add_argument(
        "--size",
        type=lambda value: int(value, 0),
        help="scan length (default: module size)",
    )
    parser.add_argument(
        "--limit", type=int, default=0, help="stop after N hits (0 = all)"
    )
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    parser.add_argument(
        "--all", action="store_true", help="scan every matching process"
    )
    args = parser.parse_args(argv)

    signature = args.signature_opt or args.signature
    module_name = args.module_opt or args.module
    process_name = args.process
    if not signature:
        parser.error("a signature is required (positional or --signature)")
    if not module_name and args.address is None:
        parser.error("a module is required unless --address is given")

    try:
        pattern, mask = parse_signature(signature)
    except ScanError as error:
        print(f"[-] {error}", file=sys.stderr)
        return 2

    if ctypes.sizeof(ctypes.c_void_p) != 8:
        print(
            "[-] this is a 32-bit Python build; 64-bit targets need 64-bit Python",
            file=sys.stderr,
        )
        return 2

    if args.pid:
        pids = [args.pid]
    else:
        if not process_name:
            parser.error("a process name or --pid is required")
        try:
            pids = find_pids(process_name)
        except ScanError as error:
            print(f"[-] {error}", file=sys.stderr)
            return 2
        if not pids:
            print(f"[-] process '{process_name}' is not running", file=sys.stderr)
            return 2
        if not args.all:
            pids = pids[:1]

    exit_code = 1
    report: list[dict[str, object]] = []

    for pid in pids:
        handle = 0
        try:
            handle = open_process(pid)
            modules = list_modules(pid)

            if args.address is not None:
                scan_base = args.address
                scan_size = args.size
                if scan_size is None:
                    if not module_name:
                        raise ScanError(
                            "--size is required with --address and no module"
                        )
                    scan_size = pick_module(modules, module_name).size
                module = pick_module(modules, module_name) if module_name else None
            else:
                module = pick_module(modules, module_name)
                scan_base = module.base
                scan_size = args.size if args.size is not None else module.size

            hits = (
                scan(handle, scan_base, scan_size, pattern, mask, args.limit)
                if scan_size > 0
                else []
            )
        except ScanError as error:
            print(f"[-] pid {pid}: {error}", file=sys.stderr)
            continue
        finally:
            if handle:
                kernel32.CloseHandle(handle)

        if hits:
            exit_code = 0

        if args.json:
            report.append(
                {
                    "pid": pid,
                    "module": module.name if module else None,
                    "module_path": module.path if module else None,
                    "base": module.base if module else None,
                    "size": module.size if module else None,
                    "scan_base": scan_base,
                    "scan_size": scan_size,
                    "signature": signature,
                    "hits": [format_hit(hit, module, True) for hit in hits],
                }
            )
        else:
            scope = (
                f"module {module.name} base 0x{module.base:X}"
                if module
                else f"range 0x{scan_base:X}"
            )
            print(f"[+] pid {pid} {scope} size 0x{scan_size:X}: {len(hits)} hit(s)")
            for hit in hits:
                print("    " + format_hit(hit, module, False))

    if args.json:
        print(json.dumps(report, indent=2))

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
