#!/usr/bin/env python3
"""mem.py - portable process-memory helper for Linux and macOS.

This is the POSIX replacement for the Windows-only mem.ps1. It exposes the same
capabilities (process discovery, module enumeration, region walks, typed reads
and writes, pointer chains and IDA-style signature scans) through a small Python
API and a CLI.

Backends
--------
Linux
    Process list: /proc/<pid>/comm and /proc/<pid>/exe.
    Modules:      /proc/<pid>/maps, aggregated by backing file.
    Memory:       process_vm_readv/process_vm_writev with a pread/pwrite fallback
                  on /proc/<pid>/mem.

macOS
    Process list: libproc proc_listpids / proc_pidpath / proc_name.
    Modules:      mach_vm_region walk, named with proc_regionfilename.
    Memory:       task_for_pid plus mach_vm_read_overwrite / mach_vm_write.

Privileges
----------
Linux: reading another user's process needs CAP_SYS_PTRACE or the same UID with
a permissive Yama ptrace_scope. Writing always needs an attach-capable handle.

macOS: task_for_pid needs root or a signed helper with the
com.apple.security.cs.debugger entitlement. SIP protects Apple platform
binaries. Run the tool with sudo for same-user targets you own.

Examples
--------
    python3 tools/mem/mem.py ps example-game
    python3 tools/mem/mem.py modules 1234
    python3 tools/mem/mem.py read 1234 0x7f0000000000 --type i32
    python3 tools/mem/mem.py scan 1234 --module game --signature "48 8B 05 ?? ?? ?? ??"
    python3 tools/mem/mem.py chain 1234 --base 0x7f0000000000 --offsets 0x10,0x20
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import json
import os
import re
import struct
import sys
from dataclasses import dataclass, field
from typing import Iterator, Optional, Sequence

IS_LINUX = sys.platform.startswith("linux")
IS_MACOS = sys.platform == "darwin"

CHUNK_SIZE = 1 << 20  # 1 MiB per read during a scan
MAX_READ = 1 << 26  # 64 MiB per single read


class MemError(RuntimeError):
    """A failure that should abort the current operation."""


# --------------------------------------------------------------------------- models


@dataclass
class Module:
    name: str
    path: str
    base: int
    size: int

    @property
    def end(self) -> int:
        return self.base + self.size


@dataclass
class Region:
    base: int
    size: int
    readable: bool = False
    writable: bool = False
    executable: bool = False
    path: str = ""

    @property
    def end(self) -> int:
        return self.base + self.size


# ------------------------------------------------------------------------- signature


def hex_value(char: str) -> int:
    try:
        return int(char, 16)
    except ValueError as error:
        raise MemError("invalid hex digit %r in signature" % char) from error


def parse_signature(signature: str) -> tuple[bytes, bytes]:
    """Parse an IDA-style signature into (pattern, mask).

    Accepts "48 8B ?? ?? 89", "488B??89", "E8 ? ? ? ?" and "4?" nibble
    wildcards. The returned mask has 0xFF for a fixed byte, 0xF0/0x0F for a
    half-byte wildcard and 0x00 for a full wildcard.
    """
    raw = [token for token in signature.replace(",", " ").split() if token]
    tokens: list[str] = []
    for token in raw:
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
            raise MemError("invalid signature token %r" % token)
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
        raise MemError("signature contains no bytes")
    return bytes(pattern), bytes(mask)


# ----------------------------------------------------------------------- linux libc

if IS_LINUX:
    class _Iovec(ctypes.Structure):
        _fields_ = [
            ("iov_base", ctypes.c_void_p),
            ("iov_len", ctypes.c_size_t),
        ]

    try:
        _libc = ctypes.CDLL(None, use_errno=True)
        _libc.process_vm_readv.argtypes = [
            ctypes.c_int,
            ctypes.POINTER(_Iovec),
            ctypes.c_ulong,
            ctypes.POINTER(_Iovec),
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        _libc.process_vm_readv.restype = ctypes.c_ssize_t
        _libc.process_vm_writev.argtypes = [
            ctypes.c_int,
            ctypes.POINTER(_Iovec),
            ctypes.c_ulong,
            ctypes.POINTER(_Iovec),
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        _libc.process_vm_writev.restype = ctypes.c_ssize_t
        HAVE_PROCESS_VM = True
    except (AttributeError, OSError):
        _libc = None
        HAVE_PROCESS_VM = False
else:
    _libc = None
    HAVE_PROCESS_VM = False


# ------------------------------------------------------------------------- macOS

if IS_MACOS:
    _libproc = ctypes.CDLL(ctypes.util.find_library("proc") or "/usr/lib/libproc.dylib")
    _libsystem = ctypes.CDLL("/usr/lib/libSystem.B.dylib")

    _libproc.proc_listpids.argtypes = [
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    _libproc.proc_listpids.restype = ctypes.c_int
    _libproc.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
    _libproc.proc_pidpath.restype = ctypes.c_int
    _libproc.proc_name.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
    _libproc.proc_name.restype = ctypes.c_int
    _libproc.proc_regionfilename.argtypes = [
        ctypes.c_int,
        ctypes.c_uint64,
        ctypes.c_char_p,
        ctypes.c_uint32,
    ]
    _libproc.proc_regionfilename.restype = ctypes.c_int

    try:
        _mach_task_self = _libsystem.mach_task_self
        _mach_task_self.restype = ctypes.c_uint
    except AttributeError:
        _mach_task_self = None

    _libsystem.task_for_pid.argtypes = [
        ctypes.c_uint,
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_uint),
    ]
    _libsystem.task_for_pid.restype = ctypes.c_int

    _libsystem.mach_vm_read_overwrite.argtypes = [
        ctypes.c_uint,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint64),
    ]
    _libsystem.mach_vm_read_overwrite.restype = ctypes.c_int

    _libsystem.mach_vm_write.argtypes = [
        ctypes.c_uint,
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_uint,
    ]
    _libsystem.mach_vm_write.restype = ctypes.c_int

    _libsystem.mach_vm_region.argtypes = [
        ctypes.c_uint,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint),
        ctypes.POINTER(ctypes.c_uint),
    ]
    _libsystem.mach_vm_region.restype = ctypes.c_int

    KERN_SUCCESS = 0
    VM_REGION_BASIC_INFO_64 = 9
    VM_PROT_READ = 0x01
    VM_PROT_WRITE = 0x02
    VM_PROT_EXECUTE = 0x04
    PROC_ALL_PIDS = 1

    class _VmRegionBasicInfo64(ctypes.Structure):
        _fields_ = [
            ("protection", ctypes.c_int),
            ("max_protection", ctypes.c_int),
            ("inheritance", ctypes.c_uint),
            ("shared", ctypes.c_int),
            ("reserved", ctypes.c_int),
            ("offset", ctypes.c_uint64),
            ("behavior", ctypes.c_int),
            ("user_wired_count", ctypes.c_ushort),
        ]


def _mach_task_self_port() -> int:
    if _mach_task_self is not None:
        return int(_mach_task_self())
    return int(ctypes.c_uint.in_dll(_libsystem, "mach_task_self_").value)


# ------------------------------------------------------------------------ discovery


def _strip_exe(name: str) -> str:
    return name[:-4] if name.lower().endswith(".exe") else name


def find_pids(image_name: str) -> list[int]:
    """Return every PID whose executable or command name matches image_name.

    The comparison ignores a trailing ".exe" and is case-insensitive.
    """
    wanted = image_name.strip()
    if not wanted:
        raise MemError("empty process name")

    pids: list[int] = []
    if IS_LINUX:
        want_base = _strip_exe(os.path.basename(wanted)).lower()
        want_full = _strip_exe(wanted).lower()
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            names: set[str] = set()
            try:
                with open("/proc/%d/comm" % pid, "r", encoding="utf-8", errors="replace") as fh:
                    names.add(fh.read().strip())
            except OSError:
                pass
            try:
                exe = os.readlink("/proc/%d/exe" % pid)
                names.add(os.path.basename(exe))
            except OSError:
                pass
            if any(
                _strip_exe(name).lower() in (want_base, want_full) for name in names if name
            ):
                pids.append(pid)
        return pids

    if IS_MACOS:
        count = _libproc.proc_listpids(PROC_ALL_PIDS, 0, None, 0)
        if count <= 0:
            return []
        capacity = count // ctypes.sizeof(ctypes.c_int) + 64
        buffer = (ctypes.c_int * capacity)()
        written = _libproc.proc_listpids(
            PROC_ALL_PIDS, 0, ctypes.byref(buffer), ctypes.sizeof(buffer)
        )
        if written <= 0:
            return []
        total = written // ctypes.sizeof(ctypes.c_int)
        wanted_key = _strip_exe(os.path.basename(wanted)).lower()
        for index in range(total):
            pid = int(buffer[index])
            if pid <= 0:
                continue
            names = set()
            path_buf = ctypes.create_string_buffer(4096)
            if _libproc.proc_pidpath(pid, path_buf, len(path_buf)) > 0:
                names.add(os.path.basename(path_buf.value.decode("utf-8", "replace")))
            name_buf = ctypes.create_string_buffer(256)
            if _libproc.proc_name(pid, name_buf, len(name_buf)) > 0:
                names.add(name_buf.value.decode("utf-8", "replace"))
            if any(_strip_exe(name).lower() == wanted_key for name in names):
                pids.append(pid)
        return pids

    raise MemError("unsupported platform: %s" % sys.platform)


# --------------------------------------------------------------------------- process


class Process:
    """An open handle to a target process. Use as a context manager."""

    def __init__(self, pid: int):
        if pid <= 0:
            raise MemError("invalid pid %r" % pid)
        self.pid = int(pid)
        self._fd = -1
        self._task = 0

        if IS_LINUX:
            path = "/proc/%d/mem" % self.pid
            try:
                self._fd = os.open(path, os.O_RDWR)
            except OSError:
                try:
                    self._fd = os.open(path, os.O_RDONLY)
                except OSError as error:
                    raise MemError(
                        "cannot open %s: %s (same UID or CAP_SYS_PTRACE required; "
                        "check /proc/sys/kernel/yama/ptrace_scope)" % (path, error)
                    ) from error
        elif IS_MACOS:
            task = ctypes.c_uint(0)
            kr = _libsystem.task_for_pid(_mach_task_self_port(), self.pid, ctypes.byref(task))
            if kr != KERN_SUCCESS:
                raise MemError(
                    "task_for_pid(%d) failed (kern_return 0x%x); run with sudo or use a "
                    "signed debugger-entitled helper. SIP blocks some platform binaries."
                    % (self.pid, kr & 0xFFFFFFFF)
                )
            self._task = int(task.value)
        else:
            raise MemError("unsupported platform: %s" % sys.platform)

    # -- lifecycle --------------------------------------------------------

    def close(self) -> None:
        if self._fd >= 0:
            try:
                os.close(self._fd)
            finally:
                self._fd = -1
        if self._task:
            try:
                _libsystem.mach_port_deallocate(_mach_task_self_port(), self._task)
            except Exception:
                pass
            self._task = 0

    def __enter__(self) -> "Process":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    # -- raw memory -------------------------------------------------------

    def _linux_read_once(self, address: int, size: int) -> bytes:
        if HAVE_PROCESS_VM:
            buffer = ctypes.create_string_buffer(size)
            local = _Iovec(ctypes.cast(buffer, ctypes.c_void_p), size)
            remote = _Iovec(ctypes.c_void_p(address), size)
            result = _libc.process_vm_readv(
                self.pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0
            )
            if result > 0:
                return buffer.raw[:result]
            errno = ctypes.get_errno()
            if errno not in (38, 1, 3):  # ENOSYS, EPERM, ESRCH -> try pread
                raise MemError(
                    "process_vm_readv at 0x%X failed (errno %d)" % (address, errno)
                )
        if self._fd < 0:
            raise MemError("no readable handle for pid %d" % self.pid)
        return os.pread(self._fd, size, address)

    def _linux_write_once(self, address: int, data: bytes) -> int:
        if HAVE_PROCESS_VM:
            buffer = ctypes.create_string_buffer(data, len(data))
            local = _Iovec(ctypes.cast(buffer, ctypes.c_void_p), len(data))
            remote = _Iovec(ctypes.c_void_p(address), len(data))
            result = _libc.process_vm_writev(
                self.pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0
            )
            if result >= 0:
                return int(result)
            errno = ctypes.get_errno()
            if errno not in (38, 1, 3):
                raise MemError(
                    "process_vm_writev at 0x%X failed (errno %d)" % (address, errno)
                )
        if self._fd < 0:
            raise MemError("no writable handle for pid %d" % self.pid)
        return os.pwrite(self._fd, data, address)

    def read_into(self, address: int, size: int) -> Optional[bytes]:
        """Read up to size bytes; None when nothing could be read."""
        if size <= 0:
            return b""
        if IS_LINUX:
            try:
                return self._linux_read_once(address, size)
            except (OSError, MemError):
                return None
        if IS_MACOS:
            out = ctypes.create_string_buffer(size)
            out_size = ctypes.c_uint64(0)
            kr = _libsystem.mach_vm_read_overwrite(
                self._task,
                address,
                size,
                ctypes.cast(out, ctypes.c_void_p),
                ctypes.byref(out_size),
            )
            if kr != KERN_SUCCESS:
                return None
            return out.raw[: out_size.value]
        return None

    def read(self, address: int, size: int) -> bytes:
        """Read exactly size bytes or raise MemError (short reads are errors)."""
        if size <= 0 or size > MAX_READ:
            raise MemError("size must be between 1 and %d bytes" % MAX_READ)
        if address <= 0:
            raise MemError("invalid address 0x%X" % address)
        chunks = bytearray()
        cursor = address
        remaining = size
        while remaining > 0:
            got = self.read_into(cursor, remaining)
            if not got:
                raise MemError(
                    "read failed at 0x%X (%d of %d bytes read)"
                    % (cursor, size - remaining, size)
                )
            chunks.extend(got)
            cursor += len(got)
            remaining -= len(got)
        return bytes(chunks)

    def write(self, address: int, data: bytes) -> int:
        if not data:
            raise MemError("nothing to write")
        if address <= 0:
            raise MemError("invalid address 0x%X" % address)
        if IS_LINUX:
            written = 0
            while written < len(data):
                chunk = data[written:]
                count = self._linux_write_once(address + written, chunk)
                if count <= 0:
                    raise MemError(
                        "write failed at 0x%X (%d of %d bytes written)"
                        % (address + written, written, len(data))
                    )
                written += count
            return written
        if IS_MACOS:
            buffer = ctypes.create_string_buffer(data, len(data))
            kr = _libsystem.mach_vm_write(
                self._task, address, ctypes.cast(buffer, ctypes.c_void_p), len(data)
            )
            if kr != KERN_SUCCESS:
                raise MemError("mach_vm_write at 0x%X failed (kern_return 0x%X)" % (address, kr))
            return len(data)
        raise MemError("unsupported platform")

    # -- regions / modules ------------------------------------------------

    def _linux_maps(self) -> Iterator[Region]:
        with open("/proc/%d/maps" % self.pid, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split(maxsplit=5)
                if len(parts) < 5:
                    continue
                rng, perms, _offset, _dev, _inode = parts[:5]
                path = parts[5].strip() if len(parts) > 5 else ""
                if path.endswith(" (deleted)"):
                    path = path[: -len(" (deleted)")]
                try:
                    start_text, end_text = rng.split("-", 1)
                    start = int(start_text, 16)
                    end = int(end_text, 16)
                except ValueError:
                    continue
                yield Region(
                    base=start,
                    size=max(0, end - start),
                    readable="r" in perms,
                    writable="w" in perms,
                    executable="x" in perms,
                    path=path,
                )

    def _macos_regions(self) -> Iterator[Region]:
        address = ctypes.c_uint64(0)
        info = _VmRegionBasicInfo64()
        while True:
            size = ctypes.c_uint64(0)
            count = ctypes.c_uint(ctypes.sizeof(info) // ctypes.sizeof(ctypes.c_int))
            object_name = ctypes.c_uint(0)
            kr = _libsystem.mach_vm_region(
                self._task,
                ctypes.byref(address),
                ctypes.byref(size),
                VM_REGION_BASIC_INFO_64,
                ctypes.byref(info),
                ctypes.byref(count),
                ctypes.byref(object_name),
            )
            if kr != KERN_SUCCESS or size.value == 0:
                break
            path_buf = ctypes.create_string_buffer(4096)
            path = ""
            if _libproc.proc_regionfilename(
                self.pid, int(address.value), path_buf, len(path_buf)
            ) > 0:
                path = path_buf.value.decode("utf-8", "replace")
            yield Region(
                base=int(address.value),
                size=int(size.value),
                readable=bool(info.protection & VM_PROT_READ),
                writable=bool(info.protection & VM_PROT_WRITE),
                executable=bool(info.protection & VM_PROT_EXECUTE),
                path=path,
            )
            address.value += size.value

    def regions(self, start: int = 0, size: Optional[int] = None) -> list[Region]:
        source = self._linux_maps() if IS_LINUX else self._macos_regions()
        end = None if size is None else start + size
        out: list[Region] = []
        for region in source:
            if end is not None and (region.end <= start or region.base >= end):
                continue
            out.append(region)
        return out

    def modules(self) -> list[Module]:
        paths: dict[str, list[Region]] = {}
        for region in self.regions():
            if not region.path or region.path.startswith("["):
                continue
            paths.setdefault(region.path, []).append(region)

        modules: list[Module] = []
        for path, regions in paths.items():
            base = min(r.base for r in regions)
            end = max(r.end for r in regions)
            modules.append(
                Module(
                    name=os.path.basename(path),
                    path=path,
                    base=base,
                    size=end - base,
                )
            )
        modules.sort(key=lambda m: m.base)
        return modules

    def module(self, name: str) -> Module:
        wanted = name.lower()
        stem = _strip_exe(wanted)
        candidates = self.modules()
        for module in candidates:
            if module.name.lower() == wanted:
                return module
        for module in candidates:
            if _strip_exe(module.name.lower()) == stem:
                return module
        loaded = ", ".join(m.name for m in candidates[:12])
        raise MemError("module %r is not loaded (loaded: %s%s)" % (name, loaded, " ..." if len(candidates) > 12 else ""))

    # -- typed access -----------------------------------------------------

    def read_value(self, address: int, kind: str):
        fmt = {
            "u8": "<B",
            "i8": "<b",
            "u16": "<H",
            "i16": "<h",
            "u32": "<I",
            "i32": "<i",
            "u64": "<Q",
            "i64": "<q",
            "f32": "<f",
            "f64": "<d",
            "ptr": "<Q",
        }.get(kind)
        if fmt is None:
            raise MemError("unknown type %r" % kind)
        data = self.read(address, struct.calcsize(fmt))
        return struct.unpack(fmt, data)[0]

    def write_value(self, address: int, kind: str, value) -> int:
        fmt = {
            "u8": "<B",
            "i8": "<b",
            "u16": "<H",
            "i16": "<h",
            "u32": "<I",
            "i32": "<i",
            "u64": "<Q",
            "i64": "<q",
            "f32": "<f",
            "f64": "<d",
            "ptr": "<Q",
        }.get(kind)
        if fmt is None:
            raise MemError("unknown type %r" % kind)
        return self.write(address, struct.pack(fmt, value))

    def read_string(self, address: int, max_length: int = 256, encoding: str = "utf-8") -> str:
        data = self.read(address, max_length)
        if encoding in ("utf-16", "utf-16-le"):
            end = len(data)
            for i in range(0, len(data) - 1, 2):
                if data[i] == 0 and data[i + 1] == 0:
                    end = i
                    break
            return data[:end].decode("utf-16-le", "replace")
        nul = data.find(b"\x00")
        if nul >= 0:
            data = data[:nul]
        return data.decode(encoding, "replace")

    def read_pointer(self, address: int, pointer_size: int = 8) -> int:
        if pointer_size == 4:
            return self.read_value(address, "u32")
        return self.read_value(address, "u64")

    def resolve_chain(self, base: int, offsets: Sequence[int], pointer_size: int = 8) -> int:
        address = base
        for offset in offsets:
            pointer = self.read_pointer(address, pointer_size)
            if pointer == 0:
                return 0
            address = pointer + offset
        return address

    # -- scan -------------------------------------------------------------

    def scan(
        self,
        start: int,
        size: int,
        pattern: bytes,
        mask: bytes,
        limit: int = 0,
    ) -> list[int]:
        if not pattern or len(pattern) != len(mask):
            raise MemError("pattern and mask must be non-empty and equal length")
        hits: list[int] = []
        length = len(pattern)
        overlap = length - 1
        requested_end = start + size

        for region in self.regions(start, size):
            if not region.readable:
                continue
            cursor = max(region.base, start)
            region_end = min(region.end, requested_end)
            while cursor < region_end:
                want = min(CHUNK_SIZE + overlap, region_end - cursor)
                if want < length:
                    break
                chunk = self.read_into(cursor, want)
                if chunk is None:
                    cursor += 0x1000
                    continue
                for index in range(0, len(chunk) - length + 1):
                    if all((chunk[index + j] & mask[j]) == pattern[j] for j in range(length)):
                        hits.append(cursor + index)
                        if limit and len(hits) >= limit:
                            return hits
                if len(chunk) < CHUNK_SIZE + overlap:
                    break
                cursor += len(chunk) - overlap
        return hits


def open_process(pid: int) -> Process:
    return Process(pid)


# ----------------------------------------------------------------------------- CLI


def parse_address(text: str) -> int:
    value = text.strip()
    if not value:
        raise argparse.ArgumentTypeError("empty address")
    try:
        if value.lower().startswith("0x"):
            return int(value, 16)
        if value.endswith(("h", "H")):
            return int(value[:-1], 16)
        if value.isdigit():
            return int(value, 10)
        if re.fullmatch(r"[0-9a-fA-F]+", value) and any(c in "abcdefABCDEF" for c in value):
            return int(value, 16)
        return int(value, 0)
    except ValueError as error:
        raise argparse.ArgumentTypeError("invalid address %r" % text) from error


def parse_offsets(text: str) -> list[int]:
    return [parse_address(part) for part in text.replace(";", ",").split(",") if part.strip()]


def format_module(module: Module) -> str:
    return "%s base=0x%X size=0x%X path=%s" % (
        module.name,
        module.base,
        module.size,
        module.path,
    )


def cmd_ps(args) -> int:
    pids = find_pids(args.name)
    if not pids:
        raise MemError("process %r is not running" % args.name)
    for pid in pids:
        print(pid)
    return 0


def cmd_modules(args) -> int:
    with Process(args.pid) as proc:
        modules = proc.modules()
        if args.name:
            modules = [m for m in modules if args.name.lower() in m.name.lower()]
        if args.json:
            print(json.dumps([m.__dict__ for m in modules], indent=2))
        else:
            for module in modules:
                print(format_module(module))
    return 0


def cmd_regions(args) -> int:
    with Process(args.pid) as proc:
        regions = proc.regions(args.start, args.size)
        if args.json:
            print(json.dumps([r.__dict__ for r in regions], indent=2))
        else:
            for region in regions:
                perms = "".join(
                    (
                        "r" if region.readable else "-",
                        "w" if region.writable else "-",
                        "x" if region.executable else "-",
                    )
                )
                print(
                    "0x%016X 0x%08X %s %s"
                    % (region.base, region.size, perms, region.path or "[anonymous]")
                )
    return 0


def cmd_read(args) -> int:
    with Process(args.pid) as proc:
        if args.type == "str":
            value = proc.read_string(args.address, args.size, args.encoding)
        elif args.type == "bytes":
            value = proc.read(args.address, args.size).hex()
        else:
            value = proc.read_value(args.address, args.type)
        if args.json:
            print(json.dumps({"pid": args.pid, "address": args.address, "type": args.type, "value": value}, indent=2))
        else:
            print(value)
    return 0


def cmd_write(args) -> int:
    with Process(args.pid) as proc:
        if args.type == "bytes":
            data = bytes.fromhex(args.value)
        elif args.type == "str":
            data = args.value.encode(args.encoding) + b"\x00"
        else:
            data = bytes.fromhex(args.value) if args.hex else None
            if data is None:
                number = int(args.value, 0)
                count = proc.write_value(args.address, args.type, number)
                print("wrote %d byte(s)" % count)
                return 0
        print("wrote %d byte(s)" % proc.write(args.address, data))
    return 0


def cmd_scan(args) -> int:
    pattern, mask = parse_signature(args.signature)
    with Process(args.pid) as proc:
        if args.address is not None:
            if args.size is None:
                if not args.module:
                    raise MemError("--size is required with --address and no module")
                args.size = proc.module(args.module).size
            start, size = args.address, args.size
            module = proc.module(args.module) if args.module else None
        else:
            if not args.module:
                raise MemError("--module (or --address) is required")
            module = proc.module(args.module)
            start = module.base
            size = args.size if args.size is not None else module.size

        hits = proc.scan(start, size, pattern, mask, args.limit)
        if args.json:
            payload = {
                "pid": args.pid,
                "module": module.name if module else None,
                "scan_base": start,
                "scan_size": size,
                "signature": args.signature,
                "hits": [
                    {
                        "address": hit,
                        "address_hex": "0x%X" % hit,
                        "rva": hit - module.base if module else None,
                    }
                    for hit in hits
                ],
            }
            print(json.dumps(payload, indent=2))
        else:
            label = "module %s" % module.name if module else "range 0x%X" % start
            print("[+] pid %d %s size 0x%X: %d hit(s)" % (args.pid, label, size, len(hits)))
            for hit in hits:
                if module:
                    print("    0x%016X  %s+0x%X" % (hit, module.name, hit - module.base))
                else:
                    print("    0x%016X" % hit)
        return 0 if hits else 1


def cmd_chain(args) -> int:
    with Process(args.pid) as proc:
        address = proc.resolve_chain(args.base, args.offsets, args.pointer_size)
        print("0x%X" % address)
    return 0 if address else 1


def cmd_info(args) -> int:
    with Process(args.pid) as proc:
        payload = {"pid": args.pid, "modules": len(proc.modules())}
        try:
            with open("/proc/%d/cmdline" % args.pid, "rb") as fh:
                payload["cmdline"] = fh.read().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        except OSError:
            pass
        print(json.dumps(payload, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Portable process-memory helper (Linux/macOS).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Examples", 1)[1] if "Examples" in __doc__ else "",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    ps = sub.add_parser("ps", help="find PIDs by image name")
    ps.add_argument("name")
    ps.set_defaults(func=cmd_ps)

    modules = sub.add_parser("modules", help="list loaded modules")
    modules.add_argument("pid", type=int)
    modules.add_argument("--name", help="substring filter")
    modules.add_argument("--json", action="store_true")
    modules.set_defaults(func=cmd_modules)

    regions = sub.add_parser("regions", help="list memory regions")
    regions.add_argument("pid", type=int)
    regions.add_argument("--start", type=parse_address, default=0)
    regions.add_argument("--size", type=lambda v: int(v, 0), default=None)
    regions.add_argument("--json", action="store_true")
    regions.set_defaults(func=cmd_regions)

    read = sub.add_parser("read", help="read a typed value")
    read.add_argument("pid", type=int)
    read.add_argument("address", type=parse_address)
    read.add_argument("--size", type=lambda v: int(v, 0), default=256)
    read.add_argument(
        "--type",
        default="i32",
        choices=["u8", "i8", "u16", "i16", "u32", "i32", "u64", "i64", "f32", "f64", "ptr", "str", "bytes"],
    )
    read.add_argument("--encoding", default="utf-8")
    read.add_argument("--json", action="store_true")
    read.set_defaults(func=cmd_read)

    write = sub.add_parser("write", help="write a typed value")
    write.add_argument("pid", type=int)
    write.add_argument("address", type=parse_address)
    write.add_argument("value")
    write.add_argument(
        "--type",
        default="i32",
        choices=["u8", "i8", "u16", "i16", "u32", "i32", "u64", "i64", "f32", "f64", "ptr", "str", "bytes"],
    )
    write.add_argument("--encoding", default="utf-8")
    write.add_argument("--hex", action="store_true", help="interpret value as a hex byte string")
    write.set_defaults(func=cmd_write)

    scan = sub.add_parser("scan", help="IDA-style signature scan")
    scan.add_argument("pid", type=int)
    scan.add_argument("--module")
    scan.add_argument("--signature", required=True)
    scan.add_argument("--address", type=parse_address, default=None)
    scan.add_argument("--size", type=lambda v: int(v, 0), default=None)
    scan.add_argument("--limit", type=int, default=0)
    scan.add_argument("--json", action="store_true")
    scan.set_defaults(func=cmd_scan)

    chain = sub.add_parser("chain", help="walk a pointer chain")
    chain.add_argument("pid", type=int)
    chain.add_argument("--base", required=True, type=parse_address)
    chain.add_argument("--offsets", required=True, type=parse_offsets)
    chain.add_argument("--pointer-size", type=int, choices=[4, 8], default=8)
    chain.set_defaults(func=cmd_chain)

    info = sub.add_parser("info", help="process summary")
    info.add_argument("pid", type=int)
    info.set_defaults(func=cmd_info)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except MemError as error:
        print("[-] %s" % error, file=sys.stderr)
        return 2
    except OSError as error:
        print("[-] %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
