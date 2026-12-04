#!/usr/bin/env python3
"""pattern-scan.py - IDA-style signature scanner for live Linux/macOS processes.

This is the portable replacement for the Windows ctypes scanner. It reuses the
backends in tools/mem/mem.py, so the two tools always agree on process, module
and region semantics.

Signature syntax matches tools/mem/mem.py:
    "48 8B ?? ?? 89"   full-byte wildcards
    "488B??89"         unspaced runs are accepted
    "4?"               half-byte (high nibble) wildcard
    "E8 ? ? ? ?"       IDA copy/paste form

Examples:
    python3 pattern-scan.py --process game --module game "48 89 5C 24 ?? 55"
    python3 pattern-scan.py --pid 1234 --module libclient.so --signature "E8 ? ? ? ?" --limit 5
    python3 pattern-scan.py --process game --module game "48 8B 05 ?? ?? ?? ??" --json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Optional, Sequence

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "mem"))

import mem  # noqa: E402  (path is set above)


def format_hit(address: int, module: Optional[mem.Module], as_json: bool):
    if as_json:
        payload = {
            "address": address,
            "address_hex": "0x%X" % address,
        }
        if module is not None:
            payload["rva"] = address - module.base
        return payload
    if module is None:
        return "0x%016X" % address
    return "0x%016X  %s+0x%X" % (address, module.name, address - module.base)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan a live Linux/macOS process for an IDA-style byte signature.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Examples:", 1)[1] if "Examples:" in __doc__ else "",
    )
    parser.add_argument("process", nargs="?", help="process image name, e.g. game")
    parser.add_argument("module", nargs="?", help="module to scan, e.g. game or libclient.so")
    parser.add_argument("signature", nargs="?", help='byte signature, e.g. "48 8B ?? ?? 89"')
    parser.add_argument("--pid", type=int, help="explicit PID (skips name lookup)")
    parser.add_argument("--module", dest="module_opt", help="module name (alternative to positional)")
    parser.add_argument("--signature", dest="signature_opt", help="signature (alternative to positional)")
    parser.add_argument("--process", dest="process_opt", help="process name (alternative to positional)")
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
    parser.add_argument("--limit", type=int, default=0, help="stop after N hits (0 = all)")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text")
    parser.add_argument("--all", action="store_true", help="scan every matching process")
    args = parser.parse_args(argv)

    signature = args.signature_opt or args.signature
    module_name = args.module_opt or args.module
    process_name = args.process_opt or args.process
    if not signature:
        parser.error("a signature is required (positional or --signature)")
    if not module_name and args.address is None:
        parser.error("a module is required unless --address is given")

    try:
        pattern, mask = mem.parse_signature(signature)
    except mem.MemError as error:
        print("[-] %s" % error, file=sys.stderr)
        return 2

    if args.pid:
        pids = [args.pid]
    else:
        if not process_name:
            parser.error("a process name or --pid is required")
        try:
            pids = mem.find_pids(process_name)
        except mem.MemError as error:
            print("[-] %s" % error, file=sys.stderr)
            return 2
        if not pids:
            print("[-] process %r is not running" % process_name, file=sys.stderr)
            return 2
        if not args.all:
            pids = pids[:1]

    exit_code = 1
    report: list[dict] = []

    for pid in pids:
        try:
            with mem.Process(pid) as proc:
                modules = proc.modules()

                if args.address is not None:
                    scan_base = args.address
                    scan_size = args.size
                    if scan_size is None:
                        if not module_name:
                            raise mem.MemError("--size is required with --address and no module")
                        scan_size = proc.module(module_name).size
                    module = proc.module(module_name) if module_name else None
                else:
                    module = proc.module(module_name)
                    scan_base = module.base
                    scan_size = args.size if args.size is not None else module.size

                hits = (
                    proc.scan(scan_base, scan_size, pattern, mask, args.limit)
                    if scan_size > 0
                    else []
                )
        except mem.MemError as error:
            print("[-] pid %d: %s" % (pid, error), file=sys.stderr)
            continue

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
                "module %s base 0x%X" % (module.name, module.base)
                if module
                else "range 0x%X" % scan_base
            )
            print("[+] pid %d %s size 0x%X: %d hit(s)" % (pid, scope, scan_size, len(hits)))
            for hit in hits:
                print("    " + format_hit(hit, module, False))

    if args.json:
        print(json.dumps(report, indent=2))

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
