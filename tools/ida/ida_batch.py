#!/usr/bin/env python3
"""Headless IDAPython batch dump for IDA Pro 9.4.

Run it through the text-mode engine, never the GUI:

    idat.exe -A -S"ida_batch.py C:\\cases\\out" C:\\cases\\sample.exe
    idat.exe -A -S"ida_batch.py C:\\cases\\out 500" C:\\cases\\sample.exe   # first 500 funcs

Arguments (read from idc.ARGV, everything after the script path):
    1. output directory            (default: <cwd>\\<binary>_idabatch)
    2. optional max function count (0 or absent = every function)

Writes into the output directory:
    report.json   machine-readable dump
    report.md     human-readable report with per-function C

Contents: every function (EA, name, size, decompiled C when Hex-Rays is
available, otherwise disassembly), every string with xrefs, imports, exports,
and the segment map.

Address handling: IDA reports relocated (absolute) EAs. This script reads
`ida_nalt.get_imagebase()` and emits both `ea` and `rva` (ea - imagebase) so an
address can be mapped back to a static offset. Note the 9.4 gotcha: add_func()
returns bool, so functions are always re-fetched with get_func().
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import traceback

import idaapi
import idautils
import ida_funcs
import ida_nalt
import ida_segment
import idc

try:
    import ida_hexrays

    HAVE_HEXRAYS = True
except Exception:  # licence or plugin missing
    ida_hexrays = None
    HAVE_HEXRAYS = False

MAX_INSN_PER_FUNC = 4000  # disassembly fallback cap, keeps a huge blob bounded


# --------------------------------------------------------------------------- io


def argv_list():
    """Script arguments. idc.ARGV[0] is the script path itself."""
    try:
        return list(idc.ARGV)[1:]
    except Exception:
        return []


def output_dir(args):
    if args and args[0]:
        return os.path.abspath(args[0])
    path = idc.get_input_file_path() or "idb"
    base = os.path.splitext(os.path.basename(path))[0] or "idb"
    return os.path.join(os.getcwd(), base + "_idabatch")


def func_limit(args):
    if len(args) > 1:
        try:
            return max(0, int(args[1]))
        except (TypeError, ValueError):
            return 0
    return 0


def sha256_file(path):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def hx(value):
    try:
        return "0x%X" % int(value)
    except (TypeError, ValueError):
        return str(value)


# ------------------------------------------------------------------- structure


class Dumper:
    def __init__(self):
        self.imagebase = 0
        try:
            self.imagebase = int(ida_nalt.get_imagebase())
        except Exception:
            self.imagebase = 0
        self.meta = {}
        self.functions = []
        self.strings = []
        self.imports = []
        self.exports = []
        self.segments = []

    # -- helpers ----------------------------------------------------------

    def rva(self, ea):
        if self.imagebase:
            return int(ea) - self.imagebase
        return int(ea)

    def func_start(self, ea):
        """Start EA of the function containing `ea`, or None.

        get_func() is deprecated in 9.4; get_func_start() is the supported
        lookup and does not emit a warning. Note add_func() returns bool in
        9.4, so functions are always resolved by lookup, never by that return.
        """
        try:
            start = ida_funcs.get_func_start(ea)
        except Exception:
            return None
        if start == idaapi.BADADDR:
            return None
        return int(start)

    def func_name(self, ea):
        try:
            return ida_funcs.get_func_name(ea) or ""
        except Exception:
            return ""

    def xref_records(self, ea):
        out = []
        try:
            for xr in idautils.XrefsTo(ea, 0):
                frm = int(xr.frm)
                fs = self.func_start(frm)
                out.append(
                    {
                        "from": frm,
                        "from_ea": hx(frm),
                        "from_rva": self.rva(frm),
                        "from_func": self.func_name(fs) if fs is not None else None,
                        "from_func_ea": fs,
                        "type": int(xr.type),
                    }
                )
        except Exception:
            pass
        return out

    # -- collectors -------------------------------------------------------

    def collect_meta(self):
        path = idc.get_input_file_path() or ""
        try:
            idb = idc.get_idb_path()
        except Exception:
            idb = ""
        self.meta = {
            "tool": "ida_batch.py",
            "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "input_path": path,
            "input_sha256": sha256_file(path) if path else None,
            "idb_path": idb,
            "imagebase": self.imagebase,
            "imagebase_hex": hx(self.imagebase),
            "ida_version": idaapi.get_kernel_version(),
            "hexrays_available": bool(HAVE_HEXRAYS),
        }
        return self.meta

    def collect_segments(self):
        for seg_ea in idautils.Segments():
            info = ida_segment.segment_info_t()
            try:
                ok = ida_segment.get_segment_info(
                    info, seg_ea, ida_segment.GSI_NAME | ida_segment.GSI_SCLASS
                )
            except Exception:
                ok = False
            if not ok:
                continue
            start = int(info.start_ea)
            end = int(info.end_ea)
            try:
                perm = int(idc.get_segm_attr(seg_ea, idc.SEGATTR_PERM))
            except Exception:
                perm = 0
            perms = ""
            perms += "r" if perm & getattr(ida_segment, "SEGPERM_READ", 4) else "-"
            perms += "w" if perm & getattr(ida_segment, "SEGPERM_WRITE", 2) else "-"
            perms += "x" if perm & getattr(ida_segment, "SEGPERM_EXEC", 1) else "-"
            try:
                name = info.get_name() or ""
            except Exception:
                name = ""
            try:
                seg_class = info.get_sclass() or ""
            except Exception:
                seg_class = ""
            self.segments.append(
                {
                    "name": name,
                    "start": start,
                    "end": end,
                    "start_ea": hx(start),
                    "end_ea": hx(end),
                    "start_rva": self.rva(start),
                    "size": end - start,
                    "perm": perms,
                    "class": seg_class,
                }
            )
        return self.segments

    def collect_imports(self):
        def cb(ea, name, ordinal):
            self.imports.append(
                {
                    "module": module,
                    "name": name or ("#%d" % ordinal if ordinal else ""),
                    "ordinal": int(ordinal) if ordinal else None,
                    "ea": int(ea) if ea != idaapi.BADADDR else None,
                    "ea_hex": hx(ea) if ea != idaapi.BADADDR else None,
                    "rva": self.rva(ea) if ea != idaapi.BADADDR else None,
                }
            )
            return True

        try:
            for idx in range(ida_nalt.get_import_module_qty()):
                module = ida_nalt.get_import_module_name(idx) or ""
                ida_nalt.enum_import_names(idx, cb)
        except Exception:
            pass
        return self.imports

    def collect_exports(self):
        try:
            for index, ordinal, ea, name in idautils.Entries():
                self.exports.append(
                    {
                        "index": int(index),
                        "ordinal": int(ordinal),
                        "ea": int(ea),
                        "ea_hex": hx(ea),
                        "rva": self.rva(ea),
                        "name": name or "",
                    }
                )
        except Exception:
            pass
        return self.exports

    def collect_strings(self):
        try:
            items = list(idautils.Strings())
        except Exception:
            items = []
        for s in items:
            try:
                value = str(s)
                ea = int(s.ea)
                entry = {
                    "ea": ea,
                    "ea_hex": hx(ea),
                    "rva": self.rva(ea),
                    "length": int(getattr(s, "length", len(value))),
                    "strtype": int(getattr(s, "strtype", 0)),
                    "value": value,
                    "xrefs": self.xref_records(ea),
                }
            except Exception:
                continue
            self.strings.append(entry)
        return self.strings

    def disasm(self, start, end):
        lines = []
        ea = start
        while ea != idaapi.BADADDR and ea < end:
            try:
                line = idc.generate_disasm_line(ea, 0) or ""
            except Exception:
                line = ""
            if line:
                lines.append("%s  %s" % (hx(ea), line))
            if len(lines) >= MAX_INSN_PER_FUNC:
                lines.append("; truncated at %d instructions" % MAX_INSN_PER_FUNC)
                break
            try:
                ea = idc.next_head(ea, end)
            except Exception:
                break
        return "\n".join(lines)

    def decompile(self, ea):
        if not HAVE_HEXRAYS:
            return None, "hexrays-unavailable"
        try:
            cfunc = ida_hexrays.decompile(ea)
        except Exception as exc:
            return None, "decompile-error: %s" % exc
        if not cfunc:
            return None, "decompile-failed"
        try:
            return str(cfunc), None
        except Exception as exc:
            return None, "decompile-error: %s" % exc

    def collect_functions(self, limit=0):
        eas = list(idautils.Functions())
        if limit:
            eas = eas[:limit]
        for ea in eas:
            start = self.func_start(ea)
            if start is None:
                continue
            try:
                end = int(idc.get_func_attr(start, idc.FUNCATTR_END))
                flags = int(idc.get_func_attr(start, idc.FUNCATTR_FLAGS))
            except Exception:
                continue
            if end == idc.BADADDR:
                continue
            rec = {
                "ea": start,
                "ea_hex": hx(start),
                "rva": self.rva(start),
                "name": self.func_name(start),
                "size": end - start,
                "end_ea": end,
                "flags": flags,
            }
            code, err = self.decompile(start)
            if code:
                rec["decompiled_c"] = code
                rec["decompiler_error"] = None
            else:
                rec["decompiled_c"] = None
                rec["decompiler_error"] = err
                rec["disassembly"] = self.disasm(start, end)
            self.functions.append(rec)
        return self.functions


# ------------------------------------------------------------------- rendering


def render_markdown(d):
    meta = d.meta
    lines = []
    add = lines.append
    add("# Binary report — %s" % (meta.get("input_path") or "(unknown)"))
    add("")
    add("| Field | Value |")
    add("|---|---|")
    add("| Generated (UTC) | %s |" % meta.get("generated_utc"))
    add("| Input | `%s` |" % (meta.get("input_path") or ""))
    add("| SHA-256 | `%s` |" % (meta.get("input_sha256") or "n/a"))
    add("| IDB | `%s` |" % (meta.get("idb_path") or ""))
    add("| Image base | %s |" % meta.get("imagebase_hex"))
    add("| IDA version | %s |" % meta.get("ida_version"))
    add("| Hex-Rays | %s |" % ("yes" if meta.get("hexrays_available") else "no"))
    add("| Functions | %d |" % len(d.functions))
    add("| Strings | %d |" % len(d.strings))
    add("| Imports | %d |" % len(d.imports))
    add("| Exports | %d |" % len(d.exports))
    add("")
    add("> Addresses are absolute (relocated) EAs. RVA = EA - image base, which is")
    add("> what a static file offset matches. Decompiled text is best-effort; see")
    add("> `decompiler_error` in the JSON where it is absent.")
    add("")

    add("## Segments")
    add("")
    add("| Name | Start | End | Size | Perm |")
    add("|---|---|---|---|---|")
    for s in d.segments:
        add(
            "| %s | %s | %s | %d | `%s` |"
            % (s["name"] or "-", s["start_ea"], s["end_ea"], s["size"], s["perm"])
        )
    add("")

    add("## Exports / entry points")
    add("")
    if d.exports:
        add("| Ordinal | EA | RVA | Name |")
        add("|---|---|---|---|")
        for e in d.exports:
            add(
                "| %d | %s | %s | %s |"
                % (e["ordinal"], e["ea_hex"], hx(e["rva"]), e["name"])
            )
    else:
        add("_none_")
    add("")

    add("## Imports")
    add("")
    if d.imports:
        add("| Module | Name | IAT EA |")
        add("|---|---|---|")
        for i in d.imports:
            add("| %s | %s | %s |" % (i["module"], i["name"], i["ea_hex"] or "-"))
    else:
        add("_none_")
    add("")

    add("## Strings with xrefs")
    add("")
    if d.strings:
        for s in d.strings:
            add(
                "- `%s` (len %d) — `%s`"
                % (s["ea_hex"], s["length"], s["value"].replace("\n", "\\n"))
            )
            for x in s["xrefs"]:
                add("  - from %s in %s" % (x["from_ea"], x["from_func"] or "?"))
    else:
        add("_none_")
    add("")

    add("## Functions")
    add("")
    add("| EA | RVA | Size | Name |")
    add("|---|---|---|---|")
    for f in d.functions:
        add("| %s | %s | %d | %s |" % (f["ea_hex"], hx(f["rva"]), f["size"], f["name"]))
    add("")

    for f in d.functions:
        add("### %s — %s" % (f["name"], f["ea_hex"]))
        add("")
        add("- RVA: `%s`  size: %d" % (hx(f["rva"]), f["size"]))
        add("")
        if f.get("decompiled_c"):
            add("```c")
            add(f["decompiled_c"].rstrip())
            add("```")
        else:
            add("_decompiler: %s; showing disassembly_" % f.get("decompiler_error"))
            add("")
            add("```asm")
            add((f.get("disassembly") or "").rstrip())
            add("```")
        add("")

    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------------ main


def main():
    args = argv_list()
    out = output_dir(args)
    limit = func_limit(args)
    os.makedirs(out, exist_ok=True)

    d = Dumper()
    d.collect_meta()

    # Wait for auto-analysis before trusting function boundaries.
    try:
        idaapi.auto_wait()
    except Exception:
        pass

    if HAVE_HEXRAYS:
        try:
            ida_hexrays.init_hexrays_plugin()
        except Exception:
            pass

    d.collect_segments()
    d.collect_imports()
    d.collect_exports()
    d.collect_strings()
    d.collect_functions(limit)

    payload = {
        "meta": d.meta,
        "segments": d.segments,
        "imports": d.imports,
        "exports": d.exports,
        "strings": d.strings,
        "functions": d.functions,
    }

    json_path = os.path.join(out, "report.json")
    md_path = os.path.join(out, "report.md")

    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=1)

    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(render_markdown(d))

    print(
        "[ida_batch] %d functions, %d strings, %d imports, %d exports, %d segments"
        % (
            len(d.functions),
            len(d.strings),
            len(d.imports),
            len(d.exports),
            len(d.segments),
        )
    )
    print("[ida_batch] wrote %s" % json_path)
    print("[ida_batch] wrote %s" % md_path)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
    finally:
        # -A batch mode: leave nothing waiting on a modal.
        try:
            idc.qexit(0)
        except Exception:
            pass
