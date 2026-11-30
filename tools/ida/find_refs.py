#!/usr/bin/env python3
"""idapython xref finder: needle string or address -> xrefs -> containing
function -> one level of callers.

Run through the text-mode engine (database must already exist, or pass the
binary and let IDA build it):

    idat.exe -A -S"find_refs.py CreateFileW"   C:\\cases\\sample.exe
    idat.exe -A -S"find_refs.py 0x140001230"   C:\\cases\\sample.exe
    idat.exe -A -S"find_refs.py 0x140001230 -o C:\\cases\\refs.json" C:\\cases\\sample.exe

On a raw code blob that has no functions yet, force one first:
    del_items / create_insn / add_func  (9.4: add_func returns bool, re-fetch
    with get_func()).

Exit code 0 always unless arguments are unusable; "no hits" is a result, not an
error.
"""

from __future__ import annotations

import json
import os
import sys
import traceback

import ida_funcs
import ida_nalt
import idautils
import idc

# Cap output so a 40k-xref query stays readable.
MAX_XREFS_PER_HIT = 200
MAX_CALLERS_PER_FUNC = 50


def argv_list():
    try:
        return list(idc.ARGV)[1:]
    except Exception:
        return list(sys.argv[1:])


def hx(value):
    try:
        return "0x%X" % int(value)
    except (TypeError, ValueError):
        return str(value)


def parse_address(token):
    """0x... hex, bare hex with a 0x-free 6+ digit run, or pure decimal."""
    t = token.lower()
    try:
        if t.startswith("0x"):
            return int(t, 16)
        if t.endswith("h") and len(t) > 1:
            return int(t[:-1], 16)
        if t.isdigit():
            # Plain decimal EA (or a decimal-looking name — hex needs 0x).
            return int(t, 10)
        if len(t) >= 6 and all(c in "0123456789abcdef" for c in t):
            return int(t, 16)
    except ValueError:
        pass
    return None


def parse_args(argv):
    needle = None
    out = None
    ignore_case = True
    i = 0
    while i < len(argv):
        a = argv[i]
        low = a.lower()
        if low in ("-o", "--json", "--out") and i + 1 < len(argv):
            out = argv[i + 1]
            i += 2
            continue
        if low in ("-c", "--case-sensitive"):
            ignore_case = False
            i += 1
            continue
        if low in ("-h", "--help"):
            print(__doc__)
            return None
        if a.startswith("-") and needle is None:
            raise SystemExit("unknown option: %s" % a)
        if needle is None:
            needle = a
        i += 1
    if needle is None:
        raise SystemExit("usage: find_refs.py <needle-or-address> [-o refs.json]")
    return needle, out, ignore_case


def func_start(ea):
    """Start EA of the containing function, or None.

    get_func() is deprecated in 9.4; get_func_start() is the supported lookup.
    """
    try:
        start = ida_funcs.get_func_start(ea)
    except Exception:
        return None
    if start == idc.BADADDR:
        return None
    return int(start)


def func_name(start):
    if start is None:
        return None
    try:
        return ida_funcs.get_func_name(start) or None
    except Exception:
        return None


def callers_of(func_ea, skip_ea=None):
    """One level of callers: xrefs to the function start."""
    out = []
    try:
        xrefs = list(idautils.XrefsTo(func_ea, 0))
    except Exception:
        return out
    for xr in xrefs:
        frm = int(xr.frm)
        if skip_ea is not None and frm == skip_ea:
            continue
        cs = func_start(frm)
        if cs is None:
            continue
        if cs == func_ea:
            continue
        out.append(
            {
                "caller_ea": cs,
                "caller_ea_hex": hx(cs),
                "caller_name": func_name(cs),
                "from": frm,
                "from_hex": hx(frm),
                "offset": frm - cs,
            }
        )
        if len(out) >= MAX_CALLERS_PER_FUNC:
            break
    return out


def find_hits(needle, ignore_case):
    """Return [{kind, ea, label}] for strings and names matching the needle."""
    hits = []
    wanted = needle.lower() if ignore_case else needle

    try:
        strings = list(idautils.Strings())
    except Exception:
        strings = []

    for s in strings:
        try:
            value = str(s)
        except Exception:
            continue
        hay = value.lower() if ignore_case else value
        if wanted in hay:
            hits.append(
                {
                    "kind": "string",
                    "ea": int(s.ea),
                    "length": int(getattr(s, "length", len(value))),
                    "value": value,
                }
            )
            if len(hits) >= MAX_XREFS_PER_HIT:
                return hits

    try:
        names = list(idautils.Names())
    except Exception:
        names = []

    for ea, name in names:
        hay = name.lower() if ignore_case else name
        if wanted in hay:
            hits.append({"kind": "name", "ea": int(ea), "name": name})
            if len(hits) >= MAX_XREFS_PER_HIT:
                return hits

    return hits


def xrefs_for(ea):
    out = []
    try:
        xrefs = list(idautils.XrefsTo(ea, 0))
    except Exception:
        return out
    for xr in xrefs:
        frm = int(xr.frm)
        fs = func_start(frm)
        rec = {
            "from": frm,
            "from_hex": hx(frm),
            "type": int(xr.type),
            "func_ea": fs,
            "func_ea_hex": hx(fs) if fs is not None else None,
            "func_name": func_name(fs),
            "offset": (frm - fs) if fs is not None else None,
        }
        if fs is not None:
            rec["callers"] = callers_of(fs, skip_ea=frm)
        else:
            rec["callers"] = []
        out.append(rec)
        if len(out) >= MAX_XREFS_PER_HIT:
            break
    return out


def describe(ea):
    fs = func_start(ea)
    return {
        "ea": int(ea),
        "ea_hex": hx(ea),
        "func_ea": fs,
        "func_name": func_name(fs),
        "imagebase": int(ida_nalt.get_imagebase() or 0),
    }


def main():
    args = parse_args(argv_list())
    if not args:
        return
    needle, out_path, ignore_case = args

    addr = parse_address(needle)
    imagebase = int(ida_nalt.get_imagebase() or 0)

    report = {
        "query": needle,
        "mode": "address" if addr is not None else "string",
        "imagebase": imagebase,
        "imagebase_hex": hx(imagebase),
        "hits": [],
    }

    if addr is not None:
        target = describe(addr)
        report["hits"].append(
            {
                "kind": "address",
                "ea": target["ea"],
                "ea_hex": target["ea_hex"],
                "in_function": target["func_name"],
                "in_function_ea": target["func_ea"],
                "xrefs": xrefs_for(addr),
            }
        )
    else:
        for hit in find_hits(needle, ignore_case):
            rec = dict(hit)
            rec["ea_hex"] = hx(hit["ea"])
            rec["in_function"] = func_name(func_start(hit["ea"]))
            rec["xrefs"] = xrefs_for(hit["ea"])
            report["hits"].append(rec)

    # ---- console report
    print("== find_refs ==")
    print("query   : %s" % needle)
    print("mode    : %s" % report["mode"])
    print("imagebase: %s" % report["imagebase_hex"])
    print("hits    : %d" % len(report["hits"]))
    print("")

    for n, hit in enumerate(report["hits"], 1):
        label = hit.get("value") or hit.get("name") or hit.get("kind")
        print("[%d] %s  %s" % (n, hit["ea_hex"], label))
        if hit.get("in_function"):
            print("    in %s" % hit["in_function"])
        if not hit["xrefs"]:
            print("    (no xrefs — data may be unreferenced, or this is an")
            print("     address computed at runtime; try a wider search)")
        for xr in hit["xrefs"]:
            where = xr["func_name"] or "(no function)"
            off = "" if xr["offset"] is None else "+0x%X" % xr["offset"]
            print("    <- %s  %s%s" % (xr["from_hex"], where, off))
            for c in xr["callers"]:
                print(
                    "         caller: %s  %s+0x%X"
                    % (c["caller_ea_hex"], c["caller_name"] or "?", c["offset"])
                )
        print("")

    if out_path:
        out_path = os.path.abspath(out_path)
        parent = os.path.dirname(out_path)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1)
        print("wrote %s" % out_path)


if __name__ == "__main__":
    try:
        main()
    except SystemExit as exc:
        if exc.code:
            print(str(exc))
    except Exception:
        traceback.print_exc()
    finally:
        try:
            idc.qexit(0)
        except Exception:
            pass
