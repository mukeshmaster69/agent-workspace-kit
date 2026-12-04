#!/usr/bin/env python3
"""burp-scan.py - submit URLs to Burp Pro's REST scanner, poll, write issues.

POSIX replacement for burp-scan.ps1. Talks to the keyless loopback REST API at
http://127.0.0.1:1337 (Burp 2025.x, temporary project). Writes into
<root>/work/runs/<slug>/:

    issues.json          distinct issues, sorted by severity
    issues.md            the same, readable
    scan_progress.json   last raw poll response (evidence)

Task IDs are not persisted: Burp's temporary project resets them on restart, so
each run creates its own scan and forgets it when the run ends.

Usage:
    python3 tools/burp/burp-scan.py --url "https://target/" --name target-initial
    python3 tools/burp/burp-scan.py --url "https://target/,https://api.target/x"
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "information": 4,
    "info": 4,
}


def http_probe(url: str, timeout: float = 10.0) -> Optional[int]:
    try:
        with urlopen(Request(url, method="GET"), timeout=timeout) as response:
            return int(response.status)
    except HTTPError as error:
        return int(error.code)
    except (URLError, OSError):
        return None


def api_json(url: str, method: str = "GET", payload=None, timeout: float = 30.0):
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = Request(url, data=data, headers=headers, method=method)
    return urlopen(request, timeout=timeout)


def slugify(urls: list[str]) -> str:
    import re

    text = "-".join(urls)
    text = re.sub(r"^https?://", "", text)
    text = re.sub(r"[^a-zA-Z0-9]+", "-", text)
    return text.strip("-") or "scan"


def normalize_task_id(location: str) -> str:
    text = location.strip().split("?")[0].rstrip("/")
    parsed = urlparse(text)
    if parsed.scheme and parsed.netloc:
        text = parsed.path
    for prefix in ("/v0.1/scan/", "/scan/", "scan/"):
        if text.startswith(prefix):
            text = text[len(prefix) :]
    return text.lstrip("/")


def severity_rank(value: str) -> int:
    return SEVERITY_RANK.get((value or "").lower(), 5)


def render_markdown(urls: list[str], slug: str, status: str, issues: list[dict]) -> str:
    counts: dict[str, int] = {}
    for issue in issues:
        key = issue.get("severity") or "Unknown"
        counts[key] = counts.get(key, 0) + 1
    count_text = ", ".join("%s %d" % item for item in sorted(counts.items())) or "none"

    lines = [
        "# Burp scan — %s" % ", ".join(urls),
        "",
        "- Run: `%s`" % slug,
        "- Finished (UTC): %s" % time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "- Status: `%s`" % status,
        "- Distinct issues: %d (%s)" % (len(issues), count_text),
        "",
        "> Burp ran with `--temporary-project`: proxy history and raw scan state are",
        "> gone when the process exits. This file and `issues.json` are the durable output.",
        "",
    ]

    if not issues:
        lines.append("_No issues reported._")
        lines.append("")
        return "\n".join(lines)

    for issue in issues:
        lines.append("## [%s] %s" % (issue.get("severity", "?"), issue.get("name", "?")))
        lines.append("")
        lines.append("- URL: `%s`" % issue.get("path", ""))
        lines.append("- Confidence: %s" % issue.get("confidence", ""))
        lines.append("")
        if issue.get("description"):
            lines.append(issue["description"])
            lines.append("")
        if issue.get("remediation"):
            lines.append("**Remediation:** " + issue["remediation"])
            lines.append("")

    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Submit URLs to Burp Pro's REST scanner and write structured results.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Usage:", 1)[1] if "Usage:" in __doc__ else "",
    )
    parser.add_argument("--url", "-u", required=True, help="comma-separated URLs")
    parser.add_argument("--name", default="", help="run slug (directory under work/runs)")
    parser.add_argument("--out-root", default="", help="override the runs root")
    parser.add_argument("--api", default="http://127.0.0.1:1337/v0.1")
    parser.add_argument("--timeout-minutes", type=int, default=20)
    parser.add_argument("--poll-seconds", type=int, default=10)
    args = parser.parse_args(argv)

    urls = [item.strip() for item in args.url.split(",") if item.strip()]
    if not urls:
        print("[-] no URLs given", file=sys.stderr)
        return 1

    root = Path(__file__).resolve().parents[2]
    out_root = Path(args.out_root) if args.out_root else root / "work" / "runs"
    slug = args.name or slugify(urls)
    run_dir = out_root / slug
    run_dir.mkdir(parents=True, exist_ok=True)

    api = args.api.rstrip("/")
    parsed = urlparse(api)
    api_host = parsed.netloc or api

    # ---- 0. reachability -------------------------------------------------
    code = http_probe(api + "/")
    if code == 401:
        print(
            "[-] Burp REST API returned 401 on %s/: it requires an API key. In Burp: "
            "Settings > Suite > REST API, enable the API and turn on "
            "'allow access without API key' (loopback only), then retry." % api,
            file=sys.stderr,
        )
        return 1
    if code == 404:
        print(
            "[-] Burp REST API returned 404 for %s/: wrong host/port or API version. "
            "Expected http://127.0.0.1:1337/v0.1 (Burp 2025.x). Check "
            "Settings > Suite > REST API and that the service is enabled." % api,
            file=sys.stderr,
        )
        return 1
    if code is None:
        print(
            "[-] Burp REST API unreachable on %s. Start Burp via "
            "tools/burp/run_burp.sh and give it ~40 s." % api_host,
            file=sys.stderr,
        )
        return 1
    if code != 200:
        print("[-] Burp REST API returned HTTP %s for %s/. Expected 200." % (code, api), file=sys.stderr)
        return 1

    # ---- 1. create the scan ---------------------------------------------
    try:
        with api_json(api + "/scan", method="POST", payload={"urls": urls}) as response:
            location = response.headers.get("Location", "")
    except HTTPError as error:
        print("[-] scan create failed: HTTP %s %s" % (error.code, error.reason), file=sys.stderr)
        return 1
    except (URLError, OSError) as error:
        print("[-] scan create failed: %s" % error, file=sys.stderr)
        return 1

    task_id = normalize_task_id(location)
    if not task_id:
        print("[-] scan create failed (no Location header)", file=sys.stderr)
        return 1

    print("[burp] scan task %s started for: %s" % (task_id, ", ".join(urls)))
    print("[burp] output: %s" % run_dir)

    # ---- 2. poll the audit ----------------------------------------------
    deadline = time.monotonic() + args.timeout_minutes * 60
    progress_path = run_dir / "scan_progress.json"
    status = ""
    paused_warned = False

    while True:
        time.sleep(max(2, args.poll_seconds))
        try:
            with urlopen(api + "/scan/" + task_id, timeout=20) as response:
                raw = response.read()
                poll_code = int(response.status)
        except HTTPError as error:
            poll_code = int(error.code)
            raw = b""
        except (URLError, OSError):
            poll_code = 0
            raw = b""

        if poll_code == 404:
            print(
                "[-] scan task %s is unknown (404). Burp restarted: its project is "
                "temporary, so task IDs do not survive a restart. Re-run this script." % task_id,
                file=sys.stderr,
            )
            return 2
        if poll_code == 401:
            print("[-] audit poll returned 401: the API key requirement was re-enabled mid-run.", file=sys.stderr)
            return 1
        if poll_code != 200:
            print("[burp] poll returned HTTP %s; retrying" % poll_code)
        else:
            progress_path.write_bytes(raw)
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                payload = None
            if payload:
                status = str(payload.get("scan_status", ""))
                metrics = payload.get("scan_metrics") or {}
                pct = metrics.get("crawl_and_audit_progress")
                done = metrics.get("audit_queue_items_completed")
                waiting = metrics.get("audit_queue_items_waiting")
                total = None
                if isinstance(done, int) and isinstance(waiting, int):
                    total = done + waiting
                print(
                    "[burp] %s | %s%% | issues %s | audit %s/%s"
                    % (status, pct, metrics.get("issue_events"), done, total)
                )
                if status == "paused" and not paused_warned:
                    print(
                        "[burp] WARNING: scan is PAUSED. A paused task sits at 0% audit "
                        "forever. Resume it on the Burp Dashboard before assuming the API "
                        "is broken.",
                        file=sys.stderr,
                    )
                    paused_warned = True
                if status not in ("running", "auditing", "paused"):
                    break

        if time.monotonic() >= deadline:
            print(
                "[burp] WARNING: audit still %s after %d min; writing partial results"
                % (status, args.timeout_minutes),
                file=sys.stderr,
            )
            break

    # ---- 3. extract distinct issues --------------------------------------
    try:
        payload = json.loads(progress_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        payload = {}

    issues: list[dict] = []
    seen: set[tuple] = set()
    for event in payload.get("issue_events") or []:
        if event.get("type") != "issue_found":
            continue
        issue = event.get("issue") or {}
        if not issue:
            continue
        key = (issue.get("name"), issue.get("path"), issue.get("severity"))
        if key in seen:
            continue
        seen.add(key)
        issues.append(
            {
                "name": str(issue.get("name") or ""),
                "severity": str(issue.get("severity") or ""),
                "confidence": str(issue.get("confidence") or ""),
                "path": str(issue.get("path") or ""),
                "description": str(issue.get("description") or ""),
                "remediation": str(issue.get("remediation_background") or ""),
            }
        )

    issues.sort(key=lambda item: (severity_rank(item["severity"]), item["name"]))

    (run_dir / "issues.json").write_text(
        json.dumps(issues, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (run_dir / "issues.md").write_text(
        render_markdown(urls, slug, status, issues), encoding="utf-8"
    )

    print("[burp] done: %s, %d distinct issues -> %s" % (status, len(issues), run_dir))
    print("[burp] wrote %s" % (run_dir / "issues.json"))
    print("[burp] wrote %s" % (run_dir / "issues.md"))

    if status == "failed":
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
