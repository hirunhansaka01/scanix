#!/usr/bin/env python3
"""
SCANIX - authorized website security assessment suite.

Usage:
    scanix
    scanix https://your-site.com
    scanix https://your-site.com --quick

The terminal asks for the target and authorization, then lets you tick the
report formats you want: HTML, TXT, CSV, XLSX, DOCX, JSON, Markdown and SARIF.

Only scan systems you own or have written permission to test.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import webbrowser
from pathlib import Path

if getattr(sys, "frozen", False):
    # A standalone terminal build should write reports into the directory the
    # user launched it from, not the folder where the EXE happens to live.
    BASE_DIR = os.getcwd()
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    if BASE_DIR not in sys.path:
        sys.path.insert(0, BASE_DIR)

from core.arsenal import (  # noqa: E402
    ARSENAL_TOOLS,
    CATEGORIES as ARSENAL_CATEGORIES,
    arsenal_status,
    arsenal_summary,
    resolve_category as resolve_arsenal_category,
)
from core.catalog import catalog, external_tools_status  # noqa: E402
from core.config import APP_NAME, AUTHOR, DEFAULT_DELAY, DEFAULT_THREADS, VERSION  # noqa: E402
from core.consent import ensure_consent  # noqa: E402
from core.options import ScanOptions  # noqa: E402
from core.registry import MODULES, PROFILES, QUICK_MODULES, resolve_modules  # noqa: E402
from core.report import (  # noqa: E402
    REPORT_FORMATS,
    SEVERITY_ORDER,
    enable_ansi,
    load_baseline,
)
from core.scanner import Scanner, quick_egress  # noqa: E402
from core.util import default_report_base, normalize_url  # noqa: E402
from core import opsec  # noqa: E402


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="scanix",
        description=f"{APP_NAME} v{VERSION} - authorized website security assessment",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Simple use:\n"
            "  scanix\n"
            "  scanix https://example.com\n"
            "\n"
            "Help:\n"
            "  scanix --help\n"
            "  scanix help\n"
            "  scanix help modules\n"
            "  scanix help tools\n"
            "  scanix help arsenal\n"
            "  scanix arsenal [recon|scanners|network|...]\n"
        ),
    )
    parser.add_argument("url", nargs="?", help="target URL or IP, e.g. https://example.com or 192.0.2.10")
    parser.add_argument("-u", "--url-flag", dest="url_flag", help="target URL (alternative)")
    parser.add_argument("--modules", help="comma-separated tools/modules (default: all)")
    parser.add_argument("--quick", action="store_true", help="run the fast recon subset")
    parser.add_argument("--list-modules", action="store_true", help="print modules and exit")
    parser.add_argument("--list-tools", action="store_true", help="print integrated external tool availability and exit")
    parser.add_argument("--list-arsenal", action="store_true",
                        help="print the 100-tool security arsenal and exit")
    parser.add_argument("--arsenal-category", metavar="NAME",
                        help="filter --list-arsenal by category (recon, scanners, network, ...)")
    parser.add_argument("--arsenal-installed", action="store_true",
                        help="show only arsenal tools detected on this machine")
    parser.add_argument("--arsenal-json", action="store_true",
                        help="machine-readable JSON output for --list-arsenal")
    parser.add_argument("--external", dest="external", action="store_true", default=True,
                        help="run installed external tools (default: on)")
    parser.add_argument("--no-external", dest="external", action="store_false",
                        help="skip the external toolchain module")
    parser.add_argument("--external-tools", metavar="LIST",
                        help="comma-separated external tools to run (default: all installed)")
    parser.add_argument("--threads", type=int, default=DEFAULT_THREADS,
                        help=f"worker count hint (default {DEFAULT_THREADS})")
    parser.add_argument("--delay", type=float, default=None,
                        help=f"seconds between HTTP requests (default: profile / {DEFAULT_DELAY})")
    parser.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds")
    parser.add_argument("--proxy", help="HTTP(S) or SOCKS proxy, e.g. socks5h://127.0.0.1:9050")
    parser.add_argument("--proxy-file", help="file with one proxy per line (rotated per request)")
    parser.add_argument("--tor", action="store_true", help="route all traffic through local Tor (127.0.0.1:9050)")
    parser.add_argument("--install-tor", action="store_true",
                        help="download the official Tor expert bundle into tools/tor and exit")
    parser.add_argument("--allow-direct", action="store_true",
                        help="allow raw-socket checks while proxied - leaks your IP")
    parser.add_argument("--random-ua", action="store_true", help="rotate User-Agent per request")
    parser.add_argument("--jitter", type=float, default=None,
                        help="random extra delay in seconds added to every request")
    parser.add_argument("--profile", choices=list(PROFILES), default="normal",
                        help="pacing profile: fast / normal / polite / stealth (default normal)")
    parser.add_argument("--max-rps", type=float, default=None,
                        help="hard ceiling on requests per second (overrides profile)")
    parser.add_argument("--burst", type=float, default=None,
                        help="token bucket burst size (default: 2x max-rps)")
    parser.add_argument("--retries", type=int, default=None,
                        help="retries on 429/503/connection failures (default: profile)")
    parser.add_argument("--retry-after-cap", type=float, default=30.0,
                        help="maximum seconds to honour a Retry-After header (default 30)")
    parser.add_argument("--trip-after", type=int, default=5,
                        help="consecutive block responses before the scan stops (default 5)")
    parser.add_argument("--rotate-on-block", action="store_true",
                        help="request a new Tor circuit (or next proxy) on a block response")
    parser.add_argument("--vercel-bypass", metavar="TOKEN",
                        help="Vercel Protection Bypass token for your own deployments")
    parser.add_argument("--header", action="append", metavar="NAME:VALUE",
                        help="extra request header (repeatable)")
    parser.add_argument("--cookie", action="append", metavar="NAME=VALUE",
                        help="request cookie; accepts a full Cookie header (repeatable)")
    parser.add_argument("--bearer", metavar="TOKEN",
                        help="Authorization: Bearer token for authenticated scans")
    parser.add_argument("--basic", metavar="USER:PASS",
                        help="HTTP Basic credentials for authenticated scans")
    parser.add_argument("--allow-subdomains", action="store_true",
                        help="allow requests to subdomains of the target (scope guard)")
    parser.add_argument("--baseline", metavar="REPORT.json",
                        help="compare findings against a previous JSON report")
    parser.add_argument("--formats", metavar="LIST",
                        help="comma-separated report formats: " + ", ".join(f.key for f in REPORT_FORMATS)
                             + "; use 'all' for every format (skips the picker)")
    parser.add_argument("--sarif", action="store_true", help="also write a SARIF report")
    parser.add_argument("--md", action="store_true", help="also write a Markdown report")
    parser.add_argument("--no-html", action="store_true", help="skip the HTML report")
    parser.add_argument("--no-json", action="store_true", help="skip the JSON report")
    parser.add_argument("--no-txt", action="store_true", help="skip the plain-text report")
    parser.add_argument("--no-csv", action="store_true", help="skip the CSV report")
    parser.add_argument("--no-xlsx", action="store_true", help="skip the Excel report")
    parser.add_argument("--no-docx", action="store_true", help="skip the Word report")
    parser.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"],
                        default="none",
                        help="exit 1 when a finding at or above this severity exists")
    parser.add_argument("--check-ip", action="store_true",
                        help="verify egress IP/Tor status, then exit")
    parser.add_argument("--redact", action="store_true",
                        help="mask secrets and hashes in console and reports")
    parser.add_argument("--brute-login", "--credential-testing", dest="brute_login",
                        action="store_true",
                        help="test discovered login forms - authorized targets only")
    parser.add_argument("--max-attempts", type=int, default=300,
                        help="cap on login attempts when --brute-login is used (default 300)")
    parser.add_argument("--wordlist", help="custom password wordlist for --brute-login")
    parser.add_argument("--userlist", help="custom username wordlist")
    parser.add_argument("--paths", dest="wordlist_paths",
                        help="custom path wordlist for content discovery")
    parser.add_argument("--fetch-wordlists", action="store_true",
                        help="download curated SecLists wordlists into wordlists/")
    parser.add_argument("--user-agent", default=None, help="custom User-Agent")
    parser.add_argument("-o", "--output", help="report base path (extension is appended)")
    parser.add_argument("--full-console", action="store_true",
                        help="print every finding instead of a short summary")
    parser.add_argument("--no-open", action="store_true",
                        help="do not open the HTML report when the scan ends")
    parser.add_argument("-v", "--verbose", action="store_true", help="show evidence and module errors")
    parser.add_argument("--yes", "-y", action="store_true",
                        help="confirm you are authorized to test the target")
    parser.add_argument("--accept-terms", action="store_true",
                        help="accept the authorized-use terms non-interactively (first run only)")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {VERSION} by {AUTHOR}")
    return parser.parse_args(argv)


def confirm_authorization(url: str, skip: bool) -> bool:
    if skip:
        return True
    if not sys.stdin.isatty():
        print("[!] Non-interactive shell. Re-run with --yes after confirming authorization.")
        return False
    host = url.split("://", 1)[-1].split("/", 1)[0]
    print(f"\n  Target: {host}")
    print("  Only scan systems you own or have written permission to test.")
    answer = input("  Do you confirm authorization for this target? [y/N] ").strip().lower()
    return answer in ("y", "yes")


def prompt_formats() -> list[str]:
    """Terminal checkbox picker. Type numbers to tick/untick, Enter to finish."""
    keys = [fmt.key for fmt in REPORT_FORMATS]
    selected = {"html"}

    print("\n  Report formats")
    print("  " + "-" * 60)
    while True:
        for index, fmt in enumerate(REPORT_FORMATS, 1):
            mark = "x" if fmt.key in selected else " "
            print(f"   [{mark}] {index}. {fmt.label:<12} {fmt.description}")
        print()
        answer = input(
            "  Type numbers to tick/untick (e.g. 2 5), A=all, N=none, Enter=done: "
        ).strip().lower()
        if not answer:
            if selected:
                return [key for key in keys if key in selected]
            print("  Select at least one format.\n")
            continue
        if answer in ("a", "all"):
            selected = set(keys)
            print()
            continue
        if answer in ("n", "none"):
            selected.clear()
            print()
            continue
        for token in answer.replace(",", " ").split():
            if not token.isdigit():
                continue
            index = int(token)
            if 1 <= index <= len(keys):
                key = keys[index - 1]
                if key in selected:
                    selected.remove(key)
                else:
                    selected.add(key)
        print()


def select_formats(args: argparse.Namespace) -> list[str]:
    """Use explicit format flags, or show the terminal picker when interactive."""
    explicit_flags = bool(args.formats) or any((
        args.sarif, args.md, args.no_html, args.no_json, args.no_txt,
        args.no_csv, args.no_xlsx, args.no_docx,
    ))

    if not explicit_flags:
        if sys.stdin.isatty():
            return prompt_formats()
        # Scripts keep the old all-formats behavior. Pass --formats to choose.
        return [fmt.key for fmt in REPORT_FORMATS]

    raw = args.formats if args.formats else ",".join(fmt.key for fmt in REPORT_FORMATS)
    if raw.strip().lower() == "all":
        raw = ",".join(fmt.key for fmt in REPORT_FORMATS)
    formats = [f.strip().lower() for f in raw.split(",") if f.strip()]
    if args.sarif:
        formats.append("sarif")
    if args.md:
        formats.append("md")
    for flag, key in (
        ("no_html", "html"), ("no_json", "json"), ("no_txt", "txt"),
        ("no_csv", "csv"), ("no_xlsx", "xlsx"), ("no_docx", "docx"),
    ):
        if getattr(args, flag) and key in formats:
            formats.remove(key)
    return list(dict.fromkeys(formats))


def print_banner() -> None:
    print(f"\n  {APP_NAME} v{VERSION} by {AUTHOR} - authorized security assessment")
    print("  " + "-" * 60)


def print_modules() -> None:
    print(f"\n{APP_NAME} tools ({len(MODULES)} modules):\n")
    by_category: dict[str, list[tuple[str, str]]] = {}
    for spec in catalog()["modules"]:
        by_category.setdefault(spec["category"], []).append((spec["key"], spec["description"]))
    for category in sorted(by_category):
        print(f"  {category}")
        for name, desc in by_category[category]:
            marker = " *" if name in ("spray", "external") else "  "
            print(f"   {marker} {name:<14} {desc}")
        print()
    print("  * opt-in behaviour: credential testing needs --brute-login;")
    print("    external tools only run when installed.")
    print("  quick subset: " + ", ".join(QUICK_MODULES))


def print_tools() -> None:
    print(f"\nIntegrated external tools ({len(external_tools_status())}):\n")
    for tool in external_tools_status():
        state = "installed" if tool["installed"] else "not installed"
        path = f"  ({tool['path']})" if tool["path"] else ""
        print(f"  {tool['key']:<12} {tool['label']:<14} {state}{path}")
        if tool["install"]:
            print(f"               install: {tool['install']}")
    print("\nFull 100-tool reference: scanix arsenal")
    print("  Reference entries are catalogued only; SCANIX never executes them.")


def print_arsenal(category: str | None = None, installed_only: bool = False,
                  as_json: bool = False) -> int:
    resolved = resolve_arsenal_category(category) if category else None
    if category and not resolved:
        print(f"[!] Unknown arsenal category: {category}")
        print("  Categories: " + ", ".join(ARSENAL_CATEGORIES))
        return 2

    items = list(arsenal_status())
    if resolved:
        items = [item for item in items if item["category"] == resolved]
    if installed_only:
        items = [item for item in items if item["installed"]]

    if as_json:
        payload = {
            "product": APP_NAME,
            "version": VERSION,
            "author": AUTHOR,
            "filter": {"category": resolved, "installed_only": installed_only},
            "summary": arsenal_summary(),
            "total": len(items),
            "tools": items,
            "safety": (
                "Reference entries are never executed by SCANIX. Use every tool only on "
                "systems you own or have explicit written permission to test."
            ),
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    summary = arsenal_summary()
    print(f"\n{APP_NAME} arsenal - {summary['total']} security tools")
    print("  " + "-" * 74)
    print(f"  Integrated: {summary['by_mode']['integrated']}   "
          f"Detected only: {summary['by_mode']['detect']}   "
          f"Reference only: {summary['by_mode']['reference']}")
    print("  integrated = wrapped and eligible with --external | "
          "detect = status only | reference = manual")
    if resolved:
        print(f"  Filter: {resolved}")
    if installed_only:
        print("  Filter: installed tools only")
    if not items:
        print("\n  No matching tools. Install one from the catalogue and run this again.")
        return 0

    for current in ARSENAL_CATEGORIES:
        group = [item for item in items if item["category"] == current]
        if not group:
            continue
        print(f"\n  {current.upper()} ({len(group)})")
        for item in group:
            state = "installed" if item["installed"] else "missing"
            desc = item["description"]
            if len(desc) > 62:
                desc = desc[:59] + "..."
            print(f"   {item['number']:>3}  {item['label'][:26]:<26} "
                  f"{state:<9} {item['automation']:<10} {desc}")
            if item["install"] and (installed_only or item["automation"] != "reference"):
                print(f"        install: {item['install']}")

    integrated_keys = {item.key for item in ARSENAL_TOOLS}
    extras = [tool for tool in external_tools_status() if tool["key"] not in integrated_keys]
    if extras and not resolved and not installed_only:
        print(f"\n  ADDITIONAL INTEGRATED TOOLS ({len(extras)})")
        print("  Already supported by modules/external.py, outside the numbered 100:")
        print("   " + ", ".join(tool["label"] for tool in extras))
    print("\n  Reference-only tools are catalogue entries. SCANIX does not execute them.")
    print("  Authorized use only: scan systems you own or have written permission to test.\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    raw_args = list(argv if argv is not None else sys.argv[1:])
    if raw_args and raw_args[0].lower() in ("help", "?"):
        topic = raw_args[1].lower() if len(raw_args) > 1 else ""
        if topic in ("modules", "module"):
            print_modules()
            return 0
        if topic in ("tools", "tool"):
            print_tools()
            return 0
        if topic in ("arsenal", "arsenal-tools", "catalog"):
            filter_name = raw_args[2] if len(raw_args) > 2 else None
            return print_arsenal(filter_name)
        try:
            parse_args(["--help"])
        except SystemExit as exc:
            return int(exc.code or 0)
        return 0

    if raw_args and raw_args[0].lower() == "arsenal":
        rest = raw_args[1:]
        category = None
        installed_only = False
        as_json = False
        for arg in rest:
            low = arg.lower()
            if low in ("-h", "--help"):
                print("Usage: scanix arsenal [recon|scanners|exploit|password|network|privesc|wireless|forensics]")
                print("       scanix arsenal [--installed] [--json]")
                print("       scanix --list-arsenal [--arsenal-category NAME] [--arsenal-installed] [--arsenal-json]")
                return 0
            if low in ("--installed", "--arsenal-installed"):
                installed_only = True
            elif low in ("--json", "--arsenal-json"):
                as_json = True
            elif not arg.startswith("-") and category is None:
                category = arg
            else:
                print(f"[!] Unknown arsenal option: {arg}")
                return 2
        return print_arsenal(category, installed_only, as_json)

    enable_ansi()
    args = parse_args(raw_args)

    if args.list_modules:
        print_modules()
        return 0
    if args.list_tools:
        print_tools()
        return 0
    if args.list_arsenal:
        return print_arsenal(args.arsenal_category, args.arsenal_installed,
                             args.arsenal_json)

    if args.fetch_wordlists:
        from core import wordlists as _wl
        print("\n  Fetching curated wordlists into wordlists/ ...")
        for line in _wl.ensure_wordlists(fetch=True):
            print(f"  - {line}")
        print()
        if not (args.url or args.url_flag):
            return 0

    if args.install_tor:
        print("\n  Installing Tor expert bundle into tools/tor/ ...")
        ok = opsec.install_tor(BASE_DIR)
        print("  Done.\n" if ok else "\n  Tor install incomplete.\n")
        if not (args.url or args.url_flag or args.tor):
            return 0 if ok else 2

    raw_url = args.url or args.url_flag
    if not raw_url and args.check_ip:
        raw_url = "https://example.com"
    if not raw_url:
        if sys.stdin.isatty():
            print()
            print("  SCANIX terminal assessment")
            print("  " + "-" * 60)
            raw_url = input("  Target URL or IP: ").strip()
        if not raw_url:
            print("[!] No target. Run: scanix https://example.com")
            return 2

    try:
        url = normalize_url(raw_url)
    except ValueError as exc:
        print(f"[!] Invalid URL: {exc}")
        return 2

    if not ensure_consent(args):
        return 3

    if not args.check_ip and not confirm_authorization(url, args.yes):
        print("  Aborted.")
        return 3

    options = ScanOptions.from_namespace(args)
    options.url = url
    options.open_report = not args.no_open

    def on_event(event) -> None:
        if event.type == "module_start":
            print(f"\r  Scan {event.index}/{event.total}  {event.module:<16}", end="", flush=True)
        elif event.type == "module_done":
            print(f"\r  Scan {event.index}/{event.total}  {event.module:<16} "
                  f"{event.count:>2} findings  {event.elapsed:4.1f}s", end="", flush=True)
        elif event.type == "module_error":
            print(f"\r  Scan {event.index}/{event.total}  {event.module:<16} "
                  f"ERROR: {event.message[:70]}")
        elif event.type == "blocked":
            print(f"\r  Scan {event.index}/{event.total}  {event.module:<16} "
                  f"stopped: target is blocking requests ({event.message})")
        elif event.type == "cancelled":
            print("\n  Scan cancelled.")
        elif event.type == "log":
            print(f"\n  {event.message}")

    scanner = Scanner(options, on_event=on_event, base_dir=BASE_DIR)
    try:
        proxies = scanner.prepare_egress()
    except RuntimeError as exc:
        print(f"[!] {exc}")
        return 2
    target_ips = scanner.resolve_target(url)

    if args.check_ip:
        info = quick_egress(proxies)
        print()
        print(opsec.opsec_banner(proxies[0] if proxies else None, info))
        print()
        return 0

    formats = select_formats(args)
    options.formats = formats

    selected, unknown = resolve_modules(
        requested=options.modules,
        quick=options.quick,
        include_external=options.external,
    )
    if unknown:
        for name in unknown:
            print(f"[!] Unknown module ignored: {name}")
    if not selected:
        print("[!] No modules selected.")
        return 2

    rps, jitter, retries = options.pacing()
    egress = opsec.egress_info(proxies[0]) if proxies else {}

    print_banner()
    print(f"  Target : {url}")
    if target_ips:
        shown = ", ".join(target_ips[:3]) + (" ..." if len(target_ips) > 3 else "")
        print(f"  IPs    : {shown}")
    mode = "all" if not options.modules and not options.quick else "selected"
    print(f"  Tools  : {len(selected)} {mode}")
    if options.modules:
        print(f"           {', '.join(selected)}")
    print(f"  Pacing : {options.profile} - {rps:.1f} req/s cap, jitter {jitter:.2f}s, "
          f"{retries} retries, Retry-After cap {options.retry_after_cap:.0f}s")
    print(f"  Scope  : {url.split('://', 1)[-1].split('/', 1)[0]}"
          f"{' + subdomains' if options.allow_subdomains else ' only'}")
    if options.has_auth():
        print("  Auth   : custom credentials/headers supplied")
    if options.brute_login:
        print("  WARNING: credential testing enabled - authorized targets only")
    if proxies:
        print(opsec.opsec_banner(proxies[0], egress))
        if len(proxies) > 1:
            print(f"  Pool   : {len(proxies)} proxies, rotating per request")
        if options.rotate_on_block:
            print("  Rotate : new circuit/proxy on a block response")
    else:
        print("  OPSEC  : direct connection - target sees your real IP")
        print("  Tip    : --tor or --proxy socks5h://host:port masks egress")
    print()

    report = scanner.run()
    if report.meta.get("setup_error"):
        print(f"[!] {report.meta['setup_error']}")
        return 2

    if args.baseline:
        payload = load_baseline(args.baseline)
        if payload is None:
            report.error(f"baseline not readable: {args.baseline}")
        else:
            report.set_baseline(payload)

    report.print_console(verbose=args.verbose, full=args.full_console)

    base_output = args.output or default_report_base(url, BASE_DIR)
    written = report.export(base_output, formats)

    if written:
        labels = {fmt.key: fmt.label for fmt in REPORT_FORMATS}
        print("  Reports:")
        for key, path in written.items():
            print(f"    {labels.get(key, key.upper()):<12} {path}")

    if "html" in written and not args.no_open and sys.stdout.isatty():
        try:
            webbrowser.open(Path(written["html"]).resolve().as_uri())
            print("    HTML report opened in your browser.")
        except Exception:
            pass

    print()
    if args.fail_on != "none":
        cutoff = SEVERITY_ORDER[args.fail_on.upper()]
        triggered = [f for f in report.findings
                     if SEVERITY_ORDER.get(f.severity, 9) <= cutoff]
        if triggered:
            print(f"  Gate   : failed - {len(triggered)} finding(s) at or above "
                  f"{args.fail_on.upper()}")
            return 1
        print(f"  Gate   : passed - no findings at or above {args.fail_on.upper()}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\n  Interrupted.")
        raise SystemExit(130)
