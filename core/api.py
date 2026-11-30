"""
Public API for the SCANIX desktop UI.

Typical flow:

    from core.api import Scanner, ScanOptions, catalog

    options = ScanOptions(url="https://example.com")
    scanner = Scanner(options, on_event=handle_event)
    report = scanner.run()
    paths = report.export("reports/my-site", ["html", "txt", "csv", "xlsx", "docx"])

Run Scanner in a worker thread. Send ScanEvent objects to the UI thread through
a queue; never call Tk/Qt widgets directly from the worker thread.
"""
from __future__ import annotations

import os

from .arsenal import (
    ARSENAL_TOOLS,
    CATEGORIES as ARSENAL_CATEGORIES,
    ArsenalTool,
    arsenal_status,
    arsenal_summary,
    get_tool as get_arsenal_tool,
    resolve_category as resolve_arsenal_category,
)
from .catalog import (
    EXTERNAL_TOOLS,
    MODULE_CATEGORIES,
    MODULE_CHOICES,
    PROFILE_CHOICES,
    REPORT_CHOICES,
    SCAN_OPTIONS,
    SEVERITY_CHOICES,
    catalog,
    external_tools_status,
)
from .options import ScanOptions
from .registry import (
    DEFAULT_MODULES,
    MODULES,
    MODULE_SPECS,
    PROFILES,
    QUICK_MODULES,
    get_spec,
    known_modules,
    resolve_modules,
)
from .report import (
    DEFAULT_FORMATS,
    REPORT_FORMATS,
    Finding,
    Report,
    ReportFormat,
)
from .scanner import ScanEvent, Scanner, quick_egress
from .util import default_report_base, normalize_url


def run_scan(url: str, on_event=None, **option_kwargs) -> Report:
    """Run one scan with keyword overrides and return the Report."""
    options = ScanOptions(url=url, **option_kwargs)
    return Scanner(options, on_event=on_event).run()


def scan_and_export(
    url: str,
    base_path: str | None = None,
    formats=None,
    on_event=None,
    base_dir: str | None = None,
    **option_kwargs,
) -> tuple[Report, dict[str, str]]:
    """Run a scan and write the selected report files."""
    options = ScanOptions(url=url, **option_kwargs)
    report = Scanner(options, on_event=on_event, base_dir=base_dir).run()
    if report.meta.get("setup_error"):
        return report, {}
    root = base_dir or os.getcwd()
    base = base_path or default_report_base(options.url, root)
    return report, report.export(base, formats or options.formats)


__all__ = [
    "ARSENAL_CATEGORIES",
    "ARSENAL_TOOLS",
    "ArsenalTool",
    "DEFAULT_FORMATS",
    "DEFAULT_MODULES",
    "EXTERNAL_TOOLS",
    "Finding",
    "MODULE_CATEGORIES",
    "MODULE_CHOICES",
    "MODULES",
    "MODULE_SPECS",
    "PROFILES",
    "PROFILE_CHOICES",
    "QUICK_MODULES",
    "REPORT_CHOICES",
    "REPORT_FORMATS",
    "Report",
    "ReportFormat",
    "SCAN_OPTIONS",
    "SEVERITY_CHOICES",
    "ScanEvent",
    "ScanOptions",
    "Scanner",
    "arsenal_status",
    "arsenal_summary",
    "catalog",
    "default_report_base",
    "external_tools_status",
    "get_arsenal_tool",
    "get_spec",
    "known_modules",
    "normalize_url",
    "quick_egress",
    "resolve_arsenal_category",
    "resolve_modules",
    "run_scan",
    "scan_and_export",
]
