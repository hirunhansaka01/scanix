"""
SCANIX - finding model and report rendering (console / JSON / HTML).
"""
from __future__ import annotations

import csv
import json
import os
import textwrap
import time
import zipfile
from dataclasses import dataclass, field, asdict
from typing import Iterable
from xml.sax.saxutils import escape as _xml_escape

from .config import APP_NAME, APP_TAGLINE, AUTHOR, VERSION

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 5, "LOW": 2, "INFO": 0}

GRADES = (
    (90, "A", "Hardened"),
    (80, "B", "Solid"),
    (65, "C", "Needs work"),
    (45, "D", "Weak"),
    (0, "F", "Exposed"),
)


@dataclass(frozen=True)
class ReportFormat:
    """One selectable export format; the UI uses this catalogue directly."""
    key: str
    label: str
    description: str
    default: bool = True


REPORT_FORMATS: tuple[ReportFormat, ...] = (
    ReportFormat("html", "HTML", "Interactive report for reading and sharing", True),
    ReportFormat("txt", "Text", "Plain text for notes, chat and tickets", True),
    ReportFormat("csv", "CSV", "One row per finding; opens in Excel or Sheets", True),
    ReportFormat("xlsx", "Excel (.xlsx)", "Formatted workbook with a summary and findings sheet", True),
    ReportFormat("docx", "Word (.docx)", "Formatted document for reports and clients", True),
    ReportFormat("json", "JSON", "Machine-readable output for automation", True),
    ReportFormat("md", "Markdown", "For wikis, README files and issue trackers", False),
    ReportFormat("sarif", "SARIF", "CI and code-scanning integration", False),
)

DEFAULT_FORMATS: tuple[str, ...] = tuple(f.key for f in REPORT_FORMATS if f.default)

_FORMAT_ALIASES = {
    "word": "docx",
    "excel": "xlsx",
    "spreadsheet": "xlsx",
    "text": "txt",
    "markdown": "md",
}

COLORS = {
    "CRITICAL": "\033[95m",
    "HIGH": "\033[91m",
    "MEDIUM": "\033[93m",
    "LOW": "\033[94m",
    "INFO": "\033[90m",
    "RESET": "\033[0m",
    "BOLD": "\033[1m",
    "DIM": "\033[2m",
    "GREEN": "\033[92m",
    "CYAN": "\033[96m",
}

HTML_CSS = """
:root {
  color-scheme: dark;
  --bg: #121316; --bg-deep: #0d0e11; --panel: #1b1b1f; --panel-2: #24252a;
  --border: #2b2c33; --border-hi: #3b3c45;
  --text: #e3e2e6; --muted: #8b8d98; --dim: #656772;
  --accent: #ff6b2b; --peach: #ffb59a; --cyan: #71d2ff; --green: #8de2a8;
  --critical: #ff8b82; --high: #ffad7c; --medium: #ffc857;
  --low: #71d2ff; --info: #a8abb5;
}
* { box-sizing: border-box; }
html { min-height: 100%; background: var(--bg); }
body {
  margin: 0; min-height: 100vh; color: var(--text);
  background:
    radial-gradient(1100px 520px at 10% -10%, rgba(255,107,43,.10), transparent 60%),
    radial-gradient(900px 480px at 100% 0%, rgba(113,210,255,.055), transparent 55%),
    var(--bg);
  font: 15px/1.6 "Geist", "Segoe UI Variable Text", "Segoe UI", system-ui, -apple-system, sans-serif;
  -webkit-font-smoothing: antialiased;
}
.wrap { width: min(1040px, 100%); margin: 0 auto; padding: 42px 26px 80px; }
.topline {
  display: flex; align-items: center; justify-content: space-between; gap: 16px;
  padding-bottom: 18px; margin-bottom: 34px; border-bottom: 1px solid var(--border);
}
.brand-lockup { display: flex; align-items: center; gap: 11px; }
.logo {
  width: 32px; height: 32px; display: grid; place-items: center; border-radius: 4px;
  color: #1a0d07; background: var(--accent); font-size: 16px; font-weight: 800;
  letter-spacing: -.04em;
  box-shadow: 0 0 0 1px rgba(255,107,43,.30), 0 0 26px rgba(255,107,43,.16);
}
.brand-text .name { font-size: 14px; font-weight: 700; letter-spacing: .17em; line-height: 1.1; }
.brand-text .tag {
  margin-top: 3px; font-size: 9px; letter-spacing: .15em;
  text-transform: uppercase; color: var(--muted);
}
.topnote {
  text-align: right; font-size: 9px; letter-spacing: .14em;
  text-transform: uppercase; color: var(--dim);
}
.topnote b {
  display: block; margin-top: 3px; color: var(--muted); font-size: 11px;
  letter-spacing: .04em; text-transform: none; font-weight: 500;
}
.eyebrow {
  color: var(--accent); font-size: 10px; font-weight: 700;
  letter-spacing: .2em; text-transform: uppercase; margin-bottom: 10px;
}
h1 {
  margin: 0 0 8px; font-size: clamp(26px, 3.4vw, 40px); line-height: 1.08;
  letter-spacing: -.025em; font-weight: 700; word-break: break-word;
}
.subtitle { color: var(--muted); font-size: 13px; max-width: 780px; }
.meta {
  display: grid; grid-template-columns: 1.35fr .9fr .55fr .75fr;
  gap: 8px; margin: 28px 0 14px;
}
.meta > div {
  min-width: 0; padding: 12px 14px; border: 1px solid var(--border);
  border-radius: 4px; background: linear-gradient(180deg, rgba(255,255,255,.015), transparent), var(--panel);
}
.meta .k {
  display: block; color: var(--dim); font-size: 9px; font-weight: 700;
  letter-spacing: .16em; text-transform: uppercase; margin-bottom: 4px;
}
.meta .v { color: var(--text); font-size: 12px; overflow-wrap: anywhere; }
.meta .v b { font-weight: 600; }
.scorecard {
  display: flex; align-items: center; gap: 22px; padding: 20px 22px; margin: 12px 0 16px;
  background: linear-gradient(135deg, rgba(255,107,43,.07), transparent 55%), var(--panel);
  border: 1px solid var(--border); border-left: 3px solid var(--accent); border-radius: 4px;
}
.scorecard.grade-a { border-left-color: var(--cyan); }
.scorecard.grade-b { border-left-color: var(--green); }
.scorecard.grade-c { border-left-color: var(--medium); }
.scorecard.grade-d { border-left-color: var(--high); }
.scorecard.grade-f { border-left-color: var(--critical); }
.scorecard.incomplete { border-left-color: var(--medium); }
.score-letter {
  width: 68px; height: 68px; flex: 0 0 68px; display: grid; place-items: center;
  border-radius: 4px; background: var(--bg-deep); border: 1px solid var(--border-hi);
  color: var(--accent); font-size: 36px; font-weight: 800; line-height: 1;
  letter-spacing: -.04em;
}
.grade-a .score-letter { color: var(--cyan); }
.grade-b .score-letter { color: var(--green); }
.grade-c .score-letter { color: var(--medium); }
.grade-d .score-letter { color: var(--high); }
.grade-f .score-letter { color: var(--critical); }
.incomplete .score-letter { color: var(--medium); }
.score-value { font-size: 34px; font-weight: 700; letter-spacing: -.035em; line-height: 1.05; }
.score-value span { color: var(--muted); font-size: 16px; font-weight: 500; letter-spacing: 0; }
.score-value .score-pct { color: var(--peach); font-size: 17px; margin-left: 2px; }
.score-label { margin-top: 5px; color: var(--text); font-size: 13px; }
.score-sub { margin-top: 3px; color: var(--dim); font-size: 11px; }
.stats {
  display: grid; grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 8px; margin: 0 0 32px;
}
.stat {
  padding: 12px 12px 11px; background: var(--panel);
  border: 1px solid var(--border); border-radius: 4px;
}
.stat .n {
  display: block; font-size: 24px; line-height: 1; font-weight: 700;
  letter-spacing: -.03em;
}
.stat .l {
  display: block; margin-top: 7px; color: var(--dim); font-size: 9px;
  font-weight: 700; letter-spacing: .14em; text-transform: uppercase;
}
.stat.sev-critical .n { color: var(--critical); }
.stat.sev-high .n { color: var(--high); }
.stat.sev-medium .n { color: var(--medium); }
.stat.sev-low .n { color: var(--low); }
.stat.sev-info .n { color: var(--info); }
.finding {
  position: relative; padding: 17px 19px; margin-bottom: 10px;
  background: var(--panel); border: 1px solid var(--border);
  border-left: 2px solid var(--info); border-radius: 4px;
}
.finding.sev-critical { border-left-color: var(--critical); }
.finding.sev-high { border-left-color: var(--high); }
.finding.sev-medium { border-left-color: var(--medium); }
.finding.sev-low { border-left-color: var(--low); }
.finding header {
  display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 7px;
}
.pill {
  display: inline-flex; padding: 2px 7px; border: 1px solid currentColor;
  border-radius: 3px; background: var(--bg-deep); color: var(--info);
  font-size: 9px; font-weight: 700; letter-spacing: .12em;
}
.sev-critical .pill { color: var(--critical); }
.sev-high .pill { color: var(--high); }
.sev-medium .pill { color: var(--medium); }
.sev-low .pill { color: var(--low); }
.mod { color: var(--muted); font-size: 9px; font-weight: 600; letter-spacing: .14em; text-transform: uppercase; }
.conf {
  margin-left: auto; color: var(--dim); border: 1px solid var(--border-hi);
  border-radius: 3px; padding: 2px 6px; font-size: 9px;
  letter-spacing: .1em; text-transform: uppercase;
}
.finding h3 { margin: 0 0 7px; font-size: 16px; line-height: 1.35; letter-spacing: -.01em; }
.finding p { margin: 5px 0; color: #b8b9c2; font-size: 13px; }
.finding .url {
  color: var(--muted); font: 11px/1.5 "Geist Mono", Consolas, monospace;
  word-break: break-all;
}
.refs { display: flex; flex-wrap: wrap; gap: 6px 12px; padding-top: 4px; }
.refs a { color: var(--cyan); font-size: 11px; text-decoration: none; word-break: break-all; }
.refs a:hover { text-decoration: underline; }
.evidence {
  margin: 8px 0 6px; padding: 10px 12px; max-height: 220px; overflow: auto;
  background: var(--bg-deep); border: 1px solid var(--border); border-radius: 4px;
  color: #a8abb5; font: 11px/1.55 "Geist Mono", Consolas, monospace;
  white-space: pre-wrap; word-break: break-word;
}
.fix {
  color: var(--green) !important; padding-left: 10px;
  border-left: 1px solid rgba(141,226,168,.35);
}
.empty { color: var(--green); padding: 16px 18px; border: 1px solid var(--border); border-radius: 4px; background: var(--bg-deep); font-size: 13px; }
.notes {
  margin-top: 34px; padding: 15px 17px; border: 1px solid var(--border);
  border-radius: 4px; background: var(--bg-deep); color: var(--muted); font-size: 12px;
}
.notes strong { color: var(--text); font-size: 10px; letter-spacing: .14em; text-transform: uppercase; }
.notes ul { margin: 8px 0 0; padding-left: 18px; }
.notes li { margin-bottom: 4px; }
footer {
  margin-top: 42px; padding-top: 18px; border-top: 1px solid var(--border);
  color: var(--dim); font-size: 11px; line-height: 1.7;
}
footer b { color: var(--muted); font-weight: 500; }
@media (max-width: 720px) {
  .wrap { padding: 28px 16px 56px; }
  .topline { align-items: flex-start; }
  .topnote { display: none; }
  .meta { grid-template-columns: 1fr; }
  .stats { grid-template-columns: repeat(3, 1fr); }
  .scorecard { gap: 14px; padding: 16px; }
  .score-letter { width: 54px; height: 54px; flex-basis: 54px; font-size: 28px; }
  .score-value { font-size: 27px; }
  .finding { padding: 14px; }
}
"""


def enable_ansi() -> None:
    """Enable ANSI escape handling on Windows consoles."""
    if os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        for handle in (-11, -12):  # stdout, stderr
            kernel32.SetConsoleMode(kernel32.GetStdHandle(handle), 7)
    except Exception:
        pass


@dataclass
class Finding:
    module: str
    title: str
    severity: str
    detail: str = ""
    evidence: str = ""
    remediation: str = ""
    url: str = ""
    category: str = ""
    confidence: str = "firm"          # firm | likely | possible
    references: list[str] = field(default_factory=list)

    def key(self) -> tuple:
        return (self.module, self.title, self.url, self.evidence)

    def fingerprint(self) -> tuple:
        return (self.module, self.title, self.url)

    def to_dict(self) -> dict:
        return asdict(self)


class Report:
    def __init__(self, target: str, started: float | None = None, redact: bool = False):
        self.target = target
        self.started = started or time.time()
        self.redact = redact
        self.findings: list[Finding] = []
        self.module_status: dict[str, str] = {}
        self.errors: list[str] = []
        self.meta: dict = {}
        self.baseline: dict | None = None

    # ------------------------------------------------------------------
    def add(self, finding: Finding) -> None:
        if self.redact:
            from .opsec import redact as _redact
            finding.detail = _redact(finding.detail)
            finding.evidence = _redact(finding.evidence)
        existing = {f.key() for f in self.findings}
        if finding.key() not in existing:
            self.findings.append(finding)

    def extend(self, findings: Iterable[Finding]) -> None:
        for f in findings:
            self.add(f)

    def mark(self, module: str, status: str) -> None:
        self.module_status[module] = status

    def error(self, message: str) -> None:
        self.errors.append(message)

    # ------------------------------------------------------------------
    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.module, f.title),
        )

    def counts(self) -> dict[str, int]:
        out = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def risk_score(self) -> int:
        """0-100 crude exposure score - higher is worse."""
        score = sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in self.findings)
        return min(100, score)

    def grade(self) -> tuple[str, str, int]:
        """Return (letter, label, security_percent)."""
        percent = max(0, 100 - self.risk_score())
        for threshold, letter, label in GRADES:
            if percent >= threshold:
                return letter, label, percent
        return "F", "Exposed", percent

    def elapsed(self) -> float:
        """Scan duration in seconds, including re-exported/loaded reports."""
        duration = getattr(self, "_scanix_duration", None)
        if duration is None:
            duration = time.time() - self.started
        try:
            return max(0.0, float(duration))
        except (TypeError, ValueError):
            return max(0.0, time.time() - self.started)

    def incomplete_reason(self) -> str:
        """Non-empty when the scan did not finish because the target blocked it."""
        if self.meta.get("blocked"):
            reason = self.meta.get("block_reason") or "bot check"
            return f"target blocked the scan ({reason})"
        return ""

    def security_score(self) -> int | None:
        """0-100 security percentage, or None when the scan is incomplete."""
        if self.incomplete_reason():
            return None
        return self.grade()[2]

    def coverage(self) -> tuple[int, int, int]:
        """Return (completed, total, percentage) for the selected checks."""
        total = int(self.meta.get("checks_total") or 0)
        completed = int(self.meta.get("checks_completed") or 0)
        if not total:
            completed = sum(
                1 for status in self.module_status.values()
                if status in ("ok", "error", "missing")
            )
            total = len(self.module_status) or completed
        percent = round(100 * completed / total) if total else 0
        return completed, total, percent

    def coverage_text(self) -> str:
        """Human-readable coverage; old reports without metadata show n/a."""
        done, total, percent = self.coverage()
        if not total:
            return "n/a"
        return f"{done}/{total} ({percent}%)"

    def set_baseline(self, payload: dict | None) -> None:
        if not payload:
            return
        old = {
            (f.get("module", ""), f.get("title", ""), f.get("url", ""))
            for f in payload.get("findings", [])
        }
        current = {f.fingerprint() for f in self.findings}
        self.baseline = {
            "path": payload.get("_path", ""),
            "new": sorted(current - old),
            "fixed": sorted(old - current),
        }

    # ------------------------------------------------------------------
    def print_console(self, verbose: bool = False, full: bool = False, top: int = 10) -> None:
        c = COLORS
        elapsed = self.elapsed()
        print()
        print(f"{c['BOLD']}{'=' * 74}{c['RESET']}")
        print(f"{c['BOLD']}{c['CYAN']}  {APP_NAME} {c['RESET']}{c['DIM']}v{VERSION}  |  {APP_TAGLINE}  |  by {AUTHOR}{c['RESET']}")
        print(f"  Target : {self.target}")
        print(f"  Time   : {elapsed:.1f}s")
        counts = self.counts()
        letter, label, percent = self.grade()
        if self.incomplete_reason():
            grade_text = (
                f"{c['MEDIUM']}INCOMPLETE - {self.incomplete_reason()}"
                f"{c['RESET']}  |  score N/A  |  coverage {self.coverage_text()}"
            )
        else:
            grade_text = (f"{self._score_color(len(self.findings))}"
                          f"{letter}  {percent}/100 ({percent}%)  {label}{c['RESET']}")
        print(
            f"  Grade  : {grade_text}   "
            f"{c['BOLD']}{len(self.findings)} findings{c['RESET']}   "
            f"CRIT {counts['CRITICAL']} | HIGH {counts['HIGH']} | "
            f"MED {counts['MEDIUM']} | LOW {counts['LOW']} | INFO {counts['INFO']}"
        )
        if self.meta:
            rps = self.meta.get("max_rps")
            reqs = self.meta.get("requests")
            blocks = self.meta.get("blocks")
            eg = self.meta.get("egress")
            bits = []
            if rps:
                bits.append(f"{rps}/s cap")
            if reqs is not None:
                bits.append(f"{reqs} requests")
            if blocks is not None:
                bits.append(f"{blocks} blocks")
            if eg:
                bits.append(f"egress {eg}")
            if bits:
                print(f"  Traffic: " + "  |  ".join(bits))
        print(f"{c['BOLD']}{'=' * 74}{c['RESET']}")

        if not self.findings:
            print(f"\n{c['GREEN']}No findings at the configured probe depth.{c['RESET']}")
            print(f"{c['DIM']}(Absence of findings is not proof of security - "
                  f"manual review and authenticated testing still matter.){c['RESET']}")

        if self.findings and not full:
            printed = self.sorted_findings()[:max(1, top)]
            print(f"\n  {c['BOLD']}Top findings{c['RESET']} {c['DIM']}(full detail is in the report files){c['RESET']}")
            for f in printed:
                color = COLORS.get(f.severity, "")
                title = f.title
                if len(title) > 52:
                    title = title[:49] + "..."
                print(f"  {color}[{f.severity:<8}]{c['RESET']} {title} {c['DIM']}({f.module}){c['RESET']}")
            remaining = len(self.findings) - len(printed)
            if remaining > 0:
                print(f"  {c['DIM']}... and {remaining} more finding(s){c['RESET']}")
        else:
            for f in self.sorted_findings():
                color = COLORS.get(f.severity, "")
                print()
                print(f"  {color}[{f.severity:<8}]{COLORS['RESET']} {COLORS['BOLD']}{f.title}{COLORS['RESET']}")
                print(f"  {COLORS['DIM']}module: {f.module}{'  |  ' + f.url if f.url else ''}{COLORS['RESET']}")
                if f.detail:
                    self._wrap("  ", f.detail, COLORS["RESET"])
                if f.evidence and verbose:
                    self._wrap("    evidence: ", f.evidence[:400], COLORS["DIM"])
                if f.remediation:
                    self._wrap("    fix: ", f.remediation, COLORS["GREEN"])

        if self.baseline:
            new_n = len(self.baseline.get("new", []))
            fixed_n = len(self.baseline.get("fixed", []))
            print(f"\n{COLORS['DIM']}Baseline: {self.baseline.get('path') or 'previous scan'}"
                  f"  |  {new_n} new  |  {fixed_n} resolved{COLORS['RESET']}")
            for mod, title, url in self.baseline.get("new", [])[:10]:
                print(f"  {COLORS['HIGH']}+ {title}{COLORS['RESET']}")
            for mod, title, url in self.baseline.get("fixed", [])[:10]:
                print(f"  {COLORS['GREEN']}- {title}{COLORS['RESET']}")

        if self.errors:
            print(f"\n{COLORS['DIM']}Notes / skipped:{COLORS['RESET']}")
            for e in self.errors:
                print(f"  {COLORS['DIM']}- {e}{COLORS['RESET']}")

        print(f"\n{COLORS['BOLD']}{'=' * 74}{COLORS['RESET']}")

    def _score_color(self, n: int) -> str:
        s = self.risk_score()
        if s >= 60:
            return COLORS["HIGH"]
        if s >= 30:
            return COLORS["MEDIUM"]
        return COLORS["GREEN"]

    @staticmethod
    def _wrap(prefix: str, text: str, color: str) -> None:
        width = 74
        words = text.split()
        line = prefix
        first = True
        for w in words:
            if len(line) + len(w) + 1 > width:
                print(f"{color}{line}{COLORS['RESET']}")
                line = " " * len(prefix) + w + " "
                first = False
            else:
                line += w + " "
        if line.strip():
            print(f"{color}{line}{COLORS['RESET']}")

    # ------------------------------------------------------------------
    def to_dict(self) -> dict:
        """Structured, UI-friendly result of the scan."""
        letter, label, percent = self.grade()
        incomplete = self.incomplete_reason()
        done, total, cover = self.coverage()
        score = None if incomplete else percent
        return {
            "tool": APP_NAME,
            "version": VERSION,
            "author": AUTHOR,
            "tagline": APP_TAGLINE,
            "target": self.target,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "duration_seconds": round(self.elapsed(), 2),
            "risk_score": self.risk_score(),
            "risk_score_partial": bool(incomplete),
            "security_score": score,
            "security_score_percent": score,
            "grade": {
                "letter": "INCOMPLETE" if incomplete else letter,
                "label": "Incomplete" if incomplete else label,
                "score": score,
                "percent": score,
            },
            "coverage": {
                "completed": done,
                "total": total,
                "percent": cover,
                "available": total > 0,
            },
            "incomplete": incomplete or None,
            "counts": self.counts(),
            "module_status": self.module_status,
            "traffic": self.meta,
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "notes": self.errors,
            "baseline": self.baseline,
            "disclaimer": "Authorized use only. Scan systems you own or have written permission to test.",
        }

    def write_json(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2, ensure_ascii=False)

    def export(self, base_path: str, formats: Iterable[str] | None = None) -> dict[str, str]:
        """
        Write one or more report formats next to `base_path`.

        Returns {format: path}. Unknown names are ignored so a UI can pass its
        checkbox state without validation. A trailing known extension is
        stripped first, so `-o report.html` still writes report.html.
        """
        base = str(base_path)
        for ext in (".html", ".txt", ".json", ".csv", ".xlsx", ".docx", ".md", ".sarif"):
            if base.lower().endswith(ext):
                base = base[: -len(ext)]
                break

        writers = {
            "html": self.write_html,
            "txt": self.write_txt,
            "json": self.write_json,
            "csv": self.write_csv,
            "xlsx": self.write_xlsx,
            "docx": self.write_docx,
            "md": self.write_markdown,
            "sarif": self.write_sarif,
        }
        if isinstance(formats, str):
            formats = [formats]
        requested = list(DEFAULT_FORMATS if formats is None else formats)
        written: dict[str, str] = {}
        for raw in requested:
            key = _FORMAT_ALIASES.get(str(raw).strip().lower(), str(raw).strip().lower())
            writer = writers.get(key)
            if writer is None or key in written:
                continue
            path = f"{base}.{key}"
            writer(path)
            written[key] = path
        return written

    # ------------------------------------------------------------------
    def write_csv(self, path: str) -> None:
        """One row per finding. UTF-8 BOM so Excel opens it cleanly."""
        generated = time.strftime("%Y-%m-%d %H:%M:%S")
        letter, label, percent = self.grade()
        incomplete = self.incomplete_reason()
        grade = ("INCOMPLETE" if incomplete
                 else f"{letter} ({percent}/100, {label})")
        score = "N/A" if incomplete else str(percent)
        score_pct = "N/A" if incomplete else f"{percent}%"
        risk = "N/A" if incomplete else str(self.risk_score())
        coverage = self.coverage_text()
        with open(path, "w", encoding="utf-8-sig", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow([
                "Product", "Author", "Scan Target", "Scan Date", "Grade",
                "Scan Status", "Security Score", "Score Percent", "Risk Score",
                "Coverage", "#", "Severity", "Module", "Title", "URL",
                "Confidence", "Category", "Detail", "Evidence", "Remediation",
                "References",
            ])
            for index, f in enumerate(self.sorted_findings(), 1):
                writer.writerow([
                    APP_NAME, _csv_safe(AUTHOR), _csv_safe(self.target),
                    _csv_safe(generated), _csv_safe(grade),
                    "INCOMPLETE" if incomplete else "Complete",
                    score, score_pct, risk, coverage,
                    index, f.severity, _csv_safe(f.module), _csv_safe(f.title),
                    _csv_safe(f.url), _csv_safe(f.confidence), _csv_safe(f.category),
                    _csv_safe(f.detail), _csv_safe(f.evidence),
                    _csv_safe(f.remediation), _csv_safe(" | ".join(f.references)),
                ])

    # ------------------------------------------------------------------
    def write_xlsx(self, path: str) -> None:
        """Native Excel workbook: Summary + Findings sheets, no dependencies."""
        generated = time.strftime("%Y-%m-%d %H:%M:%S")
        letter, label, percent = self.grade()
        incomplete = self.incomplete_reason()
        grade = ("INCOMPLETE" if incomplete
                 else f"{letter} ({percent}/100, {label})")
        score = "N/A" if incomplete else f"{percent}/100 ({percent}%)"
        score_pct = "N/A" if incomplete else f"{percent}%"
        risk = "N/A" if incomplete else f"{self.risk_score()}/100"
        coverage = self.coverage_text()

        summary_rows: list[list[tuple[str, int]]] = [
            [(f"{APP_NAME} Security Report", 2)],
            [(f"{APP_TAGLINE} by {AUTHOR}", 0)],
            [],
            [("Target", 1), (self.target, 0)],
            [("Generated", 1), (generated, 0)],
            [("Duration", 1), (f"{self.elapsed():.1f}s", 0)],
            [("Status", 1), ("INCOMPLETE" if incomplete else "Complete", 0)],
            [("Grade", 1), (grade, 0)],
            [("Security score", 1), (score, 0)],
            [("Risk score", 1), (risk, 0)],
            [("Coverage", 1), (coverage, 0)],
            [("Findings", 1), (str(len(self.findings)), 0)],
        ]
        for name, count in self.counts().items():
            summary_rows.append([(name.title(), 1), (str(count), 0)])
        if incomplete:
            summary_rows.append([("Incomplete reason", 1), (incomplete, 0)])
        summary_rows.append([])
        summary_rows.append([("Module", 1), ("Status", 1)])
        for name, status in sorted(self.module_status.items()):
            summary_rows.append([(name, 0), (status, 0)])
        if self.errors:
            summary_rows.append([])
            summary_rows.append([("Notes / skipped", 1)])
            for note in self.errors:
                summary_rows.append([(note, 0)])

        headers = [
            "Scan Target", "Scan Date", "Grade", "Scan Status",
            "Security Score", "Score Percent", "Risk Score", "Coverage",
            "#", "Severity", "Module", "Title", "URL", "Confidence",
            "Category", "Detail", "Evidence", "Remediation", "References",
        ]
        finding_rows: list[list[tuple[str, int]]] = [[(h, 1) for h in headers]]
        for index, f in enumerate(self.sorted_findings(), 1):
            sev_style = {
                "CRITICAL": 3, "HIGH": 4, "MEDIUM": 5, "LOW": 6, "INFO": 7,
            }.get(f.severity, 0)
            finding_rows.append([
                (self.target, 0), (generated, 0), (grade, 0),
                ("INCOMPLETE" if incomplete else "Complete", 0),
                (score, 0), (score_pct, 0), (risk, 0),
                (coverage, 0), (str(index), 0),
                (f.severity, sev_style), (f.module, 0), (f.title, 0), (f.url, 0),
                (f.confidence, 0), (f.category, 0), (f.detail, 0), (f.evidence, 0),
                (f.remediation, 0), (" | ".join(f.references), 0),
            ])

        parts = {
            "[Content_Types].xml": _XLSX_CONTENT_TYPES,
            "_rels/.rels": _XLSX_ROOT_RELS,
            "xl/workbook.xml": _XLSX_WORKBOOK,
            "xl/_rels/workbook.xml.rels": _XLSX_WORKBOOK_RELS,
            "xl/styles.xml": _XLSX_STYLES,
            "xl/worksheets/sheet1.xml": _xlsx_sheet(summary_rows, widths=(24, 70)),
            "xl/worksheets/sheet2.xml": _xlsx_sheet(
                finding_rows,
                widths=(26, 19, 22, 13, 14, 12, 11, 14, 5, 11, 15, 42, 38, 11, 14, 60, 60, 55, 35),
                freeze=True,
            ),
        }
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, data in parts.items():
                zf.writestr(name, data)

    # ------------------------------------------------------------------
    def write_docx(self, path: str) -> None:
        """Word document with the full findings, built without dependencies."""
        document = _docx_document(self)
        parts = {
            "[Content_Types].xml": _DOCX_CONTENT_TYPES,
            "_rels/.rels": _DOCX_ROOT_RELS,
            "word/document.xml": document,
            "word/styles.xml": _DOCX_STYLES,
            "word/_rels/document.xml.rels": _DOCX_DOCUMENT_RELS,
            "docProps/core.xml": _docx_core_props(self.target),
            "docProps/app.xml": _DOCX_APP_PROPS,
        }
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, data in parts.items():
                zf.writestr(name, data)

    # ------------------------------------------------------------------
    def write_markdown(self, path: str) -> None:
        letter, label, percent = self.grade()
        counts = self.counts()
        incomplete = self.incomplete_reason()
        coverage = self.coverage_text()
        lines = [
            f"# {APP_NAME} report - {self.target}",
            "",
            f"**{APP_TAGLINE} by {AUTHOR}**",
            "",
            f"- **Generated:** {time.strftime('%Y-%m-%d %H:%M:%S')}",
            f"- **Duration:** {self.elapsed():.1f}s",
        ]
        if incomplete:
            lines += [
                f"- **Grade:** INCOMPLETE - {incomplete}",
                "- **Security score:** N/A (scan incomplete)",
                f"- **Coverage:** {coverage}",
            ]
        else:
            lines += [
                f"- **Grade:** {letter} ({percent}/100, {label})",
                f"- **Security score:** {percent}/100 ({percent}%) - higher is safer",
                f"- **Risk score:** {self.risk_score()}/100 - higher is worse",
                f"- **Coverage:** {coverage}",
            ]
        lines += [
            f"- **Findings:** {len(self.findings)} "
            f"(CRIT {counts['CRITICAL']} | HIGH {counts['HIGH']} | "
            f"MED {counts['MEDIUM']} | LOW {counts['LOW']} | INFO {counts['INFO']})",
            "",
            "## Findings",
            "",
        ]
        if not self.findings:
            lines.append("_No findings at the configured probe depth._")
        for index, f in enumerate(self.sorted_findings(), 1):
            lines += [
                f"### {index}. [{f.severity}] {f.title}",
                "",
                f"- **Module:** `{f.module}`",
            ]
            if f.url:
                lines.append(f"- **URL:** {f.url}")
            if f.confidence:
                lines.append(f"- **Confidence:** {f.confidence}")
            if f.detail:
                lines += ["", f.detail]
            if f.evidence:
                lines += ["", "**Evidence:**", "", "```", str(f.evidence), "```"]
            if f.remediation:
                lines += ["", f"**Fix:** {f.remediation}"]
            if f.references:
                lines += ["", "**References:** " + ", ".join(f.references)]
            lines.append("")
        if self.errors:
            lines += ["## Notes / skipped", ""]
            lines += [f"- {e}" for e in self.errors]
            lines.append("")
        lines += [
            "---",
            f"{APP_NAME} by {AUTHOR} - authorized use only.",
            "Scan systems you own or have written permission to test.",
            "",
        ]
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))

    def write_txt(self, path: str) -> None:
        """Plain-text report that stays readable outside a terminal."""
        letter, label, percent = self.grade()
        counts = self.counts()
        lines: list[str] = []
        rule = "=" * 78
        thin = "-" * 78
        lines.append(rule)
        lines.append(f"  {APP_NAME} {VERSION} - {APP_TAGLINE}")
        lines.append(f"  by {AUTHOR}")
        lines.append(rule)
        lines.append(f"  Target      : {self.target}")
        lines.append(f"  Generated   : {time.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"  Duration    : {self.elapsed():.1f}s")
        incomplete = self.incomplete_reason()
        if incomplete:
            lines.append(f"  Grade       : INCOMPLETE - {incomplete}")
            lines.append("  Security    : N/A (scan incomplete)")
            lines.append(f"  Coverage    : {self.coverage_text()}")
        else:
            lines.append(f"  Grade       : {letter} - {percent}/100 ({label})")
            lines.append(f"  Security    : {percent}/100 ({percent}%) - higher is safer")
            lines.append(f"  Risk score  : {self.risk_score()}/100 - higher is worse")
            lines.append(f"  Coverage    : {self.coverage_text()}")
        lines.append(f"  Findings    : {len(self.findings)}  "
                     f"(CRIT {counts['CRITICAL']} | HIGH {counts['HIGH']} | "
                     f"MED {counts['MEDIUM']} | LOW {counts['LOW']} | INFO {counts['INFO']})")
        if self.meta:
            bits = []
            if self.meta.get("max_rps"):
                bits.append(f"{self.meta['max_rps']}/s cap")
            if self.meta.get("requests") is not None:
                bits.append(f"{self.meta['requests']} requests")
            if self.meta.get("blocks") is not None:
                bits.append(f"{self.meta['blocks']} blocks")
            if self.meta.get("egress"):
                bits.append(f"egress {self.meta['egress']}")
            if bits:
                lines.append("  Traffic     : " + " | ".join(bits))
        lines.append(rule)
        lines.append("")
        lines.append("  SUMMARY")
        lines.append(thin)
        if not self.findings:
            lines.append("  No findings at the configured probe depth.")
            lines.append("  Absence of findings is not proof of security; authenticated")
            lines.append("  testing and manual review still matter.")
        else:
            for f in self.sorted_findings():
                lines.append(f"  [{f.severity:<8}] {f.title}  ({f.module})")
        lines.append("")

        if self.findings:
            lines.append("  FINDINGS")
            lines.append(rule)
            for index, f in enumerate(self.sorted_findings(), 1):
                lines.append("")
                lines.append(f"  {index}. [{f.severity}] {f.title}")
                lines.append(thin)
                lines.append(f"     Module    : {f.module}")
                if f.url:
                    lines.append(f"     URL       : {f.url}")
                if f.confidence and f.confidence != "firm":
                    lines.append(f"     Confidence: {f.confidence}")
                if f.detail:
                    for i, l in enumerate(textwrap.wrap(f.detail, 90)):
                        prefix = "     Detail    : " if i == 0 else "                 "
                        lines.append(prefix + l)
                if f.evidence:
                    lines.append("     Evidence  :")
                    for l in str(f.evidence).splitlines():
                        for w in textwrap.wrap(l, 86) or [""]:
                            lines.append(f"       {w}")
                if f.remediation:
                    for i, l in enumerate(textwrap.wrap(f.remediation, 90)):
                        prefix = "     Fix       : " if i == 0 else "                 "
                        lines.append(prefix + l)
                if f.references:
                    lines.append(f"     Refs      : {', '.join(f.references)}")
            lines.append("")

        if self.baseline:
            new_n = len(self.baseline.get("new", []))
            fixed_n = len(self.baseline.get("fixed", []))
            lines.append(thin)
            lines.append(f"  BASELINE: {new_n} new, {fixed_n} resolved")
            for _mod, title, _url in self.baseline.get("new", [])[:20]:
                lines.append(f"    + {title}")
            for _mod, title, _url in self.baseline.get("fixed", [])[:20]:
                lines.append(f"    - {title}")
            lines.append("")

        if self.errors:
            lines.append("  NOTES / SKIPPED")
            lines.append(thin)
            for e in self.errors:
                for l in textwrap.wrap(str(e), 90):
                    lines.append(f"    - {l}")
            lines.append("")

        if self.module_status:
            lines.append("  MODULE STATUS")
            lines.append(thin)
            for name, status in sorted(self.module_status.items()):
                lines.append(f"    {name:<14} {status}")
            lines.append("")

        lines.append(rule)
        lines.append(f"  {APP_NAME} v{VERSION} by {AUTHOR} - authorized security assessment.")
        lines.append(f"  Generated for {self.target}. Handle as confidential.")
        lines.append("  Use only on systems you own or have written permission to test.")
        lines.append(rule)
        lines.append("")

        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))

    def write_sarif(self, path: str) -> None:
        """Write a SARIF 2.1.0 log for CI / code scanning dashboards."""
        rules: dict[str, dict] = {}
        results = []
        for f in self.sorted_findings():
            rule_id = f"{f.module}/{_slug(f.title)}"
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.detail or f.title},
                    "help": {"text": f.remediation} if f.remediation else {"text": ""},
                    "properties": {"severity": f.severity, "confidence": f.confidence},
                }
            level = "error" if f.severity in ("CRITICAL", "HIGH") else (
                "warning" if f.severity == "MEDIUM" else "note"
            )
            results.append({
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{f.title}: {f.detail or f.evidence or ''}".strip()},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.url or self.target},
                    }
                }],
                "properties": {"module": f.module, "severity": f.severity},
            })
        letter, label, percent = self.grade()
        incomplete = self.incomplete_reason()
        done, total, cover = self.coverage()
        payload = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": APP_NAME,
                    "fullName": f"{APP_NAME} by {AUTHOR}",
                    "organization": AUTHOR,
                    "version": VERSION,
                    "informationUri": "https://github.com/",
                    "rules": list(rules.values()),
                }},
                "properties": {
                    "grade": "INCOMPLETE" if incomplete else letter,
                    "securityScore": None if incomplete else percent,
                    "riskScore": None if incomplete else self.risk_score(),
                    "riskScorePartial": bool(incomplete),
                    "coverageCompleted": done,
                    "coverageTotal": total,
                    "coveragePercent": cover,
                    "incomplete": incomplete or None,
                },
                "results": results,
            }],
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)

    def write_html(self, path: str) -> None:
        rows = []
        for f in self.sorted_findings():
            conf = f'<span class="conf">{_esc(f.confidence)}</span>' if f.confidence and f.confidence != "firm" else ""
            refs = ""
            if f.references:
                refs = '<p class="refs">' + " &middot; ".join(
                    f'<a href="{_esc(r)}" rel="noreferrer noopener">{_esc(r)}</a>'
                    for r in f.references
                ) + "</p>"
            rows.append(f"""
      <article class="finding sev-{f.severity.lower()}">
        <header>
          <span class="pill">{f.severity}</span>
          <span class="mod">{f.module}</span>
          {conf}
        </header>
        <h3>{_esc(f.title)}</h3>
        {f'<p class="url">{_esc(f.url)}</p>' if f.url else ''}
        <p>{_esc(f.detail)}</p>
        {f'<pre class="evidence">{_esc(f.evidence)}</pre>' if f.evidence else ''}
        {f'<p class="fix"><strong>Fix:</strong> {_esc(f.remediation)}</p>' if f.remediation else ''}
        {refs}
      </article>""")

        counts = self.counts()
        notes = "".join(f"<li>{_esc(e)}</li>" for e in self.errors)
        letter, label, percent = self.grade()
        incomplete = self.incomplete_reason()
        coverage = self.coverage_text()
        if incomplete:
            grade_html = f"INCOMPLETE &mdash; {_esc(incomplete)}"
            scorecard = f"""
  <div class="scorecard incomplete">
    <div class="score-letter">!</div>
    <div class="score-main">
      <div class="score-value">Score N/A</div>
      <div class="score-label">INCOMPLETE &mdash; {_esc(incomplete)}</div>
      <div class="score-sub">Coverage {coverage} &middot; not a final grade</div>
    </div>
  </div>"""
        else:
            grade_html = f"{letter} &mdash; {percent}/100 ({_esc(label)})"
            scorecard = f"""
  <div class="scorecard grade-{letter.lower()}">
    <div class="score-letter">{letter}</div>
    <div class="score-main">
      <div class="score-value">{percent}<span>/100</span> <span class="score-pct">{percent}%</span></div>
      <div class="score-label">{_esc(label)} &middot; higher is safer</div>
      <div class="score-sub">Risk score {self.risk_score()}/100 &middot; coverage {coverage}</div>
    </div>
  </div>"""
        duration = self.elapsed()
        generated = time.strftime('%Y-%m-%d %H:%M:%S')
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="author" content="{_esc(AUTHOR)}">
<meta name="generator" content="{APP_NAME} {VERSION}">
<title>{APP_NAME} - {_esc(self.target)}</title>
<style>{HTML_CSS}</style>
</head>
<body>
<div class="wrap">
  <div class="topline">
    <div class="brand-lockup">
      <div class="logo">S</div>
      <div class="brand-text">
        <div class="name">{APP_NAME}</div>
        <div class="tag">Security assessment</div>
      </div>
    </div>
    <div class="topnote">Engine<b>{APP_NAME} v{VERSION}</b></div>
  </div>
  <div class="eyebrow">Assessment report</div>
  <h1>{_esc(self.target)}</h1>
  <div class="subtitle">{APP_TAGLINE} &middot; Prepared by {_esc(AUTHOR)}</div>
  <div class="meta">
    <div><span class="k">Target</span><span class="v"><b>{_esc(self.target)}</b></span></div>
    <div><span class="k">Generated</span><span class="v">{generated}</span></div>
    <div><span class="k">Duration</span><span class="v">{duration:.1f}s</span></div>
    <div><span class="k">Grade</span><span class="v"><b>{grade_html}</b></span></div>
  </div>
  {scorecard}
  <div class="stats">
    <div class="stat sev-critical"><span class="n">{counts['CRITICAL']}</span><span class="l">Critical</span></div>
    <div class="stat sev-high"><span class="n">{counts['HIGH']}</span><span class="l">High</span></div>
    <div class="stat sev-medium"><span class="n">{counts['MEDIUM']}</span><span class="l">Medium</span></div>
    <div class="stat sev-low"><span class="n">{counts['LOW']}</span><span class="l">Low</span></div>
    <div class="stat sev-info"><span class="n">{counts['INFO']}</span><span class="l">Info</span></div>
    <div class="stat"><span class="n">{len(self.findings)}</span><span class="l">Total</span></div>
  </div>
  {''.join(rows) if rows else '<div class="empty">No findings at the configured probe depth.</div>'}
  {f'<div class="notes"><strong>Notes / skipped</strong><ul>{notes}</ul></div>' if notes else ''}
  <footer><b>{APP_NAME}</b> v{VERSION} by {_esc(AUTHOR)} &mdash; authorized security assessment of {_esc(self.target)}.<br>
  Use only on systems you own or have written permission to test. Reports may contain sensitive data.</footer>
</div>
</body>
</html>"""
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(html)


def _esc(text: str) -> str:
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _slug(text: str) -> str:
    out = "".join(c.lower() if c.isalnum() else "-" for c in str(text))
    while "--" in out:
        out = out.replace("--", "-")
    return out.strip("-")[:80] or "finding"


def _csv_safe(value) -> str:
    """Stop spreadsheet formula injection from scanned page content."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _xml_text(value) -> str:
    text = "" if value is None else str(value)
    text = "".join(
        c for c in text
        if c in "\t\n\r" or ord(c) >= 0x20
    )
    return _xml_escape(text)


def _xlsx_col(index: int) -> str:
    out = ""
    index = max(1, index)
    while index:
        index, rem = divmod(index - 1, 26)
        out = chr(65 + rem) + out
    return out


def _xlsx_cell(ref: str, value, style: int = 0) -> str:
    return (f'<c r="{ref}" s="{style}" t="inlineStr"><is><t xml:space="preserve">'
            f'{_xml_text(value)}</t></is></c>')


def _xlsx_sheet(rows: list[list[tuple[str, int]]], widths: tuple[int, ...],
                freeze: bool = False) -> str:
    cols = "".join(
        f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>'
        for i, w in enumerate(widths, 1)
    )
    pane = ('<sheetViews><sheetView workbookViewId="0">'
            '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
            '</sheetView></sheetViews>') if freeze else ""
    body = []
    for r_index, row in enumerate(rows, 1):
        cells = []
        for c_index, cell in enumerate(row, 1):
            if isinstance(cell, tuple):
                value, style = cell
            else:
                value, style = cell, 0
            cells.append(_xlsx_cell(f"{_xlsx_col(c_index)}{r_index}", value, style))
        body.append(f'<row r="{r_index}">{"".join(cells)}</row>')
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'{pane}<cols>{cols}</cols><sheetData>{"".join(body)}</sheetData></worksheet>'
    )


def _docx_p(text, style: str | None = None, bold: bool = False,
            color: str | None = None, size: int | None = None,
            mono: bool = False) -> str:
    ppr = f'<w:pPr><w:pStyle w:val="{style}"/></w:pPr>' if style else ""
    rpr = []
    if bold:
        rpr.append("<w:b/>")
    if color:
        rpr.append(f'<w:color w:val="{color}"/>')
    if size:
        rpr.append(f'<w:sz w:val="{size}"/><w:szCs w:val="{size}"/>')
    if mono:
        rpr.append('<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/>')
    rpr_xml = f"<w:rPr>{''.join(rpr)}</w:rPr>" if rpr else ""
    lines = ("" if text is None else str(text)).replace("\r\n", "\n").replace("\r", "\n").split("\n")
    runs = []
    for i, line in enumerate(lines):
        if i:
            runs.append("<w:br/>")
        runs.append(f'<w:t xml:space="preserve">{_xml_text(line)}</w:t>')
    return f"<w:p>{ppr}<w:r>{rpr_xml}{''.join(runs)}</w:r></w:p>"


def _docx_table(rows: list[list[str]]) -> str:
    border = (
        '<w:tblBorders>'
        '<w:top w:val="single" w:sz="4" w:color="BFBFBF"/>'
        '<w:left w:val="single" w:sz="4" w:color="BFBFBF"/>'
        '<w:bottom w:val="single" w:sz="4" w:color="BFBFBF"/>'
        '<w:right w:val="single" w:sz="4" w:color="BFBFBF"/>'
        '<w:insideH w:val="single" w:sz="4" w:color="BFBFBF"/>'
        '<w:insideV w:val="single" w:sz="4" w:color="BFBFBF"/>'
        '</w:tblBorders>'
    )
    out = [f'<w:tbl><w:tblPr><w:tblW w:w="0" w:type="auto"/>{border}</w:tblPr>']
    for row in rows:
        out.append("<w:tr>")
        for cell in row:
            out.append(f'<w:tc><w:p><w:r><w:t>{_xml_text(cell)}</w:t></w:r></w:p></w:tc>')
        out.append("</w:tr>")
    out.append("</w:tbl>")
    return "".join(out)


def _docx_document(report: Report) -> str:
    body: list[str] = [
        _docx_p(f"{APP_NAME} Security Report", style="Title"),
        _docx_p(f"{APP_TAGLINE} by {AUTHOR}", color="1F4E79", bold=True),
        _docx_p(f"Target: {report.target}"),
        _docx_p(f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}"),
        _docx_p(f"Duration: {report.elapsed():.1f}s"),
    ]
    letter, label, percent = report.grade()
    incomplete = report.incomplete_reason()
    coverage = report.coverage_text()
    if incomplete:
        body.append(_docx_p(f"Grade: INCOMPLETE - {incomplete}", bold=True, color="BF9000"))
        body.append(_docx_p("Security score: N/A (scan incomplete)", bold=True))
        body.append(_docx_p(f"Coverage: {coverage}"))
    else:
        body.append(_docx_p(f"Grade: {letter} ({percent}/100, {label})", bold=True))
        body.append(_docx_p(f"Security score: {percent}/100 ({percent}%) - higher is safer", bold=True))
        body.append(_docx_p(f"Risk score: {report.risk_score()}/100 - higher is worse"))
        body.append(_docx_p(f"Coverage: {coverage}"))
    counts = report.counts()
    body.append(_docx_p(
        f"Findings: {len(report.findings)}  |  CRIT {counts['CRITICAL']}  |  "
        f"HIGH {counts['HIGH']}  |  MED {counts['MEDIUM']}  |  "
        f"LOW {counts['LOW']}  |  INFO {counts['INFO']}",
    ))
    body.append(_docx_p("Summary", style="Heading1"))
    body.append(_docx_table([
        ["Severity", "Count"],
        ["Critical", str(counts["CRITICAL"])],
        ["High", str(counts["HIGH"])],
        ["Medium", str(counts["MEDIUM"])],
        ["Low", str(counts["LOW"])],
        ["Info", str(counts["INFO"])],
        ["Total", str(len(report.findings))],
    ]))
    body.append(_docx_p("Findings", style="Heading1"))
    if not report.findings:
        body.append(_docx_p("No findings at the configured probe depth."))
    else:
        colors = {
            "CRITICAL": "C00000", "HIGH": "E36C0A", "MEDIUM": "BF9000",
            "LOW": "2F5597", "INFO": "666666",
        }
        for index, f in enumerate(report.sorted_findings(), 1):
            body.append(_docx_p(
                f"{index}. [{f.severity}] {f.title}",
                style="Heading2",
                color=colors.get(f.severity, "333333"),
            ))
            meta = f"Module: {f.module}"
            if f.url:
                meta += f"  |  URL: {f.url}"
            if f.confidence:
                meta += f"  |  Confidence: {f.confidence}"
            body.append(_docx_p(meta, color="666666", size=18))
            if f.detail:
                body.append(_docx_p(f.detail))
            if f.evidence:
                body.append(_docx_p("Evidence", bold=True, size=20))
                body.append(_docx_p(f.evidence, mono=True, size=18, color="444444"))
            if f.remediation:
                body.append(_docx_p(f"Fix: {f.remediation}", color="2E7D32", bold=True))
            if f.references:
                body.append(_docx_p("References: " + ", ".join(f.references),
                                    color="1F4E79", size=18))
    if report.baseline:
        body.append(_docx_p("Baseline", style="Heading1"))
        body.append(_docx_p(
            f"{len(report.baseline.get('new', []))} new, "
            f"{len(report.baseline.get('fixed', []))} resolved"
        ))
    if report.errors:
        body.append(_docx_p("Notes / skipped", style="Heading1"))
        for note in report.errors:
            body.append(_docx_p(f"- {note}", size=20))
    if report.module_status:
        body.append(_docx_p("Module status", style="Heading1"))
        body.append(_docx_table(
            [["Module", "Status"]] +
            [[name, status] for name, status in sorted(report.module_status.items())]
        ))
    body.append(_docx_p("Authorized use only. Scan systems you own or have written permission to test.",
                        color="666666", size=18))
    sect = (
        '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>'
        '<w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" '
        'w:header="709" w:footer="709" w:gutter="0"/></w:sectPr>'
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f'<w:body>{"".join(body)}{sect}</w:body></w:document>'
    )


def _docx_core_props(target: str) -> str:
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<cp:coreProperties '
        'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" '
        'xmlns:dcterms="http://purl.org/dc/terms/" '
        'xmlns:dcmitype="http://purl.org/dc/dcmitype/" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        f'<dc:title>{_xml_text(APP_NAME)} report - {_xml_text(target)}</dc:title>'
        f'<dc:creator>{_xml_text(AUTHOR)}</dc:creator>'
        f'<cp:lastModifiedBy>{_xml_text(AUTHOR)}</cp:lastModifiedBy>'
        f'<dcterms:created xsi:type="dcterms:W3CDTF">{stamp}</dcterms:created>'
        f'<dcterms:modified xsi:type="dcterms:W3CDTF">{stamp}</dcterms:modified>'
        '</cp:coreProperties>'
    )


_DOCX_CONTENT_TYPES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
    '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
    '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>'
    '</Types>'
)

_DOCX_ROOT_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
    '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
    '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>'
    '</Relationships>'
)

_DOCX_DOCUMENT_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
    '</Relationships>'
)

_DOCX_APP_PROPS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" '
    'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
    f'<Application>{APP_NAME}</Application>'
    f'<Company>{_xml_text(AUTHOR)}</Company></Properties>'
)

_DOCX_STYLES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
    '<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:sz w:val="22"/></w:rPr></w:rPrDefault></w:docDefaults>'
    '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style>'
    '<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:qFormat/><w:rPr><w:b/><w:color w:val="1F4E79"/><w:sz w:val="44"/></w:rPr></w:style>'
    '<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:rPr><w:b/><w:color w:val="1F4E79"/><w:sz w:val="32"/></w:rPr></w:style>'
    '<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:rPr><w:b/><w:sz w:val="26"/></w:rPr></w:style>'
    '</w:styles>'
)

_XLSX_CONTENT_TYPES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
    '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
    '<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
    '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
    '</Types>'
)

_XLSX_ROOT_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
    '</Relationships>'
)

_XLSX_WORKBOOK = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
    'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
    '<sheets><sheet name="Summary" sheetId="1" r:id="rId1"/>'
    '<sheet name="Findings" sheetId="2" r:id="rId2"/></sheets></workbook>'
)

_XLSX_WORKBOOK_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
    '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
    '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
    '</Relationships>'
)

_XLSX_STYLES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
    '<fonts count="3">'
    '<font><sz val="11"/><name val="Calibri"/></font>'
    '<font><b/><sz val="11"/><name val="Calibri"/></font>'
    '<font><b/><sz val="16"/><color rgb="FF1F4E79"/><name val="Calibri"/></font>'
    '</fonts>'
    '<fills count="8">'
    '<fill><patternFill patternType="none"/></fill>'
    '<fill><patternFill patternType="gray125"/></fill>'
    '<fill><patternFill patternType="solid"><fgColor rgb="FFD9E1F2"/><bgColor indexed="64"/></patternFill></fill>'
    '<fill><patternFill patternType="solid"><fgColor rgb="FFFFC7CE"/><bgColor indexed="64"/></patternFill></fill>'
    '<fill><patternFill patternType="solid"><fgColor rgb="FFFFD8A8"/><bgColor indexed="64"/></patternFill></fill>'
    '<fill><patternFill patternType="solid"><fgColor rgb="FFFFF2CC"/><bgColor indexed="64"/></patternFill></fill>'
    '<fill><patternFill patternType="solid"><fgColor rgb="FFDDEBF7"/><bgColor indexed="64"/></patternFill></fill>'
    '<fill><patternFill patternType="solid"><fgColor rgb="FFF2F2F2"/><bgColor indexed="64"/></patternFill></fill>'
    '</fills>'
    '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
    '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
    '<cellXfs count="8">'
    '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
    '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>'
    '<xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/>'
    '<xf numFmtId="0" fontId="0" fillId="3" borderId="0" xfId="0" applyFill="1"/>'
    '<xf numFmtId="0" fontId="0" fillId="4" borderId="0" xfId="0" applyFill="1"/>'
    '<xf numFmtId="0" fontId="0" fillId="5" borderId="0" xfId="0" applyFill="1"/>'
    '<xf numFmtId="0" fontId="0" fillId="6" borderId="0" xfId="0" applyFill="1"/>'
    '<xf numFmtId="0" fontId="0" fillId="7" borderId="0" xfId="0" applyFill="1"/>'
    '</cellXfs>'
    '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
    '</styleSheet>'
)


def load_baseline(path: str) -> dict | None:
    """Load a previous SCANIX JSON report for run-to-run comparison."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict) or "findings" not in payload:
        return None
    payload["_path"] = path
    return payload
