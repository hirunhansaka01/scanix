"""Outdated and end-of-life front-end libraries.

The module looks at the home page and the same-origin JavaScript that jsscan
already cached. It never executes a library or loads a third-party asset.
"""
from __future__ import annotations

import re

from core.context import Context
from core.report import Finding

NAME = "frontend"
DESCRIPTION = "Outdated jQuery, Bootstrap, Lodash, Vue, AngularJS and Moment.js"

# name, regex, minimum known-safe version, severity below that version
LIBRARIES = (
    (
        "jQuery",
        re.compile(
            r"jquery(?![-.](?:ui|migrate|validate|validation|color|cookie|"
            r"datetimepicker|fileupload|form|mask|modal|placeholder|raty|scroll|"
            r"serialize|slimscroll|tagsinput|terminal|timepicker|tooltipster|"
            r"unobtrusive))[^\d]{0,30}(\d+\.\d+(?:\.\d+)?)",
            re.I,
        ),
        (3, 5, 0),
        "MEDIUM",
        "https://jquery.com/download/",
    ),
    (
        "Bootstrap",
        re.compile(
            r"bootstrap(?![-.](?:datepicker|select|table|validator|datetimepicker|"
            r"icons|vue|sidebar|tour|switch|tags|fileinput|multiselect|toggle|"
            r"social|lightbox|notify|growl|wysihtml5|markdown|editable|timepicker|"
            r"colorpicker|daterangepicker|sweetalert|cdn))[^\d]{0,30}"
            r"(\d+\.\d+(?:\.\d+)?)",
            re.I,
        ),
        (4, 3, 1),
        "MEDIUM",
        "https://getbootstrap.com/docs/5.3/getting-started/introduction/",
    ),
    (
        "Lodash",
        re.compile(r"lodash(?:[^\d]{0,30})(\d+\.\d+(?:\.\d+)?)", re.I),
        (4, 17, 21),
        "HIGH",
        "https://lodash.com/",
    ),
    (
        "Vue",
        re.compile(
            r"vue(?![-.](?:router|vuex|composition|test|cli|loader|style|"
            r"template|server-renderer|press|use|meta))[^\d]{0,30}"
            r"(\d+\.\d+(?:\.\d+)?)",
            re.I,
        ),
        (3, 0, 0),
        "MEDIUM",
        "https://vuejs.org/guide/introduction.html",
    ),
    (
        "AngularJS",
        re.compile(
            r"angular(?![-.](?:ui|material|route|sanitize|animate|cookies|"
            r"messages|translate|grid|chart|bootstrap))[^\d]{0,30}"
            r"(1\.\d+\.\d+)",
            re.I,
        ),
        (2, 0, 0),
        "MEDIUM",
        "https://angular.io/guide/upgrade",
    ),
    (
        "Moment.js",
        re.compile(
            r"moment(?![-.](?:timezone|locale|range|business|duration|format|"
            r"parse|round|week|tz))[^\d]{0,30}(\d+\.\d+\.\d+)",
            re.I,
        ),
        (2, 29, 4),
        "LOW",
        "https://momentjs.com/docs/",
    ),
)

DEV_BUILD_RE = re.compile(r"react(?:-dom)?\.development\.js", re.I)


def run(ctx: Context) -> list[Finding]:
    html = ctx.ensure_homepage()
    if not html:
        return [Finding(NAME, "Front-end library audit skipped", "INFO",
                        "No homepage HTML available.", url=ctx.base)]

    payload = ctx.shared.get("client_payload") or html
    findings: list[Finding] = []

    for name, pattern, safe, severity, reference in LIBRARIES:
        versions = sorted({_tuple(match) for match in pattern.findall(payload)})
        if not versions:
            continue
        oldest = versions[0]
        if oldest >= safe:
            continue
        findings.append(Finding(
            module=NAME,
            title=f"Outdated {name}: {'.'.join(map(str, oldest))}",
            severity=severity,
            detail=(
                f"{name} {'.'.join(map(str, oldest))} is older than the known-safe baseline "
                f"{'.'.join(map(str, safe))}. Old front-end libraries frequently carry "
                "prototype-pollution, DOM-XSS or ReDoS fixes that client code inherits."
            ),
            evidence=(
                "versions=" + ", ".join(".".join(map(str, v)) for v in versions[:8])
                + f"\nsource={ctx.base}/"
            ),
            remediation=(
                f"Upgrade {name} to {'.'.join(map(str, safe))} or newer, rebuild the bundle, "
                "and re-test the pages that use it."
            ),
            url=ctx.base + "/",
            confidence="likely",
            references=[reference],
        ))

    if DEV_BUILD_RE.search(payload):
        findings.append(Finding(
            NAME, "React development build served in production", "INFO",
            "Development bundles include extra warnings and are not minified. They are not a "
            "direct vulnerability, but they expose implementation detail and slow the page.",
            evidence="react.development.js / react-dom.development.js",
            remediation="Build with NODE_ENV=production and ship the minified production bundle.",
            url=ctx.base + "/",
        ))

    if not findings:
        findings.append(Finding(
            NAME, "No known outdated front-end library detected", "INFO",
            "No versioned jQuery, Bootstrap, Lodash, Vue, AngularJS or Moment.js asset was "
            "identified in the home page or same-origin scripts. Bundled dependencies can "
            "still be outdated; run a dependency scanner in the source repository.",
            url=ctx.base + "/",
        ))
    return findings


def _tuple(value: str) -> tuple[int, int, int]:
    parts = [int(part) for part in value.split(".") if part.isdigit()]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])
