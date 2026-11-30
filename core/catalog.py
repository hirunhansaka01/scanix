"""
UI catalogue: every scan/report choice in one place.

The desktop UI renders these definitions directly, so adding a module or an
external tool automatically appears in the interface without hard-coded lists.
"""
from __future__ import annotations

import shutil
from dataclasses import dataclass, field

from .arsenal import CATEGORIES as ARSENAL_CATEGORIES
from .arsenal import arsenal_status, arsenal_summary
from .config import APP_NAME, APP_TAGLINE, AUTHOR, VERSION
from .registry import MODULE_SPECS, PROFILES, QUICK_MODULES
from .report import REPORT_FORMATS


@dataclass(frozen=True)
class ToolSpec:
    key: str
    label: str
    description: str
    category: str = "External"
    install: str = ""


# External tools understood by modules/external.py.
EXTERNAL_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec("whatweb", "WhatWeb", "Technology and CMS fingerprinting", "Recon",
             "gem install whatweb / apt install whatweb"),
    ToolSpec("wafw00f", "WAFW00F", "WAF vendor detection", "Recon",
             "pip install wafw00f"),
    ToolSpec("nmap", "Nmap", "Port and service discovery", "Network",
             "winget install Insecure.Nmap / apt install nmap"),
    ToolSpec("httpx", "httpx", "HTTP probe, title and tech detection", "Recon",
             "go install github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    ToolSpec("subfinder", "Subfinder", "Passive subdomain enumeration", "Recon",
             "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    ToolSpec("amass", "Amass", "Passive attack-surface mapping", "Recon",
             "go install github.com/owasp-amass/amass/v4/...@master"),
    ToolSpec("ffuf", "ffuf", "Content and parameter discovery", "Discovery",
             "go install github.com/ffuf/ffuf/v2@latest"),
    ToolSpec("gobuster", "Gobuster", "Directory and DNS busting", "Discovery",
             "go install github.com/OJ/gobuster/v3@latest"),
    ToolSpec("feroxbuster", "Feroxbuster", "Recursive content discovery", "Discovery",
             "winget install epi052.feroxbuster / cargo install feroxbuster"),
    ToolSpec("dirsearch", "dirsearch", "Web path brute force", "Discovery",
             "pip install dirsearch"),
    ToolSpec("nuclei", "Nuclei", "Template-based vulnerability checks", "Scanning",
             "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    ToolSpec("nikto", "Nikto", "Classic web server scanner", "Scanning",
             "apt install nikto / winget install Nikto"),
    ToolSpec("wpscan", "WPScan", "WordPress vulnerability scanner", "CMS",
             "gem install wpscan"),
    ToolSpec("joomscan", "JoomScan", "Joomla vulnerability scanner", "CMS",
             "apt install joomscan"),
    ToolSpec("droopescan", "Droopescan", "Drupal/CMS scanner", "CMS",
             "pip install droopescan"),
    ToolSpec("sqlmap", "sqlmap", "SQL injection confirmation", "Injection",
             "pip install sqlmap"),
    ToolSpec("dalfox", "Dalfox", "XSS scanning", "Injection",
             "go install github.com/hahwul/dalfox/v2@latest"),
    ToolSpec("commix", "Commix", "Command injection checks", "Injection",
             "pip install commix"),
    ToolSpec("arjun", "Arjun", "HTTP parameter discovery", "Discovery",
             "pip install arjun"),
    ToolSpec("testssl", "testssl.sh", "Deep TLS/cipher audit", "Transport",
             "winget install testssl / apt install testssl.sh"),
    ToolSpec("sslscan", "SSLScan", "TLS configuration audit", "Transport",
             "apt install sslscan"),
)


@dataclass(frozen=True)
class OptionSpec:
    key: str
    label: str
    kind: str
    group: str
    description: str = ""
    default: object = None
    choices: tuple[dict, ...] = field(default_factory=tuple)
    secret: bool = False
    advanced: bool = False

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "label": self.label,
            "kind": self.kind,
            "group": self.group,
            "description": self.description,
            "default": self.default,
            "choices": list(self.choices),
            "secret": self.secret,
            "advanced": self.advanced,
        }


PROFILE_CHOICES = tuple(
    {
        "key": key,
        "label": key.title(),
        "description": f"{cfg['rps']:.0f} req/s, jitter {cfg['jitter']:.2f}s, {cfg['retries']} retries",
    }
    for key, cfg in PROFILES.items()
)

REPORT_CHOICES = tuple(
    {
        "key": fmt.key,
        "label": fmt.label,
        "description": fmt.description,
        "default": fmt.default,
    }
    for fmt in REPORT_FORMATS
)

SEVERITY_CHOICES = (
    {"key": "all", "label": "All findings", "description": "Include INFO and above"},
    {"key": "info", "label": "INFO+", "description": "Include INFO and above"},
    {"key": "low", "label": "LOW+", "description": "Skip INFO"},
    {"key": "medium", "label": "MEDIUM+", "description": "Skip LOW and INFO"},
    {"key": "high", "label": "HIGH+", "description": "Only HIGH and CRITICAL"},
    {"key": "critical", "label": "CRITICAL", "description": "Only CRITICAL"},
)

MODULE_CHOICES = tuple(
    {
        "key": spec.name,
        "label": spec.name,
        "description": spec.description,
        "category": spec.category,
        "aggressive": spec.aggressive,
        "default": spec.default,
    }
    for spec in MODULE_SPECS
)

MODULE_CATEGORIES = tuple(sorted({spec.category for spec in MODULE_SPECS}))

ACTIONS = (
    {
        "key": "check_egress",
        "label": "Check egress IP",
        "description": "Uses quick_egress() to show the IP and Tor status seen by the internet.",
    },
    {
        "key": "check_target",
        "label": "Resolve target IPs",
        "description": "Uses Scanner.resolve_target() to show A/AAAA records before scanning.",
    },
    {
        "key": "refresh_tools",
        "label": "Refresh tool status",
        "description": "Re-runs external_tools_status() after installing a tool.",
    },
    {
        "key": "install_tor",
        "label": "Install Tor bundle",
        "description": "Downloads the official Tor expert bundle into tools/tor.",
    },
    {
        "key": "fetch_wordlists",
        "label": "Fetch wordlists",
        "description": "Downloads curated SecLists wordlists into wordlists/.",
    },
    {
        "key": "cancel_scan",
        "label": "Cancel scan",
        "description": "Calls Scanner.cancel(); the engine stops between requests/modules.",
    },
)

SCAN_OPTIONS: tuple[OptionSpec, ...] = (
    # Target -----------------------------------------------------------
    OptionSpec("url", "Target URL or IP", "url", "Target",
               "Example: https://example.com, http://192.0.2.10, or https://example.com:8443",
               ""),
    OptionSpec("target_ips", "Resolved target IPs", "readonly", "Target",
               "Filled after the target is resolved; useful when scanning by IP.",
               [], advanced=True),

    # Tools ------------------------------------------------------------
    OptionSpec("modules", "Tools / modules to run", "module_select", "Tools",
               "All are selected by default. Deselect anything you do not need.",
               [], choices=MODULE_CHOICES),
    OptionSpec("quick", "Quick recon subset", "bool", "Tools",
               "Only the read-only fingerprint/header/TLS/client-side checks.",
               False),
    OptionSpec("external", "Run installed external tools", "bool", "Tools",
               "Runs the selected external binaries that are installed on this machine.",
               True),
    OptionSpec("external_tools", "External binaries", "tool_select", "Tools",
               "Empty means every installed tool. Pick specific ones to limit the run.",
               []),

    # Pacing -----------------------------------------------------------
    OptionSpec("profile", "Pacing profile", "select", "Pacing",
               "Lower rates are kinder to production sites.", "normal", PROFILE_CHOICES),
    OptionSpec("max_rps", "Max requests / second", "number", "Pacing",
               "Hard ceiling. The engine also caps itself at 100 req/s.", None),
    OptionSpec("delay", "Delay between requests (s)", "number", "Pacing",
               "Alternative to max requests/second.", None),
    OptionSpec("jitter", "Random jitter (s)", "number", "Pacing",
               "Extra randomness added to every wait.", None),
    OptionSpec("burst", "Token bucket burst", "number", "Pacing",
               "How many requests can go out back-to-back.", None, advanced=True),
    OptionSpec("retries", "Retries", "number", "Pacing",
               "Retries on 429/503/connection failure.", None),
    OptionSpec("retry_after_cap", "Retry-After cap (s)", "number", "Pacing",
               "Longest wait the scanner will honour.", 30.0, advanced=True),
    OptionSpec("trip_after", "Stop after N blocks", "number", "Pacing",
               "Consecutive 429/503 responses before the scan stops.", 5, advanced=True),
    OptionSpec("timeout", "HTTP timeout (s)", "number", "Pacing",
               "Per-request timeout.", 8.0),
    OptionSpec("threads", "Worker count", "number", "Pacing",
               "Parallelism hint for modules that support it.", 20, advanced=True),

    # Network ----------------------------------------------------------
    OptionSpec("tor", "Route through Tor", "bool", "Network",
               "Starts the bundled Tor on 127.0.0.1:9050 and sends all HTTP through it.",
               False),
    OptionSpec("proxies", "Proxy list", "list", "Network",
               "One proxy per line, e.g. socks5h://127.0.0.1:9050.", []),
    OptionSpec("proxy_file", "Proxy file", "file", "Network",
               "Read proxies from a text file, one per line.", None),
    OptionSpec("rotate_on_block", "Rotate on block", "bool", "Network",
               "Request a new Tor circuit or next proxy when blocked.", False),
    OptionSpec("allow_direct", "Allow direct raw sockets while proxied", "bool", "Network",
               "Ports/external tools bypass the proxy if enabled; this exposes your IP.",
               False, advanced=True),
    OptionSpec("allow_subdomains", "Allow subdomains", "bool", "Network",
               "Widen the scope guard to *.target.", False, advanced=True),
    OptionSpec("random_ua", "Rotate User-Agent", "bool", "Network",
               "Pick a browser User-Agent per request.", False, advanced=True),
    OptionSpec("user_agent", "Custom User-Agent", "text", "Network",
               "Overrides the built-in browser identity.", None, advanced=True),
    OptionSpec("vercel_bypass", "Vercel bypass token", "password", "Network",
               "x-vercel-protection-bypass for your own protected deployments.",
               None, secret=True, advanced=True),

    # Authentication ---------------------------------------------------
    OptionSpec("headers", "Extra headers", "keyvalue", "Authentication",
               "NAME: VALUE pairs sent with every request.", {}),
    OptionSpec("cookies", "Cookies", "keyvalue", "Authentication",
               "NAME=VALUE pairs for authenticated scans.", {}),
    OptionSpec("bearer", "Bearer token", "password", "Authentication",
               "Authorization: Bearer <token>.", None, secret=True),
    OptionSpec("basic", "Basic auth", "text", "Authentication",
               "user:password for HTTP Basic.", None, secret=True),

    # Credentials ------------------------------------------------------
    OptionSpec("brute_login", "Credential testing", "bool", "Credentials",
               "Opt-in only. Tests discovered login forms with a small wordlist.",
               False, advanced=True),
    OptionSpec("max_attempts", "Max login attempts", "number", "Credentials",
               "Hard cap for credential testing.", 300, advanced=True),
    OptionSpec("wordlist", "Password wordlist", "file", "Credentials",
               "Custom password list for credential testing.", None, advanced=True),
    OptionSpec("userlist", "Username wordlist", "file", "Credentials",
               "Custom username list for enumeration/testing.", None, advanced=True),
    OptionSpec("wordlist_paths", "Path wordlist", "file", "Credentials",
               "Custom content-discovery wordlist.", None, advanced=True),

    # Output -----------------------------------------------------------
    OptionSpec("formats", "Report formats", "multiselect", "Output",
               "Pick any combination. CSV/XLSX open in Excel; DOCX opens in Word.",
               [f.key for f in REPORT_FORMATS if f.default], REPORT_CHOICES),
    OptionSpec("output_dir", "Output folder", "dir", "Output",
               "Where report files are written.", "reports"),
    OptionSpec("open_report", "Open HTML after scan", "bool", "Output",
               "Open the HTML report in the default browser.", True),
    OptionSpec("baseline", "Baseline JSON", "file", "Output",
               "Compare this scan against a previous JSON report.", None, advanced=True),
    OptionSpec("fail_on", "CI gate", "select", "Output",
               "Return a non-zero exit code at or above this severity.", "none",
               ({"key": "none", "label": "Disabled"},
                {"key": "low", "label": "LOW+"},
                {"key": "medium", "label": "MEDIUM+"},
                {"key": "high", "label": "HIGH+"},
                {"key": "critical", "label": "CRITICAL"}), advanced=True),

    # Advanced ---------------------------------------------------------
    OptionSpec("redact", "Redact secrets in reports", "bool", "Advanced",
               "Mask passwords, keys and hashes.", False),
    OptionSpec("verbose", "Verbose console/events", "bool", "Advanced",
               "Show module tracebacks and more evidence.", False),
)


def external_tools_status() -> tuple[dict, ...]:
    out = []
    for tool in EXTERNAL_TOOLS:
        path = shutil.which(tool.key)
        out.append({
            "key": tool.key,
            "label": tool.label,
            "description": tool.description,
            "category": tool.category,
            "install": tool.install,
            "installed": bool(path),
            "path": path or "",
        })
    return tuple(out)


def option_groups() -> tuple[dict, ...]:
    groups: dict[str, list[dict]] = {}
    for option in SCAN_OPTIONS:
        groups.setdefault(option.group, []).append(option.to_dict())
    return tuple({"name": name, "options": options} for name, options in groups.items())


def catalog() -> dict:
    """Everything a UI needs to render the full configuration screen."""
    return {
        "app": {
            "name": APP_NAME,
            "tagline": APP_TAGLINE,
            "author": AUTHOR,
            "version": VERSION,
        },
        "version": VERSION,
        "option_groups": list(option_groups()),
        "modules": list(MODULE_CHOICES),
        "module_categories": list(MODULE_CATEGORIES),
        "quick_modules": list(QUICK_MODULES),
        "external_tools": list(external_tools_status()),
        "arsenal": list(arsenal_status()),
        "arsenal_categories": list(ARSENAL_CATEGORIES),
        "arsenal_summary": arsenal_summary(),
        "profiles": list(PROFILE_CHOICES),
        "report_formats": list(REPORT_CHOICES),
        "severity_levels": list(SEVERITY_CHOICES),
        "actions": list(ACTIONS),
    }
