"""Validate the 100-tool arsenal catalogue and its public API surface."""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.api import (  # noqa: E402
    ARSENAL_CATEGORIES,
    ARSENAL_TOOLS,
    arsenal_status,
    arsenal_summary,
    catalog,
    resolve_arsenal_category,
)

assert len(ARSENAL_TOOLS) == 100
assert [tool.number for tool in ARSENAL_TOOLS] == list(range(1, 101))
assert len({tool.key for tool in ARSENAL_TOOLS}) == 100
assert set(tool.category for tool in ARSENAL_TOOLS) == set(ARSENAL_CATEGORIES)

expected_categories = {
    "Reconnaissance & Enumeration": 15,
    "Vulnerability & Web Application Scanners": 15,
    "Exploitation & Frameworks": 15,
    "Password Cracking & Credential Access": 15,
    "Network Analysis, Sniffing & Lateral Movement": 15,
    "Privilege Escalation, Persistence & Evasion": 10,
    "Wireless, RF & Hardware": 7,
    "Reverse Engineering, Forensics & Stress Testing": 8,
}
summary = arsenal_summary()
assert summary["total"] == 100
assert summary["by_category"] == expected_categories
assert summary["by_mode"] == {"integrated": 10, "detect": 49, "reference": 41}

status = arsenal_status()
assert len(status) == 100
assert all("installed" in item and "path" in item for item in status)
assert all(item["automation"] in ("integrated", "detect", "reference") for item in status)
assert status[0]["label"] == "Nmap"
assert status[-1]["label"] == "SlowHTTPTest / Siege"

assert resolve_arsenal_category("recon") == "Reconnaissance & Enumeration"
assert resolve_arsenal_category("password") == "Password Cracking & Credential Access"
assert resolve_arsenal_category("forensics") == "Reverse Engineering, Forensics & Stress Testing"
assert resolve_arsenal_category("not-a-category") is None

cat = catalog()
assert len(cat["arsenal"]) == 100
assert cat["arsenal_summary"]["total"] == 100
assert cat["arsenal_categories"] == list(ARSENAL_CATEGORIES)
assert json.dumps(cat["arsenal"])  # JSON-friendly for UI clients

print("arsenal catalogue ok: 100 tools; categories and modes match")
