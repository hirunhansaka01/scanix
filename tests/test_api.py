"""Smoke test for the UI-facing API against the local mock server."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.api import ScanOptions, Scanner, catalog, external_tools_status

events = []
options = ScanOptions(
    url="http://127.0.0.1:8766",
    modules=["headers", "wellknown"],
    profile="fast",
    external=False,
)
report = Scanner(options, on_event=events.append).run()

assert report.findings, "expected findings from the mock server"
assert report.counts()["HIGH"] >= 1
assert report.grade()[0] in "ABCDF"
types = {event.type for event in events}
assert {"started", "module_start", "module_done", "finished"} <= types, types

paths = report.export("reports/api_smoke", ["html", "txt", "csv", "xlsx", "docx", "json", "md"])
for key, path in paths.items():
    assert os.path.isfile(path), (key, path)
    assert os.path.getsize(path) > 0, (key, path)

data = report.to_dict()
assert data["findings"] and data["counts"]["HIGH"] >= 1
assert data["tool"] == "SCANIX" and data["author"] == "Hirun Hansaka | INK Studio"
assert data["security_score"] == data["grade"]["score"]
assert data["coverage"]["percent"] == 100
assert "disclaimer" in data

cat = catalog()
assert cat["app"]["name"] == "SCANIX" and cat["app"]["author"] == "Hirun Hansaka | INK Studio"
assert cat["modules"] and cat["external_tools"] and cat["report_formats"]
assert len(cat["arsenal"]) == 100
assert cat["arsenal_summary"]["total"] == 100
assert any(option["key"] == "modules" for group in cat["option_groups"] for option in group["options"])
assert len(external_tools_status()) == 21

cancelled = Scanner(ScanOptions(url="http://127.0.0.1:8766", modules=["headers"]))
cancelled.cancel()
report2 = cancelled.run()
assert "scan cancelled by user" in report2.errors

from core.report import Report  # noqa: E402
blocked = Report("https://blocked.example")
blocked.meta = {"blocked": True, "block_reason": "bot check", "checks_total": 29, "checks_completed": 3}
assert blocked.security_score() is None
assert blocked.to_dict()["grade"]["letter"] == "INCOMPLETE"
assert blocked.to_dict()["grade"]["score"] is None
assert blocked.coverage() == (3, 29, 10)

print("api smoke ok:", len(report.findings), "findings;", len(paths), "formats")
