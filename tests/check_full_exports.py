"""Validate every exporter against the full mock-scan report."""
import csv
import dataclasses
import json
import os
import sys
import xml.etree.ElementTree as ET
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.report import Finding, Report  # noqa: E402

payload = json.load(open(os.path.join(ROOT, "reports", "full_mock.json"), encoding="utf-8"))
report = Report(payload["target"])
known = {field.name for field in dataclasses.fields(Finding)}
for item in payload["findings"]:
    report.add(Finding(**{key: value for key, value in item.items() if key in known}))
report.meta = payload.get("traffic", {})

formats = ["html", "txt", "csv", "xlsx", "docx", "json", "md", "sarif"]
paths = report.export(os.path.join(ROOT, "reports", "full_export"), formats)
assert len(paths) == len(formats), paths

for key, path in paths.items():
    assert os.path.getsize(path) > 0, (key, path)
    print(f"{key:<5} {os.path.getsize(path):>8} bytes  {path}")

with open(paths["csv"], encoding="utf-8-sig", newline="") as fh:
    rows = list(csv.reader(fh))
assert len(rows) == len(payload["findings"]) + 1, len(rows)

with open(paths["json"], encoding="utf-8") as fh:
    data = json.load(fh)
assert len(data["findings"]) == len(payload["findings"])
assert data["counts"]["HIGH"] == payload["counts"]["HIGH"]
assert data["tool"] == "SCANIX" and data["author"] == "Hirun Hansaka | INK Studio"

with open(paths["sarif"], encoding="utf-8") as fh:
    sarif = json.load(fh)
assert sarif["version"] == "2.1.0" and sarif["runs"]

for key in ("xlsx", "docx"):
    with zipfile.ZipFile(paths[key]) as zf:
        for name in zf.namelist():
            if name.endswith(".xml") or name.endswith(".rels"):
                ET.fromstring(zf.read(name))

from docx import Document  # noqa: E402
from openpyxl import load_workbook  # noqa: E402

doc = Document(paths["docx"])
assert doc.paragraphs and doc.tables
assert doc.paragraphs[0].text == "SCANIX Security Report"
book = load_workbook(paths["xlsx"])
assert book.sheetnames == ["Summary", "Findings"]
assert book["Findings"].max_row == len(payload["findings"]) + 1

print(
    f"full export ok: {len(payload['findings'])} findings, "
    f"csv rows {len(rows)}, docx paragraphs {len(doc.paragraphs)}, "
    f"xlsx rows {book['Findings'].max_row}"
)
