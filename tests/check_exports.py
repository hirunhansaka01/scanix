import csv
import os
import xml.etree.ElementTree as ET
import zipfile

base = "reports/exporttest"
print("csv rows", sum(1 for _ in csv.reader(open(base + ".csv", encoding="utf-8-sig"))))
for name in ("html", "txt", "csv", "xlsx", "docx", "json"):
    print(name, os.path.getsize(base + "." + name))

for path in (base + ".xlsx", base + ".docx"):
    with zipfile.ZipFile(path) as zf:
        bad = []
        for name in zf.namelist():
            if name.endswith(".xml") or name.endswith(".rels"):
                try:
                    ET.fromstring(zf.read(name))
                except Exception as exc:
                    bad.append((name, str(exc)))
        print(path, "parts", len(zf.namelist()), "xml_errors", bad)
