"""Unit tests for the CSRF form-coverage module (no network required)."""
import os
import sys
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from modules.csrf import run  # noqa: E402

forms = [
    (
        "https://shop.test/profile",
        '<form action="/profile/save" method="post">'
        '<input name="display_name"><input name="role">'
        "</form>",
    ),
    (
        "https://shop.test/admin",
        '<form action="/admin" method="post">'
        '<input type="hidden" name="csrf_token" value="tok">'
        '<input type="password" name="password">'
        "</form>",
    ),
    (
        "https://shop.test/login",
        '<form action="/login" method="post">'
        '<input type="password" name="password">'
        "</form>",
    ),
    (
        "https://shop.test/search",
        '<form action="/search" method="get"><input name="q"></form>',
    ),
]

ctx = SimpleNamespace(
    base="https://shop.test",
    host="shop.test",
    shared={"forms": forms},
)
findings = run(ctx)

assert any(
    finding.severity == "MEDIUM"
    and "State-changing POST form" in finding.title
    for finding in findings
), findings
assert any(
    finding.severity == "LOW"
    and "Login form" in finding.title
    for finding in findings
), findings
assert any(
    "anti-CSRF fields" in finding.title
    for finding in findings
), findings
assert not any(
    "search" in (finding.url or "") and "token" in finding.title.lower()
    for finding in findings
), findings

print("csrf form coverage ok: detects missing tokens and skips GET forms")
