"""Unit checks for the privacy, cloud, frontend and browser modules."""
import base64
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from modules import browser, cloud, frontend, privacy  # noqa: E402


class FakeCtx:
    base = "https://app.example"
    host = "app.example"
    scheme = "https"
    shared = {}

    def link(self, path):
        return self.base + "/" + path.lstrip("/")

    def ensure_homepage(self):
        return ""


def jwt(payload):
    header = base64.urlsafe_b64encode(b'{"alg":"HS256"}').rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return f"{header}.{body}.signature123"


# privacy: resource URLs are inspected, visible text is not.
html = (
    '<a href="https://www.hotjar.com/privacy">privacy policy</a>'
    '<script src="https://static.hotjar.com/c/hotjar.js"></script>'
)
resources = privacy._resource_text(html)
assert "hotjar.com" in resources
assert "privacy policy" not in resources
assert "hotjar.com" not in privacy._resource_text('<a href="https://www.hotjar.com/">x</a>')

ctx = FakeCtx()
ctx.ensure_homepage = lambda: (
    '<script src="https://static.hotjar.com/c/hotjar.js"></script>'
    '<form method="post" action="https://forms.example/collect"></form>'
)
findings = privacy.run(ctx)
assert any(f.severity == "MEDIUM" and "Session replay" in f.title for f in findings)
assert any(f.severity == "MEDIUM" and "third-party" in f.title.lower() for f in findings)

# cloud: service_role JWT must be critical, anon is informational.
service = jwt({"role": "service_role", "iss": "supabase"})
anon = jwt({"role": "anon", "iss": "supabase"})
assert cloud._jwt_role(service) == "service_role"
assert cloud._jwt_role(anon) == "anon"
ctx.shared = {"client_payload": f"https://demo.supabase.co {service}"}
findings = cloud.run(ctx)
assert any(f.severity == "CRITICAL" and "service_role" in f.title for f in findings)

ctx.shared = {
    "client_payload": (
        'const firebaseConfig={apiKey:"AIza1234567890",'
        'authDomain:"demo.firebaseapp.com",projectId:"demo",appId:"1:2:web:3"};'
        'https://bucket.s3.amazonaws.com/file.pdf'
    )
}
findings = cloud.run(ctx)
assert any("Firebase" in f.title for f in findings)
assert any("storage" in f.title.lower() for f in findings)

service_account = '{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----x"}'
findings = cloud._dangerous_keys(ctx, service_account)
assert any(f.severity == "CRITICAL" for f in findings)
assert "PRIVATE KEY" not in cloud._context(service_account, "private_key")

# frontend: old jQuery is reported; current jQuery is not.
assert frontend._tuple("3.4.1") == (3, 4, 1)
ctx.shared = {"client_payload": '<script src="/js/jquery-3.4.1.min.js"></script>'}
findings = frontend.run(ctx)
assert any(f.severity == "MEDIUM" and "jQuery" in f.title for f in findings)
ctx.shared = {"client_payload": '<script src="/js/jquery-3.7.1.min.js"></script>'}
findings = frontend.run(ctx)
assert not any("jQuery" in f.title and "Outdated" in f.title for f in findings)
for sample in (
    "/js/jquery-ui-1.13.2.min.js",
    "/js/bootstrap-datepicker-1.9.0.min.js",
    "/js/moment-timezone-0.5.43.js",
    "/js/vue-router-4.2.5.js",
):
    assert not any(pattern.findall(sample) for _, pattern, *_ in frontend.LIBRARIES), sample

# browser: cache policy classification.
class Response:
    def __init__(self, headers):
        self.headers = headers
        self.status_code = 200
        self.text = "<html>login</html>"


ctx.shared = {}
public_cookie = browser._cache_finding(
    ctx, "/login", Response({"Cache-Control": "public, max-age=3600", "Set-Cookie": "sid=1"})
)
assert public_cookie and public_cookie[0].severity == "HIGH"
cookie_only = browser._cache_finding(
    ctx, "/login", Response({"Cache-Control": "max-age=60", "Set-Cookie": "sid=1"})
)
assert cookie_only and cookie_only[0].severity == "MEDIUM"
plain = browser._cache_finding(ctx, "/login", Response({}))
assert plain and plain[0].severity == "LOW"
assert browser._cache_finding(ctx, "/login", Response({"Cache-Control": "no-store"})) == []

print("enhanced modules ok")
