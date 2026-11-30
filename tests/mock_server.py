"""Local intentionally-vulnerable harness for SCANIX module testing."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import urllib.parse

HOME = b"""<html><head><title>Mock Shop</title></head><body>
<form action="/search" method="get"><input name="q"></form>
<a href="/search?q=shoes">shoes</a>
<a href="/page?file=about">about</a>
<a href="/go?url=/home">home</a>
<a href="/team">team</a>
</body></html>"""

TEAM = b"""<html><head><title>Our Team</title></head><body>
<p>Contact: alice.owner@shop.test, bob.editor@shop.test</p>
</body></html>"""

WP_USERS = b"""[
  {"id":1,"name":"admin","slug":"admin"},
  {"id":2,"name":"editor","slug":"editor"},
  {"id":3,"name":"shopmanager","slug":"shopmanager"}
]"""

ENV_FILE = b"""APP_NAME=MockShop
APP_ENV=production
DB_HOST=127.0.0.1
DB_USER=shopuser
DB_PASSWORD=Pr0d-Passw0rd!2024
ADMIN_PASSWORD=Adm1n-Sup3rS3cret
JWT_SECRET=5f2a9c1d8e7b4a6f0c3d2e1b9a8f7c6d
"""

SQL_DUMP = b"""-- MySQL dump 10.13
CREATE TABLE `users` (
  `id` int NOT NULL,
  `user_login` varchar(60) NOT NULL,
  `user_pass` varchar(255) NOT NULL,
  `user_email` varchar(100) NOT NULL
);
INSERT INTO `users` VALUES (1,'admin','$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy','admin@shop.test'),
(2,'editor','$2a$10$7EqJtq98hPqEX7fNZaFWoOhi5B0F5r5H1m2h1T0Q0k1Q0k1Q0k1Q0','editor@shop.test');
"""

ADMIN_PAGE = b"""<html><body><h1>Admin Login</h1>
<form action="/admin" method="post">
<input type="hidden" name="csrf" value="tok123">
<input type="text" name="username">
<input type="password" name="password">
<button type="submit" name="submit" value="login">Sign in</button>
</form></body></html>"""

ADMIN_OK = b"""<html><body><h1>Dashboard</h1><p>Welcome back, admin.</p>
<a href="/logout">Logout</a></body></html>"""

ADMIN_FAIL = b"""<html><body><p>Invalid username or password. Try again.</p></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        qs = dict(urllib.parse.parse_qsl(parsed.query))

        if parsed.path == "/":
            return self._send(200, HOME, "text/html")

        if parsed.path == "/team":
            return self._send(200, TEAM, "text/html")

        if parsed.path == "/wp-json/wp/v2/users":
            return self._send(200, WP_USERS, "application/json")

        if parsed.path == "/backoffice":
            return self._send(200, ADMIN_PAGE, "text/html")

        if parsed.path == "/.env":
            return self._send(200, ENV_FILE, "text/plain")

        if parsed.path == "/backup.sql":
            return self._send(200, SQL_DUMP, "application/sql")

        if parsed.path == "/robots.txt":
            return self._send(200, b"User-agent: *\nDisallow: /admin\n", "text/plain")

        if parsed.path == "/sitemap.xml":
            return self._send(200, b"<?xml version=\"1.0\"?><urlset></urlset>",
                              "application/xml")

        if parsed.path in ("/wp-config.php", "/wp-config.php.bak"):
            return self._send(403, b"blocked", "text/plain",
                              {"Server": "cloudflare", "cf-ray": "mock-edge"})

        if parsed.path in ("/admin", "/admin/"):
            return self._send(200, ADMIN_PAGE, "text/html")

        if parsed.path == "/search":
            q = qs.get("q", "")
            if "'" in q:
                body = ("<html><body>You have an error in your SQL syntax near "
                        f"'{q}' at line 1</body></html>").encode()
                return self._send(500, body, "text/html")
            body = f"<html><body>Results for {q}</body></html>".encode()
            return self._send(200, body, "text/html")

        if parsed.path == "/page":
            f = qs.get("file", "")
            if "etc/passwd" in f:
                body = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
                return self._send(200, body, "text/plain")
            return self._send(200, f"<html><body>Page: {f}</body></html>".encode(), "text/html")

        if parsed.path == "/go":
            target = qs.get("url", "/")
            self.send_response(302)
            self.send_header("Location", target)
            self.end_headers()
            return

        return self._send(404, b"not found", "text/plain")

    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode("utf-8", "ignore")
        form = dict(urllib.parse.parse_qsl(body))

        if parsed.path in ("/admin", "/admin/", "/backoffice"):
            if form.get("username") == "admin" and form.get("password") == "admin":
                return self._send(200, ADMIN_OK, "text/html")
            return self._send(200, ADMIN_FAIL, "text/html")

        return self._send(404, b"not found", "text/plain")

    def _send(self, code, body, ctype, extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        headers = {"Server": "MockShop/0.1"}
        headers.update(extra or {})
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8766), Handler).serve_forever()
