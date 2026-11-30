"""
SCANIX - wordlist resolution and optional downloads.

Local lists always win. Bundled small lists keep the tool useful out of the
box. Large lists (SecLists / rockyou) are opt-in and cached on disk.
"""
from __future__ import annotations

import os
import sys
import urllib.request

if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORDLIST_DIR = os.path.join(BASE_DIR, "wordlists")

SECLISTS_RAW = "https://raw.githubusercontent.com/danielmiessler/SecLists/master"
DOWNLOADS = {
    "passwords_top10000.txt": f"{SECLISTS_RAW}/Passwords/Common-Credentials/10-million-password-list-top-10000.txt",
    "usernames.txt": f"{SECLISTS_RAW}/Usernames/top-usernames-shortlist.txt",
    "admin_paths.txt": f"{SECLISTS_RAW}/Discovery/Web-Content/raft-small-directories.txt",
    "common_paths.txt": f"{SECLISTS_RAW}/Discovery/Web-Content/common.txt",
}

BUILTIN_PASSWORDS = [
    "password", "123456", "12345678", "123456789", "1234567890", "qwerty",
    "abc123", "password1", "admin", "admin123", "administrator", "root",
    "letmein", "welcome", "welcome1", "monkey", "dragon", "master", "login",
    "passw0rd", "p@ssw0rd", "p@ssword", "Password1", "Password123", "Qwerty123",
    "iloveyou", "sunshine", "princess", "football", "baseball", "basketball",
    "superman", "batman", "trustno1", "shadow", "michael", "jennifer",
    "111111", "000000", "121212", "654321", "666666", "888888", "112233",
    "qwerty123", "qwertyuiop", "1q2w3e4r", "1qaz2wsx", "zaq12wsx",
    "changeme", "secret", "default", "guest", "test", "testing", "demo",
    "temp", "temp123", "user", "user123", "webadmin", "sysadmin", "operator",
    "support", "service", "backup", "database", "mysql", "postgres",
    "oracle", "redis", "mongo", "ftpuser", "www", "web", "site", "cms",
    "wordpress", "wpadmin", "joomla", "drupal", "magento", "shopify",
    "company", "company123", "office", "office123", "school", "student",
    "summer2024", "summer2025", "winter2024", "spring2024", "autumn2024",
    "january2024", "december2024", "password!", "Password!", "Passw0rd!",
    "admin@123", "Admin@123", "root@123", "P@ssw0rd!", "Welcome@123",
    "welcome@123", "qwerty!@#", "letmein123", "changeme123", "test1234",
    "abc12345", "abcd1234", "1q2w3e4r5t", "q1w2e3r4", "a1b2c3d4",
    "zaq1zaq1", "qazwsx", "asdfgh", "zxcvbn", "qwe123", "asd123",
    "iloveyou1", "princess1", "sunshine1", "football1", "baseball1",
    "superman1", "batman1", "starwars", "pokemon", "minecraft",
    "naruto", "onepiece", "goku", "vegeta", "luffy",
]

BUILTIN_USERS = [
    "admin", "administrator", "root", "user", "test", "testing", "guest",
    "info", "support", "helpdesk", "webmaster", "postmaster", "hostmaster",
    "contact", "sales", "marketing", "billing", "accounts", "finance",
    "hr", "careers", "jobs", "team", "staff", "office", "mail", "email",
    "editor", "author", "contributor", "manager", "moderator", "operator",
    "sysadmin", "webadmin", "administrator1", "admin1", "admin2", "root1",
    "demo", "dev", "developer", "staging", "api", "service", "system",
    "backup", "ftp", "ftpuser", "www", "web", "site", "cms", "wordpress",
    "wpadmin", "joomla", "drupal", "magento", "shop", "store",
]


def resolve_path_list(args) -> list[str] | None:
    """Optional custom path wordlist (one path per line)."""
    path = getattr(args, "wordlist_paths", None) if args else None
    if path:
        return _read_lines(path)
    default = os.path.join(WORDLIST_DIR, "admin_paths.txt")
    if os.path.isfile(default):
        return _read_lines(default)
    return None


def resolve_passwords(args) -> list[str]:
    pw = list(BUILTIN_PASSWORDS)
    if args and getattr(args, "wordlist", None):
        pw = _read_lines(args.wordlist) or pw
    else:
        default = os.path.join(WORDLIST_DIR, "passwords_top10000.txt")
        if os.path.isfile(default):
            pw = _read_lines(default) or pw
    return pw


def resolve_usernames(args) -> list[str]:
    users = list(BUILTIN_USERS)
    if args and getattr(args, "userlist", None):
        return _read_lines(args.userlist) or users
    default = os.path.join(WORDLIST_DIR, "usernames.txt")
    if os.path.isfile(default):
        extra = _read_lines(default) or []
        users = sorted(set(users + extra))
    return users


def ensure_wordlists(fetch: bool = False) -> list[str]:
    """Return paths that exist. With fetch=True, download the curated set."""
    os.makedirs(WORDLIST_DIR, exist_ok=True)
    status: list[str] = []
    for name, url in DOWNLOADS.items():
        target = os.path.join(WORDLIST_DIR, name)
        if os.path.isfile(target) and os.path.getsize(target) > 0:
            status.append(f"{name}: present")
            continue
        if not fetch:
            status.append(f"{name}: missing (use --fetch-wordlists)")
            continue
        try:
            urllib.request.urlretrieve(url, target)
            status.append(f"{name}: downloaded")
        except Exception as e:
            status.append(f"{name}: failed ({type(e).__name__})")
    return status


def _read_lines(path: str, cap: int = 2_000_000) -> list[str]:
    lines: list[str] = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    lines.append(line)
                if len(lines) >= cap:
                    break
    except OSError:
        return []
    return lines
