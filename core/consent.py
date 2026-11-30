"""First-run terms acceptance for distributed SCANIX builds.

The acceptance is stored per user (APPDATA on Windows, ~/.config elsewhere) so
an EXE shared with friends shows the terms once, then stays out of the way.
"""
from __future__ import annotations

import json
import os
import sys
import time

TERMS_VERSION = 1

TERMS = """
  SCANIX - Authorized Website Security Assessment
  by Hirun Hansaka | INK Studio
  ------------------------------------------------------------
  This tool sends security probes to the target you enter.

  By continuing you confirm that:
    * you own the target, or you have written permission to test it;
    * you understand scanning can be logged, rate-limited or disruptive;
    * you will handle all reports as confidential;
    * you will not use this tool to harass, extort or attack third parties.

  Unauthorized scanning is illegal in most jurisdictions. The author of this
  tool accepts no liability for misuse or damage caused by it.
"""


def _config_dir() -> str:
    base = os.environ.get("APPDATA") or os.environ.get("XDG_CONFIG_HOME")
    if not base:
        base = os.path.join(os.path.expanduser("~"), ".config")
    # Keep the legacy folder so existing consent survives the display rename.
    return os.path.join(base, "SiteCheck")


def consent_path() -> str:
    return os.path.join(_config_dir(), "consent.json")


def is_accepted() -> bool:
    try:
        with open(consent_path(), "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        return False
    return (
        isinstance(payload, dict)
        and payload.get("accepted") is True
        and int(payload.get("terms_version", 0)) >= TERMS_VERSION
    )


def record_acceptance(source: str) -> None:
    os.makedirs(_config_dir(), exist_ok=True)
    payload = {
        "accepted": True,
        "terms_version": TERMS_VERSION,
        "accepted_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "source": source,
        "platform": sys.platform,
    }
    with open(consent_path(), "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)


def ensure_consent(args) -> bool:
    """
    Return True when the operator has accepted the terms.

    Non-interactive runs must pass --accept-terms (or set
    SCANIX_ACCEPT_TERMS=1; the legacy SITECHECK_ACCEPT_TERMS=1 still works)
    so scripts cannot silently skip the notice.
    """
    if is_accepted():
        return True

    accepted_env = (
        os.environ.get("SCANIX_ACCEPT_TERMS") == "1"
        or os.environ.get("SITECHECK_ACCEPT_TERMS") == "1"
    )
    if getattr(args, "accept_terms", False) or accepted_env:
        try:
            record_acceptance("flag")
        except OSError:
            pass
        return True

    if not sys.stdin.isatty():
        print(TERMS)
        print("  Non-interactive shell. Pass --accept-terms once to record acceptance.")
        return False

    print(TERMS)
    try:
        answer = input("  Type I AGREE to continue: ").strip().upper()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    if answer != "I AGREE":
        print("  Terms not accepted. Exiting.")
        return False
    try:
        record_acceptance("prompt")
    except OSError:
        pass
    return True
