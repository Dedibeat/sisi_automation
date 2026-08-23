#!/usr/bin/env python3
"""
SISi Token Refresh — browser-assisted silent re-auth
=====================================================
SISI access tokens expire after 8 hours. This tool refreshes the token
using the browser's live SSO session (no password needed if you're
already logged into auth.num.edu.mn).

Flow:
  1. Opens the saved Selenium browser profile
  2. The browser silently redirects to signin.html#access_token=...
     (no login if your NUM session is alive)
  3. Captures the token before signin.html closes its callback window
  4. New token is verified and saved to auth_data.json

Usage:
    python3 refresh_auth.py
    python3 refresh_auth.py --url '<paste-url>'   # or pass directly

The first automatic run may require signing in inside the opened browser. The
profile is shared with auto_refresh.py and saved at ~/.sisi_browser.

For an already-captured callback URL, --url remains available.

Works with: sisi_bot.py, sisiprep.py, dashboard.py
"""

import argparse
import datetime
import json
import re
import sys
import webbrowser
from pathlib import Path

ROOT = Path(__file__).parent
AUTH_FILE = ROOT / "auth_data.json"

CLIENT_ID = "20d377504a8146019cd7fcc424fbbaab"
REDIRECT = "https://stud-sisi.num.edu.mn/signin.html"
SCOPE = "bio notes"
AUTHORIZE_URL = (
    "https://auth.num.edu.mn/oauth2/OAuth/Authorize"
    f"?client_id={CLIENT_ID}"
    f"&redirect_uri={REDIRECT.replace(':', '%3A').replace('/', '%2F')}"
    "&state=my-nonce"
    f"&scope={SCOPE.replace(' ', '%20')}"
    "&response_type=token"
)


def parse_token(url):
    """Extract access_token + expires_in from signin.html#fragment."""
    m = re.search(r"(?:^|[?#&])access_token=([^&#\s]+)", url)
    if not m:
        return None
    token = m.group(1)
    em = re.search(r"(?:^|[?#&])expires_in=(\d+)", url)
    expires_in = int(em.group(1)) if em else 28800
    return token, expires_in


def verify(token):
    import requests
    r = requests.get(
        "https://auth.num.edu.mn/resource/Me",
        headers={"Authorization": f"Bearer {token}"},
        timeout=30,
    )
    if r.status_code == 401:
        return False, "token rejected (401)"
    if not r.ok:
        return False, f"HTTP {r.status_code}"
    me = {i["Type"]: i["Value"] for i in r.json()}
    return True, me.get("username", "?")


def save_token(token, expires_in):
    if AUTH_FILE.exists():
        data = json.loads(AUTH_FILE.read_text())
    else:
        data = {}
    data["access_token"] = token
    exp = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8))) + \
        datetime.timedelta(seconds=expires_in)
    data["expires_epoch"] = int(exp.timestamp())
    data["expires_in"] = exp.strftime("%a %b %d %Y %H:%M:%S GMT+0800")
    AUTH_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return data


def refresh_with_browser():
    """Use the Selenium flow that protects signin.html from closing early."""
    from auto_refresh import refresh
    return refresh(interactive=True)


def main():
    ap = argparse.ArgumentParser(description="SISi token refresh")
    ap.add_argument("--url", default="", help="paste the full signin URL")
    args = ap.parse_args()

    url = args.url
    if not url:
        # signin.html closes itself after calling window.opener.oauth.signin.
        # Opening it with webbrowser.open() therefore races the old
        # copy-the-URL flow.  Selenium captures the fragment before that
        # callback script can close the window.
        print("🌐 Opening a protected browser session for silent SSO re-auth...")
        try:
            token, expires_in = refresh_with_browser()
        except (ImportError, RuntimeError) as exc:
            print(f"⚠ automatic browser capture unavailable: {exc}")
            print("   Falling back to manual URL capture in your default browser.")
            print(f"   URL: {AUTHORIZE_URL[:80]}...")
            webbrowser.open(AUTHORIZE_URL)
            print()
            print("👉 If the callback tab stays open, copy its full URL and paste it here")
            print("   (it starts with https://stud-sisi.num.edu.mn/signin.html#access_token=...)\n")
            try:
                url = input("Paste URL here: ").strip()
            except EOFError:
                print("no input — aborting")
                sys.exit(1)
        else:
            ok, who = verify(token)
            if not ok:
                print(f"❌ token verification failed: {who}")
                sys.exit(1)
            save_token(token, expires_in)
            print(f"✅ Token refreshed for {who} (expires in ~{expires_in//3600}h)")
            print("   → auth_data.json updated. Restart sisi_bot --monitor if it was running.")
            return

    if not url:
        print("❌ empty input")
        sys.exit(1)

    tok = parse_token(url)
    if not tok:
        print("❌ no access_token found in that URL")
        print("   Expected format: ...signin.html#access_token=XXX&expires_in=28800")
        sys.exit(1)

    token, expires_in = tok
    ok, who = verify(token)
    if not ok:
        print(f"❌ token verification failed: {who}")
        sys.exit(1)

    save_token(token, expires_in)
    print(f"✅ Token refreshed for {who} (expires in ~{expires_in//3600}h)")
    print("   → auth_data.json updated. Restart sisi_bot --monitor if it was running.")


if __name__ == "__main__":
    main()
