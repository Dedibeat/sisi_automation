#!/usr/bin/env python3
"""
SISi Token Refresh — browser-assisted silent re-auth
=====================================================
SISI access tokens expire after 8 hours. This tool refreshes the token
using the browser's live SSO session (no password needed if you're
already logged into auth.num.edu.mn).

Flow:
  1. Opens the OAuth authorize URL in your default browser
  2. Your browser silently redirects to signin.html#access_token=...
     (no login if your NUM session is alive)
  3. Copy the FULL URL from the address bar and paste it here
  4. New token is verified and saved to auth_data.json

Usage:
    python3 refresh_auth.py
    python3 refresh_auth.py --url '<paste-url>'   # or pass directly

Works with: sisi_bot.py, sisiprep.py, dashboard.py
"""

import argparse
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
    m = re.search(r"access_token=([A-Za-z0-9_\-]+)", url)
    if not m:
        return None
    token = m.group(1)
    em = re.search(r"expires_in=(\d+)", url)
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
    import datetime
    exp = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8))) + \
        datetime.timedelta(seconds=expires_in)
    data["expires_in"] = exp.strftime("%a %b %d %Y %H:%M:%S GMT+0800")
    AUTH_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2))
    return data


def main():
    ap = argparse.ArgumentParser(description="SISi token refresh")
    ap.add_argument("--url", default="", help="paste the full signin URL")
    args = ap.parse_args()

    url = args.url
    if not url:
        print("🌐 Opening browser for silent SSO re-auth...")
        print(f"   URL: {AUTHORIZE_URL[:80]}...")
        webbrowser.open(AUTHORIZE_URL)
        print()
        print("👉 After the page redirects, COPY THE FULL URL from the address bar")
        print("   (it starts with https://stud-sisi.num.edu.mn/signin.html#access_token=...)\n")
        try:
            url = input("Paste URL here: ").strip()
        except EOFError:
            print("no input — aborting")
            sys.exit(1)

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
