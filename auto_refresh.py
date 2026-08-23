#!/usr/bin/env python3
"""
auto_refresh.py — Fully automatic SISi token refresh (no manual steps after setup)
===================================================================================
The 8-hour access token can be renewed silently as long as your browser has a
live SSO session on auth.num.edu.mn. This tool automates that renewal with a
PERSISTENT Chrome profile (~/.sisi_browser), so the session survives restarts.

One-time setup (interactive login):
    python3 auto_refresh.py --login
    # a Chrome window opens on the NUM login page → sign in ONCE
    # the tool captures the token + saves the session profile for next time

After that, refresh is fully automatic:
    python3 auto_refresh.py --check       # refresh only if <1h left (cron-safe)
    python3 auto_refresh.py --force       # refresh now regardless
    python3 auto_refresh.py --daemon 900  # poll; refresh when <1h remains

The refreshed token is written to auth_data.json — sisi_bot.py, dashboard.py
and sisiprep.py pick it up automatically (they reload on file change).

Works headless after the first --login (no interaction needed).
"""

import argparse
import json
import re
import sys
import time
import datetime
from pathlib import Path

from selenium import webdriver
from selenium.common.exceptions import NoSuchWindowException, WebDriverException
from selenium.webdriver.chrome.options import Options

ROOT = Path(__file__).parent
AUTH_FILE = ROOT / "auth_data.json"
PROFILE = Path.home() / ".sisi_browser"

CLIENT_ID = "20d377504a8146019cd7fcc424fbbaab"
AUTHORIZE_URL = (
    "https://auth.num.edu.mn/oauth2/OAuth/Authorize"
    f"?client_id={CLIENT_ID}"
    "&redirect_uri=https%3A%2F%2Fstud-sisi.num.edu.mn%2Fsignin.html"
    "&state=my-nonce"
    "&scope=bio%20notes"
    "&response_type=token"
)
DEFAULT_TTL = 28800  # 8h


def _token_from_value(value):
    """Extract an OAuth implicit-flow token from a URL or captured fragment."""
    if not value:
        return None
    match = re.search(r"(?:^|[?#&])access_token=([^&#\s]+)", str(value))
    if not match:
        return None
    token = match.group(1)
    expires = re.search(r"(?:^|[?#&])expires_in=(\d+)", str(value))
    return token, int(expires.group(1)) if expires else DEFAULT_TTL


def token_ttl_seconds():
    """Remaining seconds on the current token (None if unknown)."""
    try:
        data = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
        ep = data.get("expires_epoch")
        if ep:
            return int(ep) - time.time()
        # fall back to the human-readable string (e.g. "Thu Aug 13 2026 19:21:50 GMT+0800")
        exp = (data.get("expires_in") or "").strip()
        m = re.match(r"(\w{3}) (\w{3}) (\d{1,2}) (\d{4}) (\d{2}):(\d{2}):(\d{2})", exp)
        if not m:
            return None
        _, mon, day, yr, hh, mm, ss = m.groups()
        months = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
                  "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}
        if mon not in months:
            return None
        exp_dt = datetime.datetime(int(yr), months[mon], int(day),
                                   int(hh), int(mm), int(ss),
                                   tzinfo=datetime.timezone(datetime.timedelta(hours=8)))
        return (exp_dt - datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8)))).total_seconds()
    except Exception:
        return None


def verify_token(token):
    """Confirm the token works against the IDP. Returns (ok, username)."""
    import requests
    try:
        r = requests.get(
            "https://auth.num.edu.mn/resource/Me",
            headers={"Authorization": f"Bearer {token}"},
            timeout=30, verify=False,
        )
        if r.status_code == 401:
            return False, "rejected (401)"
        if not r.ok:
            return False, f"HTTP {r.status_code}"
        me = {i["Type"]: i["Value"] for i in r.json()}
        return True, me.get("username", "?")
    except Exception as e:
        return False, str(e)[:80]


def save_token(token, expires_in):
    """Write the token (and machine-readable expiry) to auth_data.json."""
    if AUTH_FILE.exists():
        data = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
    else:
        data = {}
    data["access_token"] = token
    data["expires_epoch"] = int(time.time() + expires_in)
    data["expires_in"] = (datetime.datetime.now(
        datetime.timezone(datetime.timedelta(hours=8))) +
        datetime.timedelta(seconds=expires_in)).strftime("%a %b %d %Y %H:%M:%S GMT+0800")
    AUTH_FILE.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return data


def _driver(headless):
    opts = Options()
    if headless:
        opts.add_argument("--headless=new")
    opts.add_argument(f"--user-data-dir={PROFILE}")
    opts.add_argument("--no-first-run")
    opts.add_argument("--no-default-browser-check")
    opts.add_argument("--no-sandbox")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--window-size=1280,900")
    try:
        return webdriver.Chrome(options=opts)
    except WebDriverException as exc:
        if "user data directory is already in use" in str(exc).lower():
            raise RuntimeError(
                f"browser profile {PROFILE} is already in use; close the SISi "
                "auto-refresh window and try again"
            ) from exc
        raise RuntimeError(f"could not start Chrome: {exc}") from exc


def _protect_signin_callback(driver):
    """Capture signin.html before its script closes the OAuth callback tab.

    The real callback page calls ``window.close()`` unconditionally after
    notifying its opener.  A direct Selenium navigation has no opener, so the
    page closes the only WebDriver window before the polling loop can read the
    URL.  Chrome DevTools' new-document hook runs before page JavaScript and
    lets us both retain the fragment and neutralize that close call.
    """
    driver.execute_cdp_cmd(
        "Page.addScriptToEvaluateOnNewDocument",
        {"source": r"""
(() => {
  try {
    const fragment = window.location.hash || "";
    if (fragment.includes("access_token=")) {
      window.__sisi_auth_fragment = fragment;
      window.name = "sisi-auth:" + fragment;
    }
  } catch (_) {}
  try {
    window.close = function () {};
  } catch (_) {}
})();
"""},
    )


def _captured_browser_values(driver, url):
    """Return token candidates from the URL and the callback guard."""
    values = [url]
    try:
        values.append(driver.execute_script(
            "return window.__sisi_auth_fragment || window.name || '';"))
    except Exception:
        pass
    return values


def refresh(interactive=False, wait=300):
    """
    Drive the browser through the silent SSO re-auth.

    interactive=True → headed, waits for a manual login (first-time setup).
    Returns (token, expires_in) or raises RuntimeError with a reason.
    """
    driver = _driver(headless=not interactive)
    try:
        # Install this before navigating: signin.html closes itself as soon as
        # its first script runs, so installing it after driver.get() is too
        # late.
        _protect_signin_callback(driver)
        driver.get(AUTHORIZE_URL)
        deadline = time.time() + wait
        token = None
        expires_in = DEFAULT_TTL
        while time.time() < deadline:
            try:
                url = driver.current_url
            except NoSuchWindowException as exc:
                raise RuntimeError(
                    "the SSO callback window closed before its token could be captured"
                ) from exc

            # Check both the URL and the pre-document capture.  The callback
            # page may remove its fragment while it hands the token to the
            # opener, even when the close call is blocked.
            for value in _captured_browser_values(driver, url):
                parsed = _token_from_value(value)
                if parsed:
                    token, expires_in = parsed
                    break
            if token:
                break

            # fallback: the SPA stores it in localStorage on stud-sisi
            try:
                ls = driver.execute_script(
                    "return localStorage.getItem('access_token')")
                if ls:
                    token = ls
                    try:
                        ex = driver.execute_script(
                            "return localStorage.getItem('expires_in')")
                        if ex and str(ex).isdigit() and int(ex) > 1000:
                            expires_in = int(ex)
                    except Exception:
                        pass
                    break
            except Exception:
                pass
            # no live SSO session → we're on the login page
            if "account/login" in url and not interactive:
                raise RuntimeError("no SSO session — run: python3 auto_refresh.py --login")
            time.sleep(0.4)
        if not token:
            raise RuntimeError("timed out waiting for token")
        return token, expires_in
    finally:
        try:
            driver.quit()
        except Exception:
            # signin.html can still race the final cleanup on older Chrome
            # versions.  The token has already been captured at this point.
            pass


def do_refresh(interactive=False, force=False):
    ttl = token_ttl_seconds()
    if not force and ttl is not None and ttl > 3600:
        print(f"✅ token still valid for {ttl / 3600:.1f}h — no refresh needed")
        return True

    if interactive:
        print("🌐 Opening browser — sign in ONCE (the session is saved for next time)...")
    else:
        print("🔄 refreshing token via saved browser session...")

    token, expires_in = refresh(interactive=interactive)
    ok, who = verify_token(token)
    if not ok:
        raise RuntimeError(f"token verification failed: {who}")

    save_token(token, expires_in)
    print(f"✅ Token refreshed for {who} (expires in ~{expires_in // 3600}h)")
    print("   → auth_data.json updated. Bot/dashboard reload it automatically.")
    return True


def main():
    ap = argparse.ArgumentParser(description="Automatic SISi token refresh")
    ap.add_argument("--login", action="store_true",
                    help="interactive one-time login (headed browser)")
    ap.add_argument("--force", action="store_true",
                    help="refresh even if the token is still valid")
    ap.add_argument("--check", action="store_true",
                    help="refresh only when <1h remains (default behaviour)")
    ap.add_argument("--daemon", type=int, metavar="SECONDS", default=0,
                    help="poll continuously, refresh when <1h remains")
    args = ap.parse_args()

    if args.daemon:
        print(f"⏳ auto-refresh daemon started (check every {args.daemon}s)")
        while True:
            try:
                do_refresh(interactive=False, force=False)
            except Exception as e:
                print(f"⚠ {e}")
            time.sleep(args.daemon)
        return

    interactive = bool(args.login)
    try:
        do_refresh(interactive=interactive, force=args.force)
    except RuntimeError as e:
        print(f"❌ {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
