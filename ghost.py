"""
Sisi Automation — Ghost Mode Harness
=====================================
Anonymity layer: auto-detects Tor/WARP, routes all traffic through SOCKS5.
Drop-in module — import ghost, call ghost.activate(), done.

Usage:
    import ghost
    ghost.activate()          # auto-detect, prefer Tor
    ghost.activate("tor")     # force Tor
    ghost.activate("warp")    # force WARP
    ghost.activate(None)      # direct (no proxy)

    # After activate(), use ghost.session for all requests:
    ghost.session.get("https://api.target.com/endpoint")

    # Verify you're anonymized:
    ghost.whoami()            # returns {"ip": "...", "proxy": "tor"|"warp"|"direct"}
"""

import socket
import requests
import urllib3

urllib3.disable_warnings()

# ── Proxy registry ───────────────────────────────────────
PROXIES = {
    "tor":  ("127.0.0.1", 9050, "socks5h"),   # DNS through proxy (no leaks)
    "warp": ("127.0.0.1", 40000, "socks5"),
}

_session = None
_active_proxy = None


def _probe(host, port):
    """TCP connect probe — returns True if port is alive."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        result = s.connect_ex((host, port))
        s.close()
        return result == 0
    except Exception:
        return False


def detect():
    """Return the first available proxy name, or None for direct."""
    for name, (host, port, _) in PROXIES.items():
        if _probe(host, port):
            return name
    return None


def activate(proxy="auto"):
    """
    Activate ghost mode. Sets up a global requests.Session with proxy routing.

    Args:
        proxy: "auto" (detect, prefer Tor first), "tor", "warp", or None (direct)
    """
    global _session, _active_proxy

    if proxy == "auto":
        # Prefer Tor
        for name in ["tor", "warp"]:
            if _probe(*PROXIES[name][:2]):
                proxy = name
                break
        else:
            proxy = None

    _session = requests.Session()
    _session.verify = False

    if proxy and proxy in PROXIES:
        host, port, scheme = PROXIES[proxy]
        proxy_url = f"{scheme}://{host}:{port}"
        _session.proxies.update({"http": proxy_url, "https": proxy_url})
        _active_proxy = proxy
        print(f"👻 Ghost mode: {proxy.upper()} ({proxy_url})")
    else:
        _active_proxy = None
        print("⚠️  Ghost mode: DIRECT (no proxy)")

    return _active_proxy


def deactivate():
    """Drop proxy — go direct."""
    global _session, _active_proxy
    _session = requests.Session()
    _session.verify = False
    _active_proxy = None
    print("👻 Ghost mode: OFF")


def session():
    """Get the active ghost session. Auto-activates if not yet set."""
    global _session
    if _session is None:
        activate()
    return _session


def active():
    """Name of active proxy ('tor', 'warp', None)."""
    return _active_proxy


def whoami():
    """Check your visible IP — verifies ghost mode is working."""
    s = _session if _session else requests.Session()
    try:
        r = s.get("https://api.ipify.org", timeout=15)
        ip = r.text.strip()
        return {"ip": ip, "proxy": _active_proxy or "direct"}
    except Exception as e:
        return {"ip": None, "proxy": _active_proxy or "direct", "error": str(e)}


# ── Convenience: drop-in replacement for requests.get/post/etc ──
def get(url, **kwargs):
    s = _session if _session else requests
    return s.get(url, **kwargs)


def post(url, **kwargs):
    s = _session if _session else requests
    return s.post(url, **kwargs)


def put(url, **kwargs):
    s = _session if _session else requests
    return s.put(url, **kwargs)


def delete(url, **kwargs):
    s = _session if _session else requests
    return s.delete(url, **kwargs)


def patch(url, **kwargs):
    s = _session if _session else requests
    return s.patch(url, **kwargs)


# ── Self-test ────────────────────────────────────────────
if __name__ == "__main__":
    print("=== Ghost Mode Self-Test ===\n")
    print(f"Detected: {detect() or 'none'}")
    activate()
    print(f"Active:   {active()}")
    print(f"Identity: {whoami()}")
    deactivate()
    print(f"Identity: {whoami()}")
    print("\nDone.")
