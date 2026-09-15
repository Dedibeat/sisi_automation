#!/usr/bin/env python3
"""
sisi_stud_surface.py — map + IDOR-test the live student API surface (stud-api).

The student SPA (app.js) hard-codes its endpoint set.  This probes each one with
GET and POST under three auth modes:
    mine    : valid token + the caller's own sih
    foreign : valid token + an all-zero sih   (IDOR test — sih honored?)
    anon    : no token at all                  (broken-access-control test)

Anything that returns 200 data is printed with a byte length + a short body
preview, and the mine/foreign bodies are md5-compared so an sih-honoring
(possibly IDOR) endpoint stands out.

Read-only.  No writes.  Ghost/Tor.

Usage:
    python3 sisi_stud_surface.py               # full matrix
    python3 sisi_stud_surface.py --only main/  # filter by path substring
"""
import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import ghost

ROOT = Path(__file__).parent
FOREIGN = "00000000-0000-0000-0000-000000000000"

# endpoint -> extra params beyond sih (best-known shape from app.js)
ENDPOINTS = {
    # main
    "main/info": {"curID": 5261},
    "main/menulist": {},
    "main/getModals": {"acid": 181946},
    "main/currentyr": {},
    "main/curriculumGroup": {},
    "main/curriculumGroupCourses": {},
    "main/docs": {},
    "main/getManuals": {},
    "main/gpa": {"curID": 5261},
    "main/resultwords": {},
    "main/transcripts": {"curID": 5261},
    "main/transcriptStatistic": {"curID": 5261},
    "main/StudNews": {},
    "main/GetStudCurrentCourses": {},
    "main/GetServiceCharges": {},
    "main/getPaymentSemesters": {},
    "main/getQuestions": {},
    "main/getTeachers": {"courseactualid": 1},
    "main/getToiroh": {},
    "main/getManagementStatus": {},
    "main/graduate_info": {},
    "main/upperEnglish": {},
    # balance / bank
    "BalanceAccount/StudBalance": {},
    "BalanceAccount/bankAccounts": {},
    "BalanceAccount/befUldegdel": {},
    "BalanceAccount/lastUldegdel": {},
    "BalanceAccount/transaction_details": {},
    # card
    "card/list": {},
    "card/status": {},
    "card/getOrderData": {},
    # journal
    "journal/topicPlans": {"acid": 181946},
    "journal/Attendance": {"subjID": 41294},
    "journal/Assignment": {"subjID": 41294},
    # sdp
    "sdp/current": {},
    "sdp/list": {},
    "sdp/fulfillment": {},
    "sdp/fulfillmentSummary": {},
    # studsuccess
    "studsuccess/get/types": {},
    "studsuccess/get/suc1": {},
    "studsuccess/get/suc2": {},
    "studsuccess/get/suc3": {},
    "studsuccess/get/suc4": {},
    "studsuccess/get/suc5": {},
    # schedule
    "Schedule/CourseSchedule": {},
    "Schedule/ExamSchedule": {},
    # topMenus
    "topMenus/units": {},
    "topMenus/Buildings": {},
    "topMenus/curriculumGroups": {"curid": 5261},
    "topMenus/curriculumGroupCourse": {"curid": 5261},
}
BASE = "https://stud-api.num.edu.mn"


def md5(t):
    return hashlib.md5(t.encode("utf-8", "replace")).hexdigest()[:8]


def call(sess, path, params, token):
    h = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"} if token else {}
    out = {}
    for meth in ("GET", "POST"):
        try:
            if meth == "GET":
                r = sess.get(f"{BASE}/{path}", params=params, headers=h, timeout=14)
            else:
                r = sess.post(f"{BASE}/{path}", params=params, headers=h, timeout=14)
            out[meth] = (r.status_code, r.text)
        except Exception as e:
            out[meth] = ("ERR", type(e).__name__)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="")
    args = ap.parse_args()

    ghost.activate("tor")
    sess = ghost.session()
    auth = json.loads((ROOT / "auth_data.json").read_text())
    tok = auth["access_token"]
    sih = auth["sih"]

    eps = {k: v for k, v in ENDPOINTS.items() if args.only in k}
    print(f"probing {len(eps)} endpoints via Tor\n")
    print(f"{'endpoint':36s} {'meth':5s} {'mine':16s} {'foreign(0)':16s} {'anon':16s} idor?")
    for path, extra in sorted(eps.items()):
        mine = call(sess, path, {"sih": sih, **extra}, tok)
        fore = call(sess, path, {"sih": FOREIGN, **extra}, tok)
        anon = call(sess, path, {"sih": sih, **extra}, None)
        for meth in ("GET", "POST"):
            m = mine[meth]
            f = fore[meth]
            a = anon[meth]
            if not isinstance(m[0], int):
                continue
            # only print rows that are not a plain 404/405 on every mode
            statuses = {m[0], f[0] if isinstance(f[0], int) else 0, a[0] if isinstance(a[0], int) else 0}
            if statuses <= {404, 405}:
                continue
            idor = ""
            if m[0] == 200 and f[0] == 200 and isinstance(m[1], str) and isinstance(f[1], str):
                idor = "SAME" if md5(m[1]) == md5(f[1]) else "DIFFERS⚠"
            print(f"{path:36s} {meth:5s} "
                  f"{str(m[0])+'/'+str(len(m[1])):16s} "
                  f"{str(f[0])+'/'+str(len(f[1])):16s} "
                  f"{str(a[0])+'/'+str(len(a[1])):16s} {idor}")
            if m[0] == 200 and len(m[1]) > 2:
                print(f"      body: {m[1][:150].strip()!r}")
        time.sleep(0.15)


if __name__ == "__main__":
    main()
