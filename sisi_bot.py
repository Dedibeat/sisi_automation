#!/usr/bin/env python3
"""
SISi Bot — Course Selection Auto-Selector
==========================================
Monitors the SISI selection window and executes the optimal course
selection plan the moment it opens. Replicates the exact payloads the
official SPA sends (verified from app.js static analysis).

Flow (mirrors the official UI):
  1. Poll redis-get-student-selection-management until isstart=true
  2. For each target course:
       a. Load schedule groups (redis-get-course-schedule)
       b. Pick best group (orgtype match → free seats → no time conflict)
       c. POST /crequest {CourseID, FK_curID, huvaariud:{hid:""}, sih, groupid}
  3. Verify selections appeared (redis-get-student-selected-course)
  4. POST /mrequest {sih, courses:[...], curid, method:"courseconfirm"}
  5. Verify confirmations (redis-get-student-confirmed-course)

Safety:
  - NEVER sends courseconfirm for courses with charge > 0 (would create a
    QPay invoice) unless --pay-ok is passed.
  - dry-run mode (default for --select) shows everything without writing.
  - Full audit log to bot.log

Usage:
    python3 sisi_bot.py --dry-run          # show what would be done
    python3 sisi_bot.py --monitor          # poll until window opens, then select
    python3 sisi_bot.py --monitor --every 30
    python3 sisi_bot.py --select           # force attempt now (fails if closed)
    python3 sisi_bot.py --select --pay-ok  # allow confirming paid courses too
    python3 sisi_bot.py --monitor --courses 26013,26017,26042
"""

import argparse
import json
import os
import re
import sys
import time
import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from sisi import Client, AuthExpired
from sisiprep import Collector, best_group, DAYS

ROOT = Path(__file__).parent
LOG = ROOT / "bot.log"
CURID = 5261
POLL_DEFAULT = 20  # seconds between window checks

AUTH_DATA_FILE = ROOT / "auth_data.json"
_auth_mtime = None
_last_autorefresh = 0.0


def _fresh_client():
    """Create a client, reloading auth_data.json if it changed (token refresh)."""
    global _auth_mtime
    try:
        mt = AUTH_DATA_FILE.stat().st_mtime
    except Exception:
        mt = 0
    if _auth_mtime is not None and mt != _auth_mtime:
        log(f"♻ auth_data.json changed — reloading token")
    _auth_mtime = mt
    return Client()


def log(msg):
    line = f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def notify(msg):
    """Desktop notification (best effort) + terminal bell."""
    print("\a", end="", flush=True)
    try:
        import subprocess
        subprocess.run(["notify-send", "🎓 SISi Bot", msg], timeout=3)
    except Exception:
        pass


# ── Window detection ─────────────────────────────────────
def window_open(client):
    """True when the selection window is open (multiple signals)."""
    try:
        m = client.selection_management(CURID) or {}
        if isinstance(m, dict):
            if m.get("errorCode") == -1 or m.get("errorDesc") == "empty":
                return False, m
            if m.get("isstart") in (True, "true", 1, "1"):
                return True, m
            # some windows respond with a date range
            if m.get("startdate") or m.get("startDate") or m.get("start"):
                return True, m
            return False, m
        return False, m
    except AuthExpired:
        raise
    except Exception as e:
        log(f"⚠ window check error: {e}")
        return False, {}


def checks_ready(client):
    """courseChecks per course must no longer be errorCode:-1 (real signal)."""
    try:
        plan = client.course_plan(CURID) or []
        nonempty = [c for c in plan if isinstance(c.get("courseChecks"), dict)
                    and c["courseChecks"].get("errorCode") != -1]
        return len(nonempty) > 0, nonempty
    except AuthExpired:
        raise
    except Exception:
        return False, []


# ── Selection execution ──────────────────────────────────
def select_courses(client, course_ids, dry_run, pay_ok, schedule_choices=None):
    """Execute the selection plan. Returns summary dict."""
    col = Collector(client)
    sih = client.sih
    results = {"crequest": [], "confirm": None, "errors": []}

    # refresh plan to get studOrgtype + charge + courseChecks
    plan = {c["courseid"]: c for c in (col.plan() or [])}
    targets = [plan.get(cid) for cid in course_ids]
    targets = [t for t in targets if t]

    if not targets:
        log("❌ No target courses found in plan!")
        return results

    log(f"🎯 Targets: {', '.join(t['subjectid'] for t in targets)}")

    # ── STEP 1: crequest per course (pick best group) ──
    chosen_hids = []
    for c in targets:
        cid = c["courseid"]
        log(f"→ {c['subjectid']} ({cid}): checking schedule...")
        sched = col.schedules(cid)
        preferred = (schedule_choices or {}).get(str(cid)) or (schedule_choices or {}).get(cid)
        bg = best_group(c, sched, chosen_hids, c.get("studOrgtype"), preferred)
        if not bg:
            reason = "chosen schedule is no longer available" if preferred else "no Ulaanbaatar group"
            log(f"   ⚠ {reason} — skipping")
            results["errors"].append(f"{c['subjectid']}: {reason}")
            continue
        group = bg["group"]
        scheds = bg["scheds"]
        hids = [s["hid"] for s in scheds]
        if bg["conflict"]:
            log(f"   ⚠ chosen group {group.get('id')} conflicts with another course's timeslot")
        if bg["free"] <= 0:
            log(f"   ⚠ group {group.get('id')} has 0 free seats — will be waitlisted/rejected")
        huvaariud = {str(h): "" for h in hids}
        payload = {
            "CourseID": cid,
            "FK_curID": CURID,
            "huvaariud": huvaariud,
            "sih": sih,
            "groupid": c.get("groupid"),
        }
        log(f"   payload: {json.dumps(payload, ensure_ascii=False)[:160]}...")
        if dry_run:
            log(f"   [dry-run] would POST /crequest → group {group.get('id')} "
                f"hids={hids} ({bg['free']} free)")
            results["crequest"].append({"courseid": cid, "hids": hids, "dry": True})
            chosen_hids.extend(scheds)
            continue
        try:
            r = client.crequest(payload)
            log(f"   ✓ /crequest → {json.dumps(r, ensure_ascii=False)[:200]}")
            ok = isinstance(r, dict) and r.get("success") in (True, "true", 1) or \
                 (isinstance(r, dict) and r.get("errorCode") in (None, 0, 200))
            results["crequest"].append({"courseid": cid, "hids": hids, "resp": r, "ok": ok})
            if not ok and isinstance(r, dict) and r.get("errorDesc"):
                results["errors"].append(f"{c['subjectid']}: {r['errorDesc']}")
            chosen_hids.extend(scheds)
        except Exception as e:
            log(f"   ✗ /crequest error: {e}")
            results["errors"].append(f"{c['subjectid']}: {e}")
        time.sleep(0.5)  # gentle pacing, don't hammer

    if dry_run:
        log("🏁 dry-run complete — no writes performed")
        return results

    # ── STEP 2: verify selection appeared ──
    time.sleep(1)
    try:
        sel = client.selected_courses() or []
        sel_ids = [s.get("courseid") for s in sel] if isinstance(sel, list) else []
        log(f"📋 selected now: {sel_ids}")
    except Exception as e:
        log(f"⚠ couldn't verify selection: {e}")
        sel_ids = []

    # ── STEP 3: courseconfirm (skip if any course has charge > 0) ──
    ok_ids = [r["courseid"] for r in results["crequest"]]
    paid = [c["subjectid"] for c in targets if (c.get("charge") or 0) > 0]
    if paid and not pay_ok:
        log(f"⚠ SKIPPING confirm: {paid} have tuition fee (charge>0). "
            f"Use --pay-ok to confirm them (creates payment invoice).")
        ok_ids = [c for c in targets if (plan.get(c) or {}).get("charge", 0) == 0]

    if not ok_ids:
        log("ℹ nothing to confirm")
        return results

    confirm_payload = {"sih": sih, "courses": ok_ids, "curid": CURID, "method": "courseconfirm"}
    log(f"💳 /mrequest courseconfirm → courses={ok_ids}")
    try:
        r = client.mrequest(confirm_payload)
        log(f"   ✓ response → {json.dumps(r, ensure_ascii=False)[:300]}")
        results["confirm"] = r
    except Exception as e:
        log(f"✗ confirm error: {e}")
        results["errors"].append(f"confirm: {e}")

    # ── STEP 4: verify confirmed ──
    time.sleep(1)
    try:
        conf = client.confirmed_courses() or []
        conf_ids = [s.get("courseid") for s in conf] if isinstance(conf, list) else []
        log(f"✅ confirmed: {conf_ids}")
        results["confirmed"] = conf_ids
    except Exception as e:
        log(f"⚠ couldn't verify confirmed: {e}")

    return results


# ── Monitor loop ─────────────────────────────────────────
def token_ttl():
    """Remaining seconds until the token in auth_data.json expires (None if unknown)."""
    try:
        data = json.loads(AUTH_DATA_FILE.read_text(encoding="utf-8"))
        # prefer the machine-readable epoch written by auto_refresh.py
        ep = data.get("expires_epoch")
        if ep:
            return int(ep) - time.time()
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
        now = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8)))
        return (exp_dt - now).total_seconds()
    except Exception:
        return None


def monitor(client, course_ids, every, dry_run, pay_ok, schedule_choices=None):
    log(f"👁 monitoring selection window every {every}s "
        f"(dry_run={dry_run}, targets={course_ids or 'auto'})")
    notify("SISi Bot armed — monitoring selection window")
    fired = False
    token_dead = False
    dead_since = 0.0
    warned_15m = False
    while True:
        try:
            client = _fresh_client()  # reload token if auth_data.json changed
            ttl = token_ttl()
            if ttl is not None:
                if ttl <= 0:
                    log("❌ token in auth_data.json is past expiry — expect 401")
                elif ttl < 900 and not warned_15m:
                    log(f"⚠ token expires in {int(ttl // 60)} min — run refresh_auth.py")
                    warned_15m = True
                elif ttl < 3600 and ttl >= 900:
                    log(f"⚠ token expires in ~{int(ttl // 3600)}h — refresh before the window opens")
            # self-heal: if a saved browser session exists, refresh the token
            # automatically when it drops under 1h (once per 30 min max).
            global _last_autorefresh
            if ttl is not None and 0 < ttl < 3600 and time.time() - _last_autorefresh > 1800:
                _last_autorefresh = time.time()
                log("🔄 token <1h — attempting auto-refresh")
                try:
                    import subprocess
                    subprocess.run([sys.executable, str(ROOT / "auto_refresh.py"), "--check"],
                                   timeout=180)
                    client = _fresh_client()
                    ttl = token_ttl()
                    log(f"   ✓ auto-refresh ok — token valid for {ttl / 3600:.1f}h" if ttl else "   ✓ auto-refresh ok")
                except Exception as e:
                    log(f"   auto-refresh unavailable ({e}) — run refresh_auth.py manually")
            open1, m1 = window_open(client)
            open2, nonempty = checks_ready(client)
            if token_dead:
                log("♻ token is valid again — monitoring resumed")
                token_dead = False
                warned_15m = False
            status = "OPEN" if (open1 or open2) else "closed"
            t = datetime.datetime.now().strftime("%H:%M:%S")
            extra = ""
            if nonempty:
                extra = f" | courseChecks ready: {[c['subjectid'] for c in nonempty[:3]]}"
            log(f"⏱ {t} window={status}{extra}")
            if open1 or open2:
                if not fired:
                    notify(f"🎉 SELECTION WINDOW IS OPEN — selecting now!")
                    fired = True
                log("🚀 executing selection plan")
                res = select_courses(client, course_ids, dry_run, pay_ok, schedule_choices)
                if dry_run:
                    log("🏁 dry-run — set --select (or remove --dry-run) to actually select")
                    return
                if res.get("confirmed"):
                    notify(f"✅ Confirmed: {len(res['confirmed'])} courses!")
                    return
                # if confirm failed but crequest worked, keep watching and retry
                if not res.get("errors"):
                    return
                log("⚠ errors encountered — retrying in next cycle")
        except KeyboardInterrupt:
            log("👋 stopped")
            return
        except AuthExpired:
            now = time.time()
            if not token_dead:
                log("❌ TOKEN EXPIRED — bot is BLIND until you refresh")
                notify("SISi Bot: TOKEN EXPIRED — run refresh_auth.py NOW")
                token_dead = True
                dead_since = now
            elif now - dead_since > 600:
                log("⏳ still waiting for token refresh (run refresh_auth.py)")
                notify("SISi Bot: still waiting for token refresh")
                dead_since = now
            # keep polling — _fresh_client() reloads the new token once you refresh
        except Exception as e:
            log(f"⚠ monitor error: {e}")
        time.sleep(every)


# ── main ─────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser(description="SISi Bot — course selection auto-selector")
    ap.add_argument("--monitor", action="store_true", help="poll until window opens, then select")
    ap.add_argument("--select", action="store_true", help="attempt selection right now")
    ap.add_argument("--dry-run", action="store_true", help="show plan without writing")
    ap.add_argument("--every", type=int, default=POLL_DEFAULT, help="poll interval seconds")
    ap.add_argument("--courses", default="", help="comma-separated course ids (default: all plan)")
    ap.add_argument("--pay-ok", action="store_true", help="allow confirming courses with fee>0")
    ap.add_argument("--schedule-json", default="", help=argparse.SUPPRESS)
    args = ap.parse_args()
    try:
        schedule_choices = json.loads(args.schedule_json) if args.schedule_json else {}
    except (json.JSONDecodeError, TypeError):
        ap.error("--schedule-json must be a JSON object")
    if not isinstance(schedule_choices, dict):
        ap.error("--schedule-json must be a JSON object")

    try:
        client = Client()
    except ValueError as e:
        print(f"❌ {e}")
        sys.exit(1)

    # resolve target courses: default = all plan courses with charge 0
    if args.courses:
        course_ids = [int(x.strip()) for x in args.courses.split(",") if x.strip()]
    else:
        col = Collector(client)
        plan = col.plan() or []
        course_ids = [c["courseid"] for c in plan]

    mode = "monitor" if args.monitor else ("select" if args.select else "dry-run")
    log(f"═══════ SISi Bot start — mode={mode} targets={course_ids} ═══════")

    if mode == "monitor":
        monitor(client, course_ids, args.every, args.dry_run, args.pay_ok, schedule_choices)
    else:
        try:
            select_courses(client, course_ids, args.dry_run, args.pay_ok, schedule_choices)
        except AuthExpired:
            print("❌ Token expired — run: python3 refresh_auth.py")
            sys.exit(1)


if __name__ == "__main__":
    main()
