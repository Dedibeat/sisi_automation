#!/usr/bin/env python3
"""
SISi Prep — Course Planning & Competition Analyzer
===================================================
For a NUM student: pull every planning-relevant datapoint and produce
a ranked, conflict-free selection plan with a beautiful HTML report.

Data sources (all verified working):
  - dispatcher: redis-get-student-plan, redis-get-course-schedule,
                redis-get-student-course-fee, redis-get-student-balance
  - graphql:    courseStatistic, studentCurriculumGroups,
                curriculumPlanModel

Usage:
    python3 sisiprep.py                 # full report (HTML + JSON)
    python3 sisiprep.py --json          # JSON only
    python3 sisiprep.py --no-html       # text only
"""

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from sisi import Client, AuthExpired, STUD_URI

ROOT = Path(__file__).parent
CURID = 5261            # student's curriculum id (Computer Science 2023)
SID = 10010100407       # student id (from transcripts exploration)

DAYS = {"Даваа": 0, "Мягмар": 1, "Лхагва": 2, "Пүрэв": 3, "Баасан": 4, "Бямба": 5, "Ням": 6}


# ── Data collection ──────────────────────────────────────
class Collector:
    def __init__(self, client):
        self.c = client
        self.sih = client.sih

    def gql(self, query, variables=None):
        """Raw GraphQL POST to support3."""
        r = self.c._session.post(
            "https://support3.num.edu.mn/api/hc/graphql",
            json={"query": query, "variables": variables or {}},
            timeout=60,
        )
        return r.json()

    def plan(self):
        return self.c.course_plan(CURID) or []

    def statistics(self, courseid):
        d = self.gql(
            "{courseStatistic(yr:2026,sem:1,courseid:%d){capacity plannedCount scheduledCount chosenCount isTandalt}}" % courseid
        )
        return d.get("data", {}).get("courseStatistic") or {}

    def schedules(self, courseid):
        return self.c.course_schedule(courseid, CURID) or []

    def fee(self, courseid):
        r = self.c.course_fee(courseid, CURID) or []
        if isinstance(r, dict):
            return []
        if isinstance(r, str):
            return []
        return [f for f in r if isinstance(f, dict)]

    def balance(self):
        return self.c.balance() or []

    def credit_progress(self):
        """studentCurriculumGroups with mode 5 — the credit-tracker tree."""
        d = self.gql(
            "{studentCurriculumGroups(sih:\"%s\",curid:%d,mode:5){groupname categoryid mincredit songosonCred sudaljbgaCred tsugluulsanCred childgroups{groupname mincredit songosonCred tsugluulsanCred}}}" % (self.sih, CURID)
        )
        return d.get("data", {}).get("studentCurriculumGroups") or []

    def reference_plan(self):
        d = self.gql(
            "{curriculumPlanModel(curid:%d){semester semesterName subjectid courseName credit}}" % CURID
        )
        return d.get("data", {}).get("curriculumPlanModel") or []

    def selection_status(self):
        m = self.c.selection_management(CURID) or {}
        if isinstance(m, dict) and (m.get("errorCode") == -1 or m.get("errorDesc") == "empty"):
            return {"open": False, "raw": m}
        return {"open": bool(m.get("isstart")), "raw": m}

    # ── Teacher-mode surface (topMenus/* — NO auth required, verified) ──
    def top_units(self, unitid=1001000):
        """Org unit tree (children)."""
        r = self.c._session.post(
            f"{STUD_URI}/topMenus/units?unitid={unitid}",
            json={}, timeout=30)
        try:
            return r.json().get("children", [])
        except Exception:
            return []

    def top_schedules(self, courseid=None, empid=None, roomid=None, unitid=1002076):
        """Teacher-mode schedule browser (rooms + teachers + capacities)."""
        params = {"unitid": unitid}
        if courseid: params["courseid"] = courseid
        if empid: params["empid"] = empid
        if roomid: params["roomid"] = roomid
        qs = "&".join(f"{k}={v}" for k, v in params.items())
        r = self.c._session.post(
            f"{STUD_URI}/topMenus/TopSchedules?{qs}",
            json={}, timeout=30)
        try:
            j = r.json()
            return j if isinstance(j, list) else []
        except Exception:
            return []

    def top_staff_search(self, query):
        """University-wide staff directory search (no auth needed)."""
        r = self.c._session.post(
            f"{STUD_URI}/topMenus/SearchEmpDetails?str={query}",
            json={}, timeout=30)
        try:
            return r.json()
        except Exception:
            return []

    def top_courses(self, unitid=1002076):
        """Full course catalog for a unit."""
        r = self.c._session.post(
            f"{STUD_URI}/topMenus/courses?unitid={unitid}",
            json={}, timeout=60)
        try:
            return r.json()
        except Exception:
            return []

    def top_electives(self, curid=CURID):
        """Browse all elective courses in every curriculum group (REST — verified)."""
        out = []
        r = self.c._session.post(
            f"{STUD_URI}/topMenus/curriculumGroups?curid={curid}",
            json={}, timeout=30)
        try:
            groups = r.json()
        except Exception:
            groups = []
        leaf = [g for g in groups if g.get("mc") or g.get("mincredit")]
        for g in leaf:
            r = self.c._session.post(
                f"{STUD_URI}/topMenus/curriculumGroupCourse"
                f"?sih={self.sih}&curid={curid}&groupid={g['gid']}",
                json={}, timeout=30)
            try:
                cl = r.json().get("course_list") or []
            except Exception:
                cl = []
            for cc in cl:
                cc["gname"] = g.get("gname")
                out.append(cc)
        return out

    def top_course_info(self, courseid):
        r = self.c._session.post(
            f"{STUD_URI}/topmenus/CourseInfo?courseid={courseid}",
            json={}, timeout=30)
        try:
            return r.json()
        except Exception:
            return {}

    def top_programs(self, unitid=1002076):
        r = self.c._session.post(
            f"{STUD_URI}/topMenus/Programs?unitid={unitid}",
            json={}, timeout=30)
        try:
            return r.json()
        except Exception:
            return []


# ── Analysis ─────────────────────────────────────────────
def parse_time(t):
    """'09:20-11:45' -> (start_min, end_min)"""
    try:
        a, b = t.split("-")
        def m(s):
            h, mi = s.strip().split(":")
            return int(h) * 60 + int(mi)
        return m(a), m(b)
    except Exception:
        return None


def overlaps(s1, s2):
    """Two sched entries conflict? (same day, intersecting times)"""
    if s1["w"] != s2["w"]:
        return False
    t1, t2 = parse_time(s1["t"]), parse_time(s2["t"])
    if not t1 or not t2:
        return False
    return t1[0] < t2[1] and t2[0] < t1[1]


def competition_rank(stats):
    """Score a course by competition. Higher = more contested."""
    cap = stats.get("capacity") or 0
    planned = stats.get("plannedCount") or 0
    if cap <= 0:
        return 999
    ratio = planned / cap
    if ratio >= 1.5:
        return 100 + ratio * 10      # severely oversubscribed
    if ratio >= 1.0:
        return 60 + ratio * 30
    return ratio * 40                # under capacity → easy


def best_group(course, schedule_data, already_chosen_hids, prefer_orgtype,
               preferred_hids=None, exclude_regional=False):
    """
    Pick one option for every component in a local schedule group: lecture,
    then seminar/lab. Parallel groups retain all required meetings. The
    preferred campus is ranked first, while regional groups remain available
    unless exclude_regional=True.
    """
    # schedule_data may be: [ {...groups...} ] or {"errorCode":-1,...}
    if isinstance(schedule_data, dict):
        schedule_data = []
    elif not schedule_data:
        schedule_data = []
    groups = []
    for g in (schedule_data[0].get("groups") or []) if schedule_data else []:
        scheds = []
        for s in g.get("scheds") or []:
            if (not exclude_regional or
                    s.get("huvaariOrgtype") == prefer_orgtype):
                scheds.append(s)
        if not scheds:
            continue
        # SISi selects one option for every course component (lecture first,
        # then seminar/lab). Parallel groups (t=1) can contain several
        # required meetings; other group types expose each row as an option.
        components = {}
        for s in scheds:
            components.setdefault(s.get("cid"), []).append(s)
        options = []
        for cid in sorted(components, key=lambda value: (value is None, value)):
            rows = components[cid]
            options.append([rows] if g.get("t") == 1 else [[row] for row in rows])

        combinations = [[]]
        for component_options in options:
            combinations = [base + option for base in combinations for option in component_options]
        for chosen in combinations:
            free = min(s.get("cnt", 0) - s.get("ch", 0) for s in chosen)
            conflict = any(any(overlaps(s, c) for c in already_chosen_hids) for s in chosen)
            score = 100
            if free > 0:
                score += 20 + min(free, 10)
            if not conflict:
                score += 10
            orgtypes = {s.get("huvaariOrgtype") for s in chosen
                        if s.get("huvaariOrgtype") is not None}
            # A lecture and its seminar/lab must belong to the same campus;
            # regional visibility must not create an accidental mixed-campus
            # submission.
            if len(orgtypes) > 1:
                continue
            orgtype = next(iter(orgtypes), None)
            if orgtype == prefer_orgtype:
                score += 100
            groups.append({"group": g, "scheds": chosen, "free": free,
                           "orgtype": orgtype, "conflict": conflict,
                           "score": score})
    if preferred_hids:
        wanted = {int(hid) for hid in preferred_hids}
        groups = [item for item in groups
                  if {int(s["hid"]) for s in item["scheds"]} == wanted]
    groups.sort(key=lambda x: -x["score"])
    return groups[0] if groups else None


def analyze(client):
    col = Collector(client)
    out = {
        "student": {"name": client.name, "username": client.username},
        "selection": col.selection_status(),
        "courses": [],
        "credit_progress": col.credit_progress(),
        "reference_plan": col.reference_plan(),
        "balance": col.balance(),
        "generated": datetime.now().isoformat(),
    }

    plan = col.plan()
    already_chosen = []  # hids of chosen groups (for conflict detection)
    for c in plan:
        stats = col.statistics(c["courseid"])
        sched = col.schedules(c["courseid"])
        fee = col.fee(c["courseid"])
        group = best_group(c, sched, already_chosen, c.get("studOrgtype"))
        # enrich chosen group with teacher-mode data (room + teacher name)
        tm = {}
        try:
            ts = col.top_schedules(courseid=c["courseid"]) or []
            for row in ts:
                tm.setdefault(row.get("groupId"), {
                    "room": row.get("roomName"),
                    "teacher": row.get("empName"),
                    "empPrivHash": row.get("empPrivHash"),
                })
        except Exception:
            pass
        rec = {
            "courseid": c["courseid"],
            "subjectid": c["subjectid"],
            "subjectm": c["subjectm"],
            "credit": c["credit"],
            "compcatname": c.get("compcatname"),
            "charge": c.get("charge"),
            "waitcnt": c.get("waitcnt"),
            "planDate": c.get("planDate"),
            "studOrgtype": c.get("studOrgtype"),
            "stats": stats,
            "competition": round(competition_rank(stats), 1),
            "fee": fee if isinstance(fee, list) else [],
            "best_group": None,
        }
        if group:
            ginfo = tm.get(group["group"].get("id")) or {}
            rec["best_group"] = {
                "gid": group["group"].get("id"),
                "tdesc": group["group"].get("tdesc"),
                "free_seats": group["free"],
                "orgtype": group["orgtype"],
                "conflict": group["conflict"],
                "room": ginfo.get("room"),
                "teacher": ginfo.get("teacher"),
                "scheds": [
                    {"hid": s["hid"], "c": s["c"], "w": s["w"], "t": s["t"],
                     "r": s.get("r", ""), "cnt": s["cnt"], "ch": s["ch"]}
                    for s in group["scheds"]
                ],
            }
            already_chosen.extend(group["scheds"])
        # human verdict
        ratio = (stats.get("plannedCount") or 0) / max(stats.get("capacity") or 1, 1)
        if rec["competition"] >= 90:
            rec["verdict"] = "🔴 CONTESTED — grab immediately when window opens"
        elif ratio >= 1:
            rec["verdict"] = "🟠 Watch — may fill fast"
        elif rec["best_group"] and rec["best_group"]["free_seats"] <= 0:
            rec["verdict"] = "🟠 Best group full — pick backup"
        else:
            rec["verdict"] = "🟢 Safe — low competition"
        out["courses"].append(rec)

    # sort by competition descending (most urgent first)
    out["courses"].sort(key=lambda x: -x["competition"])
    return out


# ── HTML report ──────────────────────────────────────────
def render_html(data):
    sel = data["selection"]
    sel_txt = "🟢 OPEN" if sel["open"] else "🔴 CLOSED"
    rows = ""
    for c in data["courses"]:
        st = c["stats"]
        bg = c["best_group"]
        fee_txt = "".join(f"{f.get('name','')}: {f.get('value','')}<br>" for f in c["fee"]) or "—"
        if bg:
            sched_txt = "<br>".join(
                f"&nbsp;&nbsp;{s['c']} {s['w']} {s['t']} [{s['cnt']}·{s['ch']}] {s['r'][:45]}"
                for s in bg["scheds"]
            )
            extra = ""
            if bg.get("room"):
                extra += f"<br>🏢 {bg['room']}"
            if bg.get("teacher"):
                extra += f"<br>👨‍🏫 {bg['teacher']}"
            bg_txt = (f"<b>Group {bg['gid']}</b> ({bg['tdesc']}) — {bg['free_seats']} free seats"
                      f"{extra}<br>{sched_txt}")
            if bg["conflict"]:
                bg_txt += "<br><span style='color:#dc3545'>⚠ time conflict with another course</span>"
        else:
            bg_txt = "<i>no schedule / no suitable group</i>"
        ratio = (st.get("plannedCount") or 0) / max(st.get("capacity") or 1, 1)
        bar = min(100, int(ratio * 100))
        color = "#dc3545" if ratio >= 1 else ("#fd7e14" if ratio >= 0.7 else "#28a745")
        rows += f"""
        <tr>
          <td><b>{c['subjectid']}</b><br><small>{c['subjectm'][:55]}</small></td>
          <td>{c['credit']}</td>
          <td>{c['charge']}</td>
          <td>
            <div style="background:#eee;border-radius:4px;height:18px;width:120px">
              <div style="background:{color};height:18px;width:{bar}%;border-radius:4px"></div>
            </div>
            <small>{st.get('plannedCount','?')} planned / {st.get('capacity','?')} capacity</small>
          </td>
          <td><b>{c['competition']}</b></td>
          <td>{bg_txt}</td>
          <td>{fee_txt}</td>
          <td>{c['verdict']}</td>
        </tr>"""

    # credit progress
    cred_rows = ""
    def walk(groups, depth=0):
        nonlocal cred_rows
        for g in groups:
            done = g.get("tsugluulsanCred")
            cred_rows += f"""<tr><td style="padding-left:{depth*20}px">{g.get('groupname','')}</td>
              <td>{g.get('mincredit','—')}</td><td>{done if done is not None else '—'}</td></tr>"""
            walk(g.get("childgroups") or [], depth + 1)
    walk(data["credit_progress"])

    # balance
    bal_rows = ""
    for b in reversed(data["balance"][-12:]):
        amt = float(b["value"])
        color = "green" if amt > 0 else "red"
        bal_rows += f"<tr><td>{b['name'][:19]}</td><td style='color:{color}'>{amt:+,.0f}₮</td></tr>"

    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>SISi Prep — {data['student']['name']}</title>
<style>
body{{font-family:system-ui;margin:20px;background:#f7f8fa;color:#222}}
h1{{font-size:22px}} h2{{font-size:16px;margin-top:28px}}
.card{{background:#fff;border-radius:10px;padding:16px;margin-bottom:16px;box-shadow:0 1px 4px rgba(0,0,0,.08)}}
table{{border-collapse:collapse;width:100%;font-size:13px}}
th,td{{border-bottom:1px solid #e5e7eb;padding:8px;text-align:left;vertical-align:top}}
th{{background:#f0f1f3}}
.badge{{display:inline-block;padding:3px 10px;border-radius:12px;color:#fff;font-weight:700}}
.open{{background:#28a745}} .closed{{background:#dc3545}}
.mono{{font-family:monospace}}
</style></head><body>
<h1>🎓 SISi Prep — {data['student']['name']} ({data['student']['username']})</h1>
<p>Generated {data['generated'][:19]} &nbsp;·&nbsp; Selection window: <span class="badge {('open' if sel['open'] else 'closed')}">{sel_txt}</span>
&nbsp;·&nbsp; Courses in plan: {len(data['courses'])}</p>

<div class="card"><h2>📊 Competition & capacity ({len(data['courses'])} courses, ranked most-contested first)</h2>
<table><tr><th>Course</th><th>Cr</th><th>₮</th><th>Demand/capacity</th><th>Score</th><th>Recommended group</th><th>Fee</th><th>Verdict</th></tr>
{rows}</table></div>

<div class="card"><h2>🧮 Credit progress (min required vs completed)</h2>
<table><tr><th>Category</th><th>Min</th><th>Done</th></tr>{cred_rows}</table></div>

<div class="card"><h2>💳 Balance (last 12)</h2>
<table><tr><th>Date</th><th>Amount</th></tr>{bal_rows}</table></div>

<p style="color:#666;font-size:12px">SISi Prep — read-only. Generated by sisi_automation.</p>
</body></html>"""
    return html


# ── main ─────────────────────────────────────────────────
def main():
    ap = argparse.ArgumentParser(description="SISi Prep — course planning analyzer")
    ap.add_argument("--json", action="store_true", help="write JSON only")
    ap.add_argument("--no-html", action="store_true", help="skip HTML report")
    ap.add_argument("--electives", action="store_true", help="browse ALL elective courses")
    ap.add_argument("--staff", default="", help="search staff directory (e.g. --staff Аззаяа)")
    args = ap.parse_args()

    try:
        client = Client()
    except ValueError as e:
        print(f"❌ {e}")
        sys.exit(1)

    col = Collector(client)

    # ── staff directory search ──
    if args.staff:
        res = col.top_staff_search(args.staff)
        print(f"👥 Staff matching '{args.staff}': {len(res)}")
        for e in res[:15]:
            pos = (e.get("positions") or [{}])[0]
            print(f"  {e.get('fullName')} | {pos.get('positionName')} | "
                  f"{pos.get('departmentUnitName')} | privHash={e.get('privHash')}")
        return

    # ── elective browser ──
    if args.electives:
        print("📚 Browsing ALL elective courses across curriculum groups...")
        ele = col.top_electives()
        from collections import defaultdict
        byg = defaultdict(list)
        for c in ele:
            byg[c.get("gname")].append(c)
        total = 0
        for gname, courses in byg.items():
            print(f"\n📁 {gname} ({len(courses)}):")
            for c in courses[:8]:
                total += 1
                print(f"   {c.get('subjectid')} {c.get('subjectm')} | {c.get('credit')}cr | id={c.get('courseid')}")
            if len(courses) > 8:
                print(f"   … +{len(courses)-8} more")
        print(f"\n✅ {total}+ elective courses listed")
        return

    print("🔍 Collecting data...")
    data = analyze(client)

    # text summary
    sel = data["selection"]
    print(f"\n📅 Selection window: {'OPEN 🟢' if sel['open'] else 'CLOSED 🔴'}")
    print(f"👤 {data['student']['name']} ({data['student']['username']})\n")
    print(f"{'COURSE':<10} {'CR':>3} {'COMP':>6}  VERDICT")
    print("-" * 60)
    for c in data["courses"]:
        bg = c["best_group"]
        gtxt = f"grp {bg['gid']} ({bg['free_seats']} free)" if bg else "no group"
        print(f"{c['subjectid']:<10} {c['credit']:>3} {c['competition']:>6.1f}  {c['verdict']} — {gtxt}")

    # save JSON
    jp = ROOT / "sisiprep_data.json"
    jp.write_text(json.dumps(data, ensure_ascii=False, indent=2))
    print(f"\n✅ JSON saved → {jp.name}")

    # save HTML
    if not args.no_html:
        hp = ROOT / "sisiprep_report.html"
        hp.write_text(render_html(data))
        print(f"✅ Report saved → {hp.name}  (open in browser)")

    if args.json:
        return data
    return data


if __name__ == "__main__":
    main()
