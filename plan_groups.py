#!/usr/bin/env python3
"""
SISi Group Planner — pick lecture + seminar groups (teacher/time/room)
=======================================================================
Combines:
  - dispatcher schedules (redis-get-course-schedule): capacity cnt/ch,
    orgtype, schedule type (Лекц/Семинар/Лаборатори), hid
  - teacher-mode TopSchedules (topMenus/TopSchedules, zero-auth):
    teacher name + room per slot (joined on hid)
  - courseStatistic: competition level

For each planned course it shows EVERY group with its slots and
recommends the best combo (orgtype match → free seats → no time conflicts).
Outputs a weekly timetable grid so you can see the whole term at a glance.

Usage:
    python3 plan_groups.py                 # console table + HTML timetable
    python3 plan_groups.py --no-html       # console only
    python3 plan_groups.py --courses 26013,26017   # specific courses
    python3 plan_groups.py --exclude-regional      # hide non-campus groups
"""

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from sisi import Client
from sisiprep import Collector, competition_rank, parse_time

ROOT = Path(__file__).parent
CURID = 5261
DAYS = ["Даваа", "Мягмар", "Лхагва", "Пүрэв", "Баасан", "Бямба", "Ням"]
DAY_MAP = {d: i for i, d in enumerate(DAYS)}


def collect(client, course_ids, exclude_regional=False):
    """Join dispatcher schedules + TopSchedules per course.

    Regional schedules are included by default.  The student's campus is a
    ranking preference, not a hard filter; this keeps valid options such as
    Hovd visible and selectable when needed.
    """
    col = Collector(client)
    plan = {c["courseid"]: c for c in (col.plan() or [])}
    out = []
    for cid in course_ids:
        c = plan.get(cid)
        if not c:
            continue
        stats = col.statistics(cid)
        disp = col.schedules(cid) or []
        ts = col.top_schedules(courseid=cid) or []
        # teacher/room lookup by hid
        tinfo = {row.get("hid"): row for row in ts}
        groups = []
        excluded_groups = 0
        if isinstance(disp, list) and disp and isinstance(disp[0], dict):
            for g in disp[0].get("groups") or []:
                slots = []
                seen_slots = set()
                for s in g.get("scheds") or []:
                    if (exclude_regional and
                            s.get("huvaariOrgtype") != c.get("studOrgtype")):
                        continue
                    key = (s.get("c"), s.get("w"), s.get("t"))
                    if key in seen_slots:
                        continue  # dedupe (dispatcher lists some slots twice)
                    seen_slots.add(key)
                    ti = tinfo.get(s.get("hid")) or {}
                    slots.append({
                        "hid": s.get("hid"),
                        "unitid": s.get("unitid"),
                        "cid": s.get("cid"),
                        "acid": s.get("acid"),
                        "type": s.get("c"),
                        "day": s.get("w"),
                        "time": s.get("t"),
                        "room": ti.get("roomName") or s.get("r"),
                        "teacher": ti.get("empName"),
                        "cnt": s.get("cnt"),
                        "ch": s.get("ch"),
                        "free": (s.get("cnt") or 0) - (s.get("ch") or 0),
                        "orgtype": s.get("huvaariOrgtype"),
                    })
                if slots:
                    groups.append({
                        "gid": g.get("id"),
                        "gtype": g.get("t", 0),
                        "parentid": g.get("parentid", 0),
                        "tdesc": g.get("tdesc"),
                        "slots": slots,
                        "orgtype": slots[0].get("orgtype"),
                        "free": min(s["free"] for s in slots),
                    })
                elif g.get("scheds"):
                    excluded_groups += 1
        out.append({
            "courseid": cid,
            "subjectid": c["subjectid"],
            "subjectm": c["subjectm"],
            "credit": c["credit"],
            "studOrgtype": c.get("studOrgtype"),
            "comp": round(competition_rank(stats), 1),
            "stats": stats,
            "groups": groups,
            # Bagsh Space identifies a course using public course/unit IDs.
            "unitid": groups[0]["slots"][0].get("unitid") if groups else None,
            "excluded_groups": excluded_groups,
        })
    return out


def overlaps(a, b):
    t1, t2 = parse_time(a["time"]), parse_time(b["time"])
    if not t1 or not t2:
        return False
    return a["day"] == b["day"] and t1[0] < t2[1] and t2[0] < t1[1]


def multi_day_lecture(group):
    """Legacy hook retained for report rendering.

    Choice cardinality now comes from SISi's group type, not a day-count
    guess, so a selected candidate always contains its exact meetings.
    """
    return False


def selection_candidates(group):
    """Expand a SISi group into valid lecture + seminar/lab combinations."""
    components = defaultdict(list)
    for slot in group["slots"]:
        components[slot.get("cid")].append(slot)
    choices = []
    for cid in sorted(components, key=lambda value: (value is None, value)):
        slots = components[cid]
        choices.append([slots] if group.get("gtype") == 1 else [[slot] for slot in slots])
    combinations = [[]]
    for component_choices in choices:
        combinations = [base + option for base in combinations for option in component_choices]
    candidates = []
    for slots in combinations:
        candidate = dict(group)
        candidate["slots"] = slots
        candidate["free"] = min(slot["free"] for slot in slots)
        candidates.append(candidate)
    return candidates


def group_conflicts(group, chosen_slots):
    """Count conflicts; multi-day lectures pick their best day."""
    if multi_day_lecture(group):
        # pick the day with the fewest overlaps vs chosen slots
        best = None
        for slot in group["slots"]:
            n = sum(1 for cs in chosen_slots if overlaps(slot, cs))
            if best is None or n < best[1]:
                best = (slot, n)
        return best[1], [best[0]]
    return sum(1 for s in group["slots"] if any(overlaps(s, cs) for cs in chosen_slots)), group["slots"]


def recommend(data, prefer_orgtype, fixes=None):
    """Search combinations (top-3 groups per course) for minimum conflicts.
    Priority: min conflicts → max score → most-contested first.
    fixes: {courseid: gid} locks a course to a specific group."""
    fixes = fixes or {}
    # pre-score groups per course
    options = []
    for c in data:
        candidates = [candidate for group in c["groups"]
                      for candidate in selection_candidates(group)]
        if c["courseid"] in fixes:
            want = fixes[c["courseid"]]
            opts = [(g, 10 ** 6) for g in candidates if g["gid"] == want]
            if not opts:
                print(f"  ⚠ --fix {c['courseid']}={want}: group not found, using all")
                opts = []
            options.append(opts if opts else [(g, 0) for g in candidates])
            continue
        scored = []
        for g in candidates:
            score = 0
            if g["orgtype"] == prefer_orgtype:
                score += 100
            if g["free"] > 0:
                score += 20 + min(g["free"], 10)
            scored.append((g, score))
        scored.sort(key=lambda x: -x[1])
        options.append(scored[:3])  # top-3 alternatives

    best = None
    best_key = None
    n = len(options)
    # iterative search over combinations (3^n max, n<=7).
    # running_conf is accumulated incrementally: each new group is only
    # checked against PREVIOUSLY chosen slots (no self-overlap counting).
    stack = [([], [], 0)]  # (picked_groups, chosen_slots, running_conf)
    while stack:
        picks, slots, running_conf = stack.pop()
        idx = len(picks)
        if idx == n:
            total_conf = running_conf
            total_score = 0
            for g in picks:
                if g is None:
                    continue
                if g["orgtype"] == prefer_orgtype:
                    total_score += 100
                if g["free"] > 0:
                    total_score += 20 + min(g["free"], 10)
            # minimize conflicts first, then maximize campus/free-seat score
            key = (total_conf, -total_score)
            if best_key is None or key < best_key:
                best_key = key
                best = list(picks)
            continue
        for g, _ in options[idx]:
            conf, used = group_conflicts(g, slots)
            stack.append((picks + [g], slots + used, running_conf + conf))
        if not options[idx]:
            # course has no groups — only one option: none
            stack.append((picks + [None], slots, running_conf))

    # build result objects
    chosen = []
    for i, c in enumerate(data):
        g = best[i] if best else None
        conf, used = group_conflicts(g, []) if g else (0, [])
        # compute conflicts vs other chosen courses (the actual clashing slots)
        others = [best[j] for j in range(len(best)) if j != i]
        other_slots = []
        for og in others:
            if og is None:
                continue
            other_slots.extend(og["slots"])
        clash = []
        if g:
            clash = [s for s in g["slots"]
                     if any(overlaps(s, cs) for cs in other_slots)]
        chosen.append({**c, "pick": g, "conflicts": clash,
                       "chosen_day": None})
    return chosen


def render_console(chosen):
    for c in chosen:
        comp_txt = "🔴" if c["comp"] >= 90 else ("🟠" if c["comp"] >= 60 else "🟢")
        print(f"\n{comp_txt} {c['subjectid']} — {c['subjectm'][:45]} ({c['credit']}cr) "
              f"comp={c['comp']}")
        if c.get("campus_warning"):
            print(f"  {c['campus_warning']}")
        if c.get("chosen_day"):
            print(f"  🗓 choose day: {c['chosen_day'][0]} {c['chosen_day'][1]}")
        for g in c["groups"]:
            mark = "✅ PICKED" if (c["pick"] and g["gid"] == c["pick"]["gid"]) else "   "
            org = f"orgtype {g['orgtype']}"
            print(f"  {mark} Group {g['gid']} ({g['tdesc']}) [{org}] free={g['free']}")
            for s in g["slots"]:
                full = "" if s["free"] > 0 else " FULL"
                room = s.get("room") or "?"
                teach = s.get("teacher") or "?"
                print(f"      {s['type']:<12} {s['day']} {s['time']:<12} "
                      f"{str(room):<20} {str(teach):<20} {s['ch']}/{s['cnt']}{full}")
        if c["conflicts"]:
            cstr = ", ".join("%s %s" % (x["day"], x["time"]) for x in c["conflicts"])
            print(f"  ⚠ PICKED GROUP CONFLICTS: {cstr}")
        elif c["pick"]:
            print(f"  ✓ no conflicts with other courses")


def render_timetable(chosen):
    """Weekly grid: rows = time (hour marks), cols = days."""
    days = DAYS[:5]
    grid = {d: {} for d in days}  # day -> {(start,end): text}
    for c in chosen:
        if not c["pick"]:
            continue
        slots = c["pick"]["slots"]
        if multi_day_lecture(c["pick"]) and c.get("chosen_day"):
            # only the chosen day for mass lectures
            day, t = c["chosen_day"]
            slots = [s for s in slots if s["day"] == day and s["time"] == t]
        for s in slots:
            if s["day"] not in grid:
                continue
            t1, t2 = parse_time(s["time"])
            if not t1:
                continue
            label = f"{c['subjectid']} {s['type'][:2]}"
            if s["teacher"]:
                label += f" {s['teacher'][:10]}"
            grid[s["day"]][(t1, t2)] = label

    lines = []
    lines.append("┌──────────────────────────── WEEKLY TIMETABLE ────────────────────────────┐")
    lines.append("│" + "".join(f"{d:^24}" for d in days) + "│")
    lines.append("├" + "─" * 24 * 5 + "┤")
    hour = 8
    while hour < 20:
        row = []
        for d in days:
            cell = ""
            for (t1, t2), label in sorted(grid[d].items()):
                if t1 <= hour * 60 < t2:
                    cell = label
                    break
            row.append(f"{cell:^24}")
        lines.append("│" + "".join(row) + "│")
        hour += 1
    lines.append("└" + "─" * 24 * 5 + "┘")
    return "\n".join(lines)


def render_html(chosen):
    rows = ""
    for c in chosen:
        comp_color = "#dc3545" if c["comp"] >= 90 else ("#fd7e14" if c["comp"] >= 60 else "#28a745")
        grp_html = ""
        for g in c["groups"]:
            picked = "✅" if (c["pick"] and g["gid"] == c["pick"]["gid"]) else ""
            slots = "<br>".join(
                f"&nbsp;&nbsp;{s['type']} {s['day']} {s['time']} · {s.get('room','?')} · "
                f"{s.get('teacher','?')} · <b>{s['ch']}/{s['cnt']}</b>"
                + ("" if s["free"] > 0 else " <span style='color:#dc3545'>FULL</span>")
                for s in g["slots"]
            )
            grp_html += f"<div style='margin:6px 0'>{picked} <b>Group {g['gid']}</b> " \
                        f"({g['tdesc']}, orgtype {g['orgtype']}, free {g['free']})<br>{slots}</div>"
        conflict_txt = ""
        if c["conflicts"]:
            conflict_txt = "<p style='color:#dc3545'>⚠ conflicts: " + \
                ", ".join(f"{x['day']} {x['time']}" for x in c["conflicts"]) + "</p>"
        rows += f"""<tr><td><b>{c['subjectid']}</b><br><small>{c['subjectm'][:50]}</small>
          <br><span style='color:{comp_color}'>comp {c['comp']}</span></td>
          <td>{grp_html}{conflict_txt}</td></tr>"""
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>SISi Group Planner</title>
<style>body{{font-family:system-ui;background:#0f1117;color:#e6e6e6;margin:20px}}
table{{border-collapse:collapse;width:100%;font-size:13px}}
th,td{{border:1px solid #222838;padding:8px;text-align:left;vertical-align:top}}
th{{background:#1d2330}} h1{{font-size:20px}}</style></head><body>
<h1>🎓 SISi Group Planner — pick your lecture + seminar</h1>
<table><tr><th>Course</th><th>Groups (teacher · room · time · capacity)</th></tr>{rows}</table>
</body></html>"""


def main():
    ap = argparse.ArgumentParser(description="SISi group planner")
    ap.add_argument("--no-html", action="store_true")
    ap.add_argument("--courses", default="", help="comma-separated course ids")
    ap.add_argument("--fix", action="append", default=[],
                    help="lock a group: --fix 26013=35554 (repeatable)")
    ap.add_argument("--exclude-regional", action="store_true",
                    help="hide groups outside the student's campus")
    args = ap.parse_args()

    try:
        client = Client()
    except ValueError as e:
        print(f"❌ {e}")
        sys.exit(1)

    if args.courses:
        ids = [int(x.strip()) for x in args.courses.split(",") if x.strip()]
    else:
        col = Collector(client)
        ids = [c["courseid"] for c in (col.plan() or [])]

    print("🔍 collecting group data (dispatcher + teacher-mode)...")
    data = collect(client, ids, exclude_regional=args.exclude_regional)
    # most-contested courses pick slots first (greedy priority)
    data.sort(key=lambda x: -x["comp"])
    fixes = {}
    for f in args.fix:
        cid, gid = f.split("=")
        fixes[int(cid)] = int(gid)
    chosen = recommend(data, prefer_orgtype=8, fixes=fixes)

    # flag courses whose ONLY groups are at a different campus (orgtype mismatch)
    for c in chosen:
        orgtypes = {g["orgtype"] for g in c["groups"]}
        if c["groups"] and c["studOrgtype"] not in orgtypes:
            c["campus_warning"] = ("⚠ no group at your campus (orgtype %s) — only %s "
                                    "available; course may be at another campus"
                                    % (c["studOrgtype"], orgtypes))
        else:
            c["campus_warning"] = None

    render_console(chosen)
    print("\n" + render_timetable(chosen))

    # ── decision summary ──
    print("\n📌 YOUR PICK (lecture + seminar):")
    for c in chosen:
        if not c["pick"]:
            print(f"  {c['subjectid']:<10} — no schedule yet")
            continue
        day_note = f" (choose {c['chosen_day'][0]} {c['chosen_day'][1]})" if c.get("chosen_day") else ""
        conf_note = f" ⚠ {len(c['conflicts'])} conflict(s)" if c["conflicts"] else " ✓"
        print(f"  {c['subjectid']:<10} → group {c['pick']['gid']} "
              f"{c['pick']['tdesc']}{day_note}{conf_note}")
    total_conf = sum(len(c["conflicts"]) for c in chosen)
    print(f"\n  total conflicts: {total_conf}")
    if total_conf:
        print("  try: python3 plan_groups.py --fix <courseid>=<groupid> to force your choice")

    if not args.no_html:
        out = ROOT / "plan_groups.html"
        out.write_text(render_html(chosen))
        print(f"\n✅ Full group comparison → {out.name} (open in browser)")

    (ROOT / "plan_groups.json").write_text(
        json.dumps(chosen, ensure_ascii=False, indent=2, default=str))


if __name__ == "__main__":
    main()
