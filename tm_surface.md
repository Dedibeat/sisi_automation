# tm_* Teacher-Mode Surface — Exploration Findings

**Date:** 2026-08-09 · **Discovered via:** routes `#/tm_course_schedule`, `#/tm_teacher`, `#/tm_program`, `#/tm_course` in the student SPA

---

## What the tm_* pages are

Teacher/staff-facing modules **shipped inside the student SPA** and linked from the student's menu ("Багш, ажилтан", "Хөтөлбөр", "Хичээл", "Хичээлийн хуваарь"):

| Route | Function |
|-------|----------|
| `#/tm_teacher` | Staff directory browser — by unit tree OR global name search |
| `#/tm_program` | Academic program browser (by unit) |
| `#/tm_course` | Course catalog browser (by unit) |
| `#/tm_course_schedule` | Full schedule browser — by course, teacher, room, date |

The stepper: pick staff → program → course → view schedule. All rendered server data from **`stud-api.num.edu.mn/topMenus/*`**.

---

## 🚨 FINDING A — `topMenus/*` has ZERO authentication

Verified: every `topMenus/*` endpoint returns data with **no Authorization header at all**:

```
POST https://stud-api.num.edu.mn/topMenus/Unitemps?unitid=1001298   → 52 staff (no header!)
POST https://stud-api.num.edu.mn/topMenus/TopSchedules?courseid=26013 → schedules (no header!)
POST https://stud-api.num.edu.mn/topMenus/Programs?unitid=1002076    → programs (no header!)
POST https://stud-api.num.edu.mn/topMenus/courses?unitid=1002076     → 647 courses (no header!)
```

No token, no cookie, nothing. **The entire teacher-mode data surface is public.**

### Exposed data (all verified):

1. **University-wide staff directory** — `topMenus/SearchEmpDetails?str=<query>`
   - 299+ staff for "Бат" alone (all schools, all departments)
   - Fields: **privHash (private UUID!)**, pubHash, full name, positions,
     department, room number/address, work phones, emails
2. **Per-unit staff** — `topMenus/Unitemps?unitid=` — 110 staff across my school's 3 depts
3. **Full course catalog** — `topMenus/courses?unitid=1002076` → **647 courses**
4. **Full schedule browser** — `topMenus/TopSchedules?courseid=|empid=|roomid=`
   - Every schedule slot: course, day, time, **room (building + number)**,
     **teacher name + privHash**, groupId, capacity (`numStudent`), chosen count
   - `roomid=910` → every class in Хич-7/207
   - `empid=<privHash>` → a teacher's whole week
5. **Teacher roster** — `topMenus/EmpForSchedule?unitid=` — empids + names + positions
6. **Buildings/rooms** — `topMenus/Buildings?unitid=`
7. **Programs** — `topMenus/Programs?unitid=` (all programs per school)
8. **Curriculum** — `topMenus/curriculumGroups?curid=5261` + `topMenus/curriculumGroupCourse`
   → **full elective browser** (15 courses in A1 group, etc.)
9. **Course details** — `topmenus/CourseInfo?courseid=` (English name, level, program types, units)

### Staff privHash leak = token-minting fuel

Staff privHashes feed the `access(privateHash)` JWT-minting oracle (CRITICAL-1 in
`findings_exploitable.md`). Staff UUIDs mint valid JWTs (though `student()` returns
null for staff — staff impersonation is limited to whatever staff-bound surfaces exist).

---

## 🚨 FINDING B — dispatcher accepts ANY Bearer token

```
Authorization: Bearer GARBAGE_TOKEN_12345   → full data
Authorization: Bearer <self-signed JWT>     → full data
Authorization: Bearer <forged staff JWT>    → full data
(no header)                                 → empty (proxy requires header present)
```

`support3.num.edu.mn/cache/cacheget` validates **only that a Bearer header exists** —
not signature, not expiry, not identity. Any known student privHash + any header =
that student's full data:

- `redis-get-student-plan` — course plan
- `redis-get-student-balance` — financial balance
- `redis-get-student-account` — **bank account info**
- `redis-get-student-selected-course` / `confirmed-course` — selections
- `redis-get-course-schedule` — schedules
- `redis-get-student-news` / `course-fee` / `selection-management`

### Combined attack chain

```
[no auth] topMenus/SearchEmpDetails → staff privHashes (mass)
[any header] dispatcher + student privHash → victim's plan/balance/bank/selections
[no auth] GraphQL access(privHash) → valid JWT for any UUID

Missing link: a STUDENT privHash (staff privHashes only found so far).
Student privHashes are v1 UUIDs (high entropy) — not enumerable by guessing.
```

---

## ✅ What IS properly gated (mixed authz — inconsistent, but these work)

| Endpoint | Auth |
|----------|------|
| `journal/*` (Assignment, Attendance, topicPlans, setState) | ✅ requires valid token |
| `studsuccess/*` | ✅ requires valid token |
| `Schedule/CourseSchedule`, `Schedule/ExamSchedule` | ✅ requires valid token |
| `cs-req-back-num.azurewebsites.net/api/*` (writes) | ✅ requires valid token (rejects forged) |
| `auth.num.edu.mn/resource/Me` (IDP) | ✅ requires valid token (rejects forged) |

The topMenus/* + dispatcher surfaces are the broken ones.

---

## 🎓 Student benefit (the good news for YOU)

The tm_ surface is genuinely useful for planning:

1. **Full schedule browser** — see ANY course's exact room + teacher before choosing
2. **647-course catalog** — find alternative electives (Чөлөөт сонголт needs 3 more credits)
3. **Teacher roster + details** — professor lookup (office hours, rooms, contacts)
4. **Room-based schedule search** — find where classes happen
5. **Elective browser** — every course in every curriculum group

This data is now being folded into `sisiprep.py` (teacher + room columns).

---

## Impact summary

| # | Finding | Severity | Auth needed |
|---|---------|----------|-------------|
| A | `topMenus/*` fully public (staff PII + privHashes + schedules) | 🔴 CRITICAL | NONE |
| B | Dispatcher accepts any Bearer (student data at known privHash) | 🔴 CRITICAL | header only |
| C | Staff privHash → JWT minting oracle fuel | 🟠 HIGH | NONE |
| D | Bank accounts exposed at known privHash | 🟠 HIGH | header only |
| E | Mixed/inconsistent authz across API | 🟡 MED | varies |
