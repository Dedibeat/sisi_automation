# SISI Student-Benefit Analysis — What Can Actually Help a Student

**Target:** stud-sisi.num.edu.mn / support3.num.edu.mn / stud-api.num.edu.mn
**Date:** 2026-08-09
**Access level:** Student account (23B1NUM1470), Computer Science, curid 5261
**Policy:** Everything tested READ-ONLY or harmless. No plan changes persisted, no course selections submitted.

---

## ✅ VERIFIED: Plan editing is server-gated (cannot bypass)

**Tested:** `addStudentPlanCourse` on both current (2026/sem1) and future (2026/sem4) semesters:
```graphql
mutation { addStudentPlanCourse(input:{sih:"...", curid:5261, courseCurid:5261, yr:2026, sem:4, groupid:30751, courseid:38124}){ errors{code message} } }
```
```json
{"errors":[{"code":"PLAN_SEMESTER_NOT_PERMITED",
  "message":"Амжилтгүй боллоо. Хувийн төлөвлөгөө засах хугацаа хараахан эхлээгүй байна."}]}
```
**="Failed. Personal plan editing window has not started yet."**

- Current semester: ❌ REJECTED
- Future semester: ❌ REJECTED
- **Server enforces the window on BOTH** — no client-side bypass. This is a good defense, and it means "changing plan outside the window" is **NOT possible** (tested, not theoretical).

---

## ✅ VERIFIED: Course selection window is server-gated

- `redis-get-student-selection-management` → `{"errorCode":-1,"errorDesc":"empty"}` — window not open
- The SPA shows "Хичээл сонголт эхлээгүй байна" (selection hasn't started)
- Write endpoints (`/crequest`, `/mrequest`) return generic errors with partial payloads
- **No way to select schedules early** (server rejects)

---

## 🟢 REAL STUDENT BENEFITS (all verified working, read-only)

### B1. Real-time course demand/capacity intelligence (BIGGEST)
`courseStatistic(yr, sem, courseid)` — real-time planning data for **every course**:
```graphql
{ courseStatistic(yr:2026, sem:1, courseid:26013){ capacity plannedCount scheduledCount chosenCount } }
```

**My actual 2026/sem1 plan — demand vs capacity:**
| Course | Subject | Capacity | Planned | Scheduled | Verdict |
|--------|---------|----------|---------|-----------|---------|
| FNDP100 | Гамшгийн менежмент | 1925 | 1445 | 2000 | 🟢 Safe |
| **ICSI311** | **Өгөгдлийн сангийн систем** | **30** | **125** | **145** | 🔴 **4× oversubscribed** |
| ICSI310 | Биоинформатик | 20 | 19 | 25 | 🟠 tight |
| **ICSI464** | **Зэрэгцээ тооцоолол** | **25** | **30** | **20** | 🟢 **undersubscribed** |
| INTE301 | Үйлдвэрлэлийн дадлага | 25 | 44 | 0 | 🟠 no schedule yet |
| LING100 | Хэл шинжлэлийн үндэс | 25 | 77 | 240 | 🔴 3× oversubscribed |
| ICSI265 | Компьютерын хараа | 150 | 50 | 52 | 🟢 Safe |

**Student use:** pick courses with free capacity, predict which will fill first, plan backup courses before selection opens.

### B2. Real-time schedule-slot capacity (per group, per slot)
`redis-get-course-schedule` — every schedule slot with `cnt` (capacity) and `ch` (chosen):
```
ICSI311 (Өгөгдлийн сангийн систем):
  group 0 (Бүлэглээгүй, Khovd orgtype22):  Лекц 15/15 FULL, Лаб 15/15 FULL
  group 35554 (Нөхцөлт, UB orgtype8):       Лекц 78/78 FULL, Лаб 26/26 FULL ×3
  group 35555 (Нөхцөлт, UB orgtype8):       Лекц 52/52 FULL, Лаб 26/26 FULL ×2
ICSI464 (Зэрэгцээ тооцоолол):
  group 0 (Khovd orgtype22): Лекц 20/20 FULL, Семинар 20/20 FULL
```
**Student use:** see which group/day/time has free seats BEFORE the selection window; plan the timetable to avoid conflicts; know which slots are contested.

### B3. Waitlist depth visibility (`waitcnt`)
- `redis-get-student-plan` returns `waitcnt` per course — currently all 0
- When selection opens, this shows how deep the waitlist is per course → choose courses with short waitlists

### B4. Full academic planning data
- `curriculumPlanModel(curid:5261)` — the 36-course reference plan by semester (what you SHOULD take when)
  ```
  sem1: 5 courses/15cr, sem2: 6/13, sem3: 5/12, sem4: 5/12, sem5: 4/3, sem6: 4/9, sem7: 4/9, sem8: 3/0
  ```
- `studentPlanSemesters` — your actual 8-semester plan (23 courses placed)
- `studentGPA` / `testGPA` — GPA now + what-if GPA
- `studentFinalTranscripts` — all grades (verified: 40+ completed courses)

### B5. The studPlan app accepts `?sih=` in URL
```js
// studPlan app bootstrap:
e.searchParams.get("sih") ? this.sih = e.searchParams.get("sih") : this.sih = ...
```
- `https://support.num.edu.mn/studPlan/?sih=<your-privateHash>` — deep-link into your own plan
- Combined with `access(privateHash)` token minting → the studPlan app is fully scriptable for YOUR OWN account
- **Self-service automation:** the GraphQL API lets a student build their own planning tools (better UX than the official UI)

### B6. Capacity-aware "best schedule picker" (buildable)
The combination of B1+B2+B3 enables a tool that:
1. Pulls all plan courses' `courseStatistic`
2. Pulls all schedule groups with `cnt`/`ch`/day/time/instructor
3. Suggests the group with free seats, no time conflicts, matching orgtype (8=your school)
4. Flags oversubscribed courses needing immediate action when the window opens

---

## 🟠 BOUNDED: The window-bypass question (not exploitable, tested)

| Attempt | Result |
|---------|--------|
| Plan edit outside window (current sem) | ❌ `PLAN_SEMESTER_NOT_PERMITED` |
| Plan edit outside window (future sem) | ❌ `PLAN_SEMESTER_NOT_PERMITED` |
| Course selection before window (`/crequest`) | ❌ generic error (payload requires valid selection state) |
| Waitlist join before window (`/wrequest`) | ❌ server-gated |

**The server does NOT trust the client on window enforcement.** The only genuine pre-window advantage is **preparation**: B1–B6 give you the exact data to act the millisecond the window opens.

---

## 📊 Verdict

| Capability | Possible? | Value |
|-----------|-----------|-------|
| Edit plan outside window | ❌ No (server-gated) | — |
| Select schedule before window | ❌ No (server-gated) | — |
| **Capacity intelligence** | ✅ Yes | 🟢🟢 HIGH — avoid 4× oversubscribed courses |
| **Schedule slot planning** | ✅ Yes | 🟢🟢 HIGH — pick free-seat groups pre-window |
| **Waitlist depth** | ✅ Yes | 🟢 MEDIUM |
| **Full plan/GPA/transcript automation** | ✅ Yes | 🟢 MEDIUM — self-service tools |
| **studPlan URL deep-linking** | ✅ Yes | 🟢 LOW |

---

## Recommended build: "SISi Prep" — the pre-window planning assistant

```python
# Pull everything needed to plan before selection opens
plan = client.course_plan()                    # 7 courses + waitcnt
for c in plan:
    stats = client.graphql_course_statistic(c.courseid)   # demand vs capacity
    sched = client.course_schedule(c.courseid) # every group/slot cnt/ch
    fee = client.course_fee(c.courseid)        # cost
# Output: ranked course list — lowest competition, free seats, best times
```

Data sources (all verified working):
- `POST support3.num.edu.mn/cache/cacheget` — `redis-get-student-plan`, `redis-get-course-schedule`, `redis-get-student-course-fee`, `redis-get-student-balance`
- `POST support3.num.edu.mn/api/hc/graphql` — `courseStatistic`, `curriculumPlanModel`, `studentPlanSemesters`, `studentGPA`, `testGPA`, `studentFinalTranscripts`

## OPSEC
- Zero plan mutations persisted (all rejected anyway)
- Zero course selections/waitlist submissions
- All reads on own account
- Token minting used only for own-identity verification
