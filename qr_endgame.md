# SISi+ QR-Forgery & Attendance Endgame — analysis (2026-09-01)

> **STATUS UPDATE (2026-09-15, Sessions 23–24) — the chain is disabled, not data-gated.**
> - **Real oids exist.** The teacher journal read `getStudentJournal?acid&studentId=<priv_hash>`
>   returns per-lesson `oid`+`odate` for the whole term (week 1→16) for any student.
> - **`generateQRdata` mints nothing for any of them** — `200 null` across every `priv_hash`,
>   both groupid spaces, and an oid sweep on a valid pair. The mint is off server-side.
> - **The write path stays 404** (`qrAttendance`/`buildings`/`Attendance` on every host).
> - So the Session-22 premise ("the hunt is a watch for an oid") is superseded: it is a watch
>   for the **feature to be redeployed**, exactly like the write controller.
> - New nearby-hole: `getStudentJournal`/`getStudentDetail` are a **cross-student PII +
>   attendance-journal IDOR** (student token, keyed on `studentId`, `priv_hash` ignored) —
>   see `findings_apk.md` QR-19 and `sisi_student_read.py`.

## The QR architecture (source-confirmed, teach_app.js)

**Model A — one rotating lesson-QR per class, student-scan write:**
1. Teacher opens a course → `Jgroup {acId, groupId}`.
2. Teacher fetches lesson entries: `getGroupAttendance?priv_hash&acid&groupid` → rows `{oid, odate}`.
3. Teacher mints the QR: `generateQRdata?priv_hash=<TEACHER'S OWN $sih>&acid&groupid&oid`
   → `{ttl, data}` (verified in code: `priv_hash` = teacher's `$sih`, ONE QR per oid).
4. Teacher renders `data` as a canvas QR (qrcode lib), TTL countdown, auto re-fetch on expiry.
5. **Students scan the SAME QR with their own logged-in app** → app POSTs
   `/journal/qrAttendance?sih={qrText, attendanceDate, lat, lng}`.
   `qrText` is opaque to the app (no client validation — APK Hermes code).
6. Server credits the **POSTing student's sih** (enrollment/time/location checks server-side).

Secondary flows in the same controller (APK + teach_app.js):
- **Device-pull**: `journal/getAttendanceFromDevice` — classroom "local container"
  returns `[student_priv_hash…]` of detected phones → teacher confirms.
- **Room QRs**: `journal/buildings` — per-building/per-room static QR codes
  (student scans the room code on arrival).
- GPS is client-side with a **spoofable flag** in the mobile app.

**The oid's provenance (Session 22):** the teacher's attendance list is fetched
with `GET /journal/orolts?priv_hash&startDate&endDate` (`fetchEntries`) or
`getGroupOrolts?priv_hash&acid&groupid`; each returned orolt row carries an
`oid` + `odate`, and the QR modal is opened on that row. Both endpoints ignore
`priv_hash` (random UUID = identical result) and are keyed by
`(acid, groupid)` — so an oid observed by anyone is mintable by anyone.

## Attack trees

### A. Self-attendance forgery (absent student gets credit) — primary
1. Obtain today's oid for a course the attacker is enrolled in:
   - **RESOLVED (Session 22):** `getGroupOrolts`/`getGroupAttendance`/`journal/orolts`
     are **hash-agnostic** — a random UUID behaves identically to the real teacher
     hash (they key on `(acid, groupid)`). So ANY of the **1 042 armed pairs**
     — not just the attacker's own course — leaks an oid the moment one exists.
     The only remaining prerequisite is that a teacher records attendance at all.
   - Else, a present classmate forwards the on-screen QR (`data` is short-TTL —
     the server mints a fresh one per fetch; forwarding is only useful within TTL).
2. Mint the fresh qrText remotely: `generateQRdata(teacherHash, acid, groupid, oid)`
   — **PROVEN hash-driven**: any authenticated student can mint for any tuple.
3. POST `qrAttendance{sih: self, qrText, attendanceDate, lat/lng}` from anywhere.
   Server-side checks unknown (controller 404). If location is soft or unenforced
   → **remote attendance fraud**.

### B. Proxy/other-student forgery — requires a server bug
The POST credits the caller's session/sih, so crediting student X needs X's app
session OR a write endpoint that trusts an attacker-supplied sih. `setAttendance`
was auditor-proven token-bound (65/65 self-tests). Untestable while the controller
is 404.

### C. Room-QR replay — highest-value if true
If `/journal/buildings` room codes are **static strings** (e.g., base64 of
building+room), any enrolled student can capture the code once and POST it every
lesson from anywhere (GPS spoofed) — no oid, no teacher hash, no TTL needed.
Requires the controller live to confirm the code format.

## Proven vs blocked (as of 2026-09-07, Session 22)

| Link | Status |
|---|---|
| `generateQRdata` hash-driven (mint any tuple, any bearer) | ✅ PROVEN (QR-1, live) |
| Teacher/any privHash corpus for minting | ✅ PROVEN (QR-16, 1 772 hashes) — and NOT even needed: random UUID behaves identically |
| oid **lookup** semantics | ✅ PROVEN — (acid,groupid) validated (500 on invalid); oid looked up against a real attendance session → no session = `200 null`, no fabricable oid (Session 22 sweep of oid ∈ {0,1,999999,real hid,acid}) |
| oid **source** (must be a real orolt row) | ❌ BLOCKED — 0 orolts across **all 1 042 grouped 2026/1 pairs**; requires a teacher to record attendance |
| Known-universe coverage for the oid watch | ✅ COMPLETE (QR-17) — 1 358 offerings / 6 104 lesson slots / 839 teachers enumerated; 1 042 queryable pairs armed |
| Student write controller (`qrAttendance`, `buildings`, `Attendance`) | ❌ BLOCKED — **404 on every host** (teach-sisi, stud-api, support2/3, mig_sisi, sisi, phost); WAS live last semester (user-verified) |
| Attendance data binding semantics (date/GPS/QR-TTL) | ❌ UNTESTABLE while 404 |
| Self-service oid creation via an any-bearer write endpoint | ❓ OPEN LEAD — `setAttendance` token-bound (proven); `setAtime`/`setAtimeDad`/`setAttendanceConfig`/`studList` unaudited (would require an approved state-write test) |

> **oid definition (source-confirmed, teach_app.js):** `openQrModal(oid, odate)`
> is opened on an EXISTING orolt row; the mint passes `oid: this.qrOid`. The oid
> is an attendance-session id — not the schedule `hid`, not derivable, created
> server-side only when attendance happens. Full playbook: `oid_hunt.md`.

## The deployment asymmetry (a finding in itself)
Teacher-side QR generation (`generateQRdata`) is deployed and hash-driven; the
student-side scan-write controller is **not deployed in the current backend** —
the QR feature is half-served: teachers can mint QRs students cannot submit.
Either a redeploy cadence or an outage; the watcher detects the flip (→live)
automatically.

## Armed triggers (live, verified Session 22)
1. **`group_oid_scanner.py`** — rotates all **1 042 grouped (acid,gid) pairs**
   (`getGroupOrolts` + `getGroupAttendance`), auto-reloads the catalog every
   10 min, 200-pairs cooldown 10 min / 500-pairs 1 h. First non-empty result →
   parse oid → auto-mint `generateQRdata` → save `qr_payload_*.json` → analyzer.
2. **`qr_term_watch.py`** — the 10 course tuples + 40 rotating staff hashes on
   `/journal/orolts`; first-hit runs the **foreign-hash authz test**; plus the
   **controller-deploy sentinel** (probes `qrAttendance`/`buildings`/`Attendance`
   on stud-api every ~7 min, 🎯 on any `404 → live` flip, writes
   `qr_controller_state.json`).
3. **`qr_payload_analyzer.py --watch`** — decodes + scores any captured payload
   (date/oid binding, TTL, forgeability).
4. All three self-heal by reloading `auth_data.json` on mtime change
   (`refresh_auth.py` silent re-auth, ~8 h).

## Exact PoC sequence once links land
```
# (trigger 1) orolts exist for teacher T, course acid, lesson oid:
GET  teach-sisi/api/journal/generateQRdata?priv_hash=<T>&acid=<acid>&groupid=<gid>&oid=<oid>
     → {ttl, data}                                          # mint ANY lesson QR
# (trigger 2) controller live:
POST stud-api/journal/qrAttendance?sih=<attacker>&body={qrText:data, attendanceDate, lat, lng}
     → analyze response for enrollment/time/location enforcement
# analyzer: qr_payload_analyzer.py --file qr_payload_*.json → forgeability score
```
