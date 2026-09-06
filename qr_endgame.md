# SISi+ QR-Forgery & Attendance Endgame — analysis (2026-09-01)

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

## Attack trees

### A. Self-attendance forgery (absent student gets credit) — primary
1. Obtain today's oid for a course the attacker is enrolled in:
   - If `getGroupAttendance`/`journal/orolts` are **hash-driven** (like
     `generateQRdata`), call them with ANY teacher privHash (QR-16 corpus:
     1772 hashes) + the course acid/groupid → today's oid. **[armed, untested:
     no orolts exist yet — authz verdict fires automatically on first data]**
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

## Proven vs blocked (as of 2026-09-01)

| Link | Status |
|---|---|
| `generateQRdata` hash-driven (mint any tuple, any bearer) | ✅ PROVEN (QR-1, live) |
| Teacher privHash corpus for oid-harvest | ✅ PROVEN (QR-16, 1772 hashes) |
| oid obtainable (orolts exist) | ❌ BLOCKED — 0/1758 staff have 2026/1 orolts; server-side batch not run |
| Student write controller (`qrAttendance`, `buildings`, `Attendance`) | ❌ BLOCKED — **404 on every host** (teach-sisi, stud-api, support2/3, mig_sisi, sisi, phost); WAS live last semester (user-verified) |
| Attendance data binding semantics | ❌ UNTESTABLE while 404 |

## The deployment asymmetry (a finding in itself)
Teacher-side QR generation (`generateQRdata`) is deployed and hash-driven; the
student-side scan-write controller is **not deployed in the current backend** —
the QR feature is half-served: teachers can mint QRs students cannot submit.
Either a redeploy cadence or an outage; the watcher detects the flip (→live)
automatically.

## Armed triggers (qr_term_watch.py, live)
1. **Orolts land** (any of 1758 staff) → auto-mint `generateQRdata` + save payload
   → qr_payload_analyzer scores forgeability. First-hit also runs the
   **foreign-hash authz test** on `/journal/orolts` (hash-driven vs token-bound —
   resolves whether the oid-harvest step works remotely).
2. **Controller flips live** (`qrAttendance`/`buildings`/`Attendance` != 404 on
   stud-api) → logged + state file, attendance-write chain testable.
3. Sentinels poll the 10 course tuples + 40 rotating staff hashes continuously.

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
