# oid_hunt.md — Attendance-session (oid) discovery playbook

**Purpose:** document exactly what an `oid` is, why it cannot be fabricated, and
every armed channel that will capture one the moment real attendance data lands
on the SISi+ server. Companion to `qr_endgame.md`.

Last updated: 2026-09-07 (Session 22).

---

## 1. What an oid is (source-confirmed)

`oid` = **attendance-entry / session id** ("Оролтын ID"). It identifies ONE
attendance session for ONE lesson of ONE course group.

Source evidence (`teach_app.js`, teacher app):

```js
// attendance screen → QR modal is opened ON AN EXISTING ORTOL ROW:
openQrModal(oid, odate) {
  this.qrOid   = oid;      // "QR кодтой холбогдсон оролтын ID"
  this.qrOdate = odate;    // "QR кодтой холбогдсон оролтын огноо"
  this.fetchAttendanceStats(oid);            // poll every 5 s
  this.qrFetchInterval = setInterval(...);
}

// mint: GET $journalUri/journal/generateQRdata
params = {
  priv_hash: $sih,                 // teacher's own hash (COSMETIC — see §3)
  acid:      activeCourse.acId,    // course-offering schedule id
  groupid:   activeCourse.groupId, // group id
  oid:       this.qrOid            // THE ATTENDANCE ENTRY ID
}
```

The teacher first picks a date range → `GET /journal/orolts?priv_hash&startDate&endDate`
returns their existing orolt rows → each row carries an `oid` + date → the
teacher opens the QR modal on one.

**Consequences**
- `oid` is **not** the schedule lesson id (`hid`) — different id space.
- `oid` is **not** derivable from the schedule (no formula from acid/hid/date).
- `oid` is **created server-side** when attendance for a lesson actually happens
  (teacher's manual `setAttendance`, device pull, or the QR flow).
- There is **no client request that mints an oid on demand** through any
  any-bearer endpoint found so far.

**Correction / nuance (2026-09-15, Session 23/24):** the *student-side* read
`GET stud-api/journal/topicPlans?sih&acid` and the teacher-side
`GET teach-sisi/api/journal/getStudentJournal?...&studentId=<priv_hash>` both
return a per-lesson `oid` for the **whole term, including future dates** — so
oids ARE pre-created at term start; the Session-22 "oid is created when
attendance happens" model is superseded. And `generateQRdata` returns
`200 null` for **real current-term oids too** (verified across every
`priv_hash`, both groupid spaces, and a 30-oid sweep on a valid pair) — i.e.
the **mint is disabled server-side**, not oid-gated. The hunt is therefore not
a watch for an oid; it is a watch for the *feature to be redeployed*, like the
404 write controller. See `details.md` Session 24 and `findings_apk.md` QR-20.

## 2. Why self-minting is impossible (live test, 2026-09-07)

Test: `GET /journal/generateQRdata` on a **valid** 2026/1 group
(`acid=180916`, `groupid=35300`, PUBL406 — known to answer `200`), sweeping the
`oid` parameter:

| acid / groupid | oid sent | result |
|---|---|---|
| 180916 / 35300 (valid pair) | 1 | `200 null` |
| 180916 / 35300 | 0 | `200 null` |
| 180916 / 35300 | 999999 | `200 null` |
| 180916 / 35300 | 218040 (a real schedule `hid`) | `200 null` |
| 180916 / 35300 | 181388 | `200 null` |
| 181388 / 0 (invalid pair) | any | `500 {"Message":"An error has occurred."}` |

Interpretation:
- **(acid, groupid) IS validated** — valid pair → 200, invalid pair → 500.
- **oid IS looked up against a real attendance session** — no session → the
  server returns `null` (no error, no QR).
- The success shape is `{ttl: <seconds>, data: <QR payload>}` — produced only
  "during an active lesson with a current valid lesson oid"
  (per `zai_outputs/solvers/qrgen_decision_tree_auditor.py`, `BODY_SHAPE`).

Therefore the endgame has exactly **one remaining gate**: a real `oid`. The
hunt is a *watch*, not a *forge*, until one exists.

## 3. What IS cosmetic: `priv_hash`

`generateQRdata` ignores the identity of the caller:
- any Bearer token is accepted (student token included),
- `priv_hash` need not belong to the course's teacher,
- `getGroupOrolts`/`getGroupAttendance` return the SAME result for a real
  teacher hash, the caller's own hash, and a **random UUID** (verified
  2026-09-06) → those endpoints are keyed by `(acid, groupid)` only.

So once an oid exists for ANY group, **any bearer can mint that lesson's QR**
with no teacher credentials. The mint link of the chain is already proven open;
only the oid source is gated by real-world attendance activity.

## 4. The oid-hunt channels (all armed)

| # | Channel | Endpoint / key | Coverage | Process |
|---|---|---|---|---|
| 1 | **Per-group session rows** (primary) | `GET /journal/getGroupOrolts` + `getGroupAttendance` on `(acid, groupid>`0)` | **1 042 grouped pairs** (all 2026/1 offerings, whole university) | `group_oid_scanner.py` (continuous rotation, per-pair cooldown 10 min, 500-pairs deprioritised 1 h) |
| 2 | Per-teacher date window | `GET /journal/orolts?priv_hash&startDate&endDate` | user's 10 course teachers + 40 rotating staff hashes | `qr_term_watch.py` |
| 3 | Own-scope records | student-side attendance view (once controller live) references the sessions the user attended | user's own courses | enabled when `qrAttendance` flips live (sentinel) |
| 4 | Payload capture | any `qr_payload_*.json` written by channels 1–3 | n/a | `qr_payload_analyzer.py --watch` → forgeability score |
| 5 | **Own-lesson timed oid** (new) | `GET /journal/topicPlans?sih&acid` → per-lesson oid, then `generateQRdata` **inside the lesson's `[start-30m, end+60m]` window** | the user's own 28 lesson slots | `oid_lesson_probe.py` (timed; fires on first `{ttl,data}`) |

On the first non-empty result the scanner automatically:
1. logs the row to `group_oid_hits.jsonl`,
2. extracts numeric `oid` candidates,
3. calls `generateQRdata` (hash-driven) for each,
4. saves `qr_payload_<acid>_<gid>_<oid>.json`,
5. hands it to the analyzer for the forgery score.

## 5. The acid/group catalog (the hunt key space)

Built by `acid_catalog_sweep.py` — enumerates 2026/1 offerings through the Redis
dispatcher `POST support3.num.edu.mn/cache/cacheget`
`{catid:"redis-get-course-schedule", courseid:<n>}`, any bearer.

Full step-1 sweep of **courseids 1..45 000** (2026-09-07, 15.1 req/s, resumable):

| Metric | Value |
|---|---|
| unique course offerings | **1 358** |
| lesson slots (scheds) | **6 104** |
| distinct named teachers | **839** (of the 1 772 staff corpus) |
| grouped `(acid, gid>0)` pairs = orolt-queryable | **1 042** |
| ungrouped acids (`Бүлэглээгүй`, gid 0) — timetable-only | 1 154 |

Per-offering record: subject code + Mongolian name + credit, teacher name +
internal `eid`, building + room, weekday + exact time block, lesson type
(Лекц/Семинар/Лаборатори), duration, capacity (`cnt`/`ch`), and the keys
`acid` / `hid` / `groupid`.

State classification from the sweep:
- `miss` → `[]` (no such courseid),
- `odd` → `{"errorCode":-1,"errorDesc":"Value cannot be null. (Parameter 'source')"}`
  (course exists but its 2026/1 schedule cannot be built),
- `hit` → offering record (appended to `acid_catalog.jsonl`).

Artifacts (all gitignored):
- `acid_catalog.jsonl` — 1 362 lines (deduped by courseid in analysis → 1 358),
- `acid_sweep_state.json` — 45 000 entries (resume state),
- `grouped_pairs.json` — 1 042 `"acid,gid" → subject` map (the scanner's input),
- `offering_index.json` — courseid → subject index.

## 6. Empirical orolt-endpoint behaviour (2026/1)

| (acid, groupid) | group type | `getGroupOrolts` / `getGroupAttendance` |
|---|---|---|
| 180916 / 35300 (PUBL406) | Нөхцөлт (grouped) | `200 []` / `200 null` — valid, no data yet |
| 181625 / 35123, 35124 (INRE201) | Нөхцөлт (grouped) | `500` — pair not attendance-enabled |
| 181388 / 0 (POLI315) | Бүлэглээгүй (ungrouped) | `500` — invalid pair |
| user's own tuples (35635, 35554, 35555, 35280, 35281) | Нөхцөлт | `200 []` — valid, no data yet |

Rule of thumb: **`200` ⇒ the pair can hold orolts (polled every 10 min);
`500` ⇒ not attendance-enabled (deprioritised 1 h).** As of Session 22, **no
pair anywhere returns data** — nobody has recorded attendance into the
university system this term yet, consistent with the scan-write controller
(`qrAttendance`) being `404` on every reachable host.

## 7. When the first oid lands — PoC sequence

```bash
# 1. scanner auto-captures + auto-mints, or do it manually once an oid is known:
curl -s "https://teach-sisi.num.edu.mn/api/journal/generateQRdata?priv_hash=<ANY>&acid=<ACID>&groupid=<GID>&oid=<OID>" \
     -H "Authorization: Bearer $TOKEN"
# → expect {"ttl": <s>, "data": "<QR payload>"}  (saved as qr_payload_*.json)

# 2. score forgeability (QR bound to a past lesson? GPS/date enforced?):
python3 qr_payload_analyzer.py --file qr_payload_<acid>_<gid>_<oid>.json

# 3. THE forgery question, only once the student write controller is live:
#    does a QR minted for a PAST oid POST successfully for TODAY?
#    POST /journal/qrAttendance?sih={qrText, attendanceDate, lat, lng}
#    (qrText opaque to clients; GPS client-side + spoofable flag)
```

The controller-deploy sentinel in `qr_term_watch.py` probes
`qrAttendance`/`buildings`/`Attendance` on `stud-api` every ~7 min and prints a
🎯 banner + writes `qr_controller_state.json` on any `404 → live` flip.

## 8. Operations notes (learned 2026-09-07 / 2026-09-15)

- **Re-arm after reboot**: the watchers are `setsid` processes, not services, so
  a host reboot kills them. One command brings the whole grid back up (token
  age check + restart + verify):
  ```bash
  ./arm_watchers.sh
  ```
- **Token**: `python3 refresh_auth.py` — browser-assisted silent SSO re-auth via
  the saved profile (`~/.sisi_browser`); gives ~8 h. All watchers self-heal by
  reloading `auth_data.json` on mtime change.
- **Backgrounding**: use `setsid nohup python3 -u <script> > /tmp/<log> 2>&1 < /dev/null &`
  — a bare `nohup … &` can die when the launching shell is torn down, and a
  reboot clears `/tmp` (old logs lost).
- **pkill self-match**: `pkill -f group_oid_scanner` also matches the shell that
  runs the command (its own cmdline contains the pattern) and kills it before
  the relaunch. Use the bracket trick: `pkill -f '[g]roup_oid_scanner'`
  (`arm_watchers.sh` does this).
- **Dispatcher auth**: `support3.../cache/cacheget` needs the Bearer header
  (401 without it) but accepts ANY bearer's token.
- **Student journal read params (2026-09-15)**: `GET /journal/topicPlans` needs
  `acid` (else ASP.NET 404); `POST /journal/Attendance` and
  `POST /journal/Assignment` need `subjID` and are POST-only (GET → 405).
  All are token-bound (foreign `sih` → identical bytes).

## 9. Open lead: a self-service oid creator

The write-family near attendance has not been fully audited for an any-bearer
session-starter: `journal/setAtime`, `journal/setAtimeDad`,
`journal/setAttendanceConfig`, `journal/studList`. `setAttendance` is already
auditor-proven **token-bound**. Any of these that creates an orolt row without
teacher-role enforcement would remove the wait entirely. Constraint: a create
test writes state into a real group → requires explicit user approval (violates
the current read-only/no-op OPSEC rule).
