# SISi Automation — Student Power Tools 🎓

Automation toolkit for NUM's student information system (SISI), built for
**Dugarjantsan Bilguun** (23B1NUM1470, Computer Science, curid 5261).

Three tools + one token manager:

| Tool | What it does |
|------|-------------|
| `sisiprep.py` | Planning & competition analyzer → ranked report (HTML/JSON) |
| `sisi_bot.py` | **Auto-selector** — monitors the selection window and picks your courses the moment it opens |
| `dashboard.py` | Live web dashboard (starts at localhost:8666, falls forward if busy) with one-click bot controls |
| `refresh_auth.py` | Silent SSO token refresh (tokens expire every 8h) |

---

## ⚡ Quick start

```bash
# 1. Analyze the current situation
python3 sisiprep.py                # → sisiprep_report.html (open in browser)
                                   # → sisiprep_data.json

# 2. Live dashboard (keep open in a browser tab)
python3 dashboard.py               # → http://127.0.0.1:8666

# 3. Arm the auto-selector (THIS is the main event)
python3 sisi_bot.py --monitor      # polls every 20s; when the selection window
                                   # opens → auto-selects your courses + confirms

# 4. When the token expires (~8h), refresh it:
python3 refresh_auth.py            # protected browser refresh; no URL copying
```

## 🎯 What the bot does when the window opens

For every course in your plan (all charge=0, i.e. free):

1. **Picks the best schedule group** — matching your orgtype (8 = IT&E), with
   free seats (`ch < cnt`), and no time conflicts with your other courses.
2. **`POST /crequest`** — exactly the payload the official SPA sends
   (`{CourseID, FK_curID, huvaariud, sih, groupid}`).
3. Verifies the selection appeared (`redis-get-student-selected-course`).
4. **`POST /mrequest courseconfirm`** — final confirmation.
5. Verifies confirmation (`redis-get-student-confirmed-course`).

**Safety built in:**
- NEVER confirms courses with tuition fee (charge > 0) unless `--pay-ok`
- `--dry-run` shows every payload without writing
- Full audit trail in `bot.log`
- Desktop notification when the window opens

## 📊 The intelligence (all read-only)

Your current plan (2026/sem1), ranked by competition:

| Course | Competition | Verdict |
|--------|------------|---------|
| ICSI311 (Databases) | **141.7** | 🔴 4× oversubscribed — grab FIRST |
| LING100 | **130.8** | 🔴 3× oversubscribed |
| INTE301 (Internship) | **117.6** | 🔴 no schedule yet — watch |
| ICSI464 (Parallel) | **96.0** | 🔴 oversubscribed |
| ICSI310 (Bioinfo) | 38.0 | 🟠 full groups |
| FNDP100 | 30.0 | 🟠 full groups |
| ICSI265 (CV) | 13.3 | 🟢 easy |

Credit progress: Мэргэжлийн суурь 18/18 ✅ · Ерөнхий суурь 27/31 ·
Мэргэших 36/57 · Чөлөөт сонголт 12/15

## 🔧 All commands

```bash
# sisiprep
python3 sisiprep.py                    # full report
python3 sisiprep.py --json             # JSON only
python3 sisiprep.py --no-html          # text only

# sisi_bot
python3 sisi_bot.py --dry-run          # show what would happen (no writes)
python3 sisi_bot.py --select           # attempt selection right now
python3 sisi_bot.py --select --pay-ok  # allow paid courses (creates invoice!)
python3 sisi_bot.py --monitor          # poll until window opens → select
python3 sisi_bot.py --monitor --every 10   # faster polling
python3 sisi_bot.py --monitor --courses 26013,26017,26042   # specific courses

# dashboard
python3 dashboard.py                   # starts at http://127.0.0.1:8666 (or next free port)
python3 dashboard.py --port 9000

# auth
python3 refresh_auth.py                # silent SSO token refresh
```

## 🔐 Token lifecycle

- Access token: **8-hour lifetime** (opaque, server-validated)
- Silent SSO re-auth works while your browser session on auth.num.edu.mn is alive
- `sisi_bot --monitor` auto-reloads `auth_data.json` if it changes —
  so run `refresh_auth.py` in another terminal and the bot keeps going
- `auth_data.json` is gitignored (contains your credentials)

## 🗺 Architecture

```
auth.num.edu.mn ──OAuth2──▶ access_token (8h)
      │
      ├── support3.num.edu.mn/cache/cacheget   (ALL reads, redis-* catids)
      ├── support3.num.edu.mn/api/hc/graphql   (courseStatistic, plans, GPA)
      └── cs-req-back-num.azurewebsites.net/api (writes: crequest/mrequest)
```

Everything is documented in `exploration_report.md` and
`findings_exploitable.md`. This toolkit only touches your own account.

---

# 🔬 Security assessment (SISi+ / NUM) — doc index

The repo also carries an ongoing **read-only security assessment** of the SISi+
platform (own student account, Tor-ghosted traffic, no state changes). Start here:

| Document | Contents |
|---|---|
| `findings_apk.md` | The findings register. **QR-14** NoteFileAccess IDOR (~2 700 course files, no auth), **QR-15** `getCourseWithTask` global task registry, **QR-16** `searchEmps` 1 772-staff PII directory, **QR-17** full 2026/1 timetable enumeration (1 358 offerings / 6 104 lessons / 839 teachers), **QR-18** hash-agnostic group attendance read, **QR-19** cross-student PII + journal IDOR (`getStudentJournal`/`getStudentDetail`), **QR-20** QR mint/write feature disabled (not oid-gated), **QR-21** `sessionid` cookie opens all of legacy `sisi_v4` (teacher UI for a student session), **QR-22** verbose .NET errors (source paths, SqlClient stack traces, SP names), **QR-23** hash-free live lesson→`oid` oracle (`getOroltHandler`/`irtsHandler`), **QR-24** legacy write handlers reachable with a student `sessionid`, **QR-25** `top/getSchedules?priv_hash=<teacher>` cross-identity (all 1 772 staff hashes), **QR-26** unauthenticated student photo by pubHash, **QR-27** negative sweep results, **QR-28** NoteFileAccess corpus + tamper-proof token, **QR-29** lesson-in-session QR gating refuted, **QR-30** teacher write surface has no role gate (scope is token-derived own-group; QR write controller 404 under POST) |
| `oid_hunt.md` | **Attendance-session (oid) discovery playbook** — what an oid is, why it cannot be fabricated, the four armed detection channels, the 1 042-pair catalog, PoC sequence, ops notes |
| `qr_endgame.md` | QR-forgery attack trees A/B/C, proven-vs-blocked table, deployment asymmetry, exact PoC once links land |
| `details.md` | Session-by-session engineering log (Sessions 1–22) with evidence and commits |

## Armed watchers (read-only, self-healing)

| Process | Scope | On trigger |
|---|---|---|
| `group_oid_scanner.py` | all **1 042** grouped `(acid,gid)` pairs across the university, catalog reload every 10 min | auto-mint `generateQRdata` → `qr_payload_*.json` → analyzer |
| `qr_term_watch.py` | your 10 course tuples + 40 rotating staff hashes on `/journal/orolts`; controller-deploy sentinel on `stud-api` | logs first orolt / flags `qrAttendance` 404→live, foreign-hash authz verdict |
| `qr_payload_analyzer.py --watch` | watches for captured QR payloads | decode + forgeability score |

All three reload `auth_data.json` on mtime change, so running
`python3 refresh_auth.py` keeps them alive across token expiry.

**After a reboot (or to confirm the watch is up), re-arm everything with one
command:**

```bash
./arm_watchers.sh          # checks token age, restarts all three detached, verifies
```

The watchers do **not** survive a host reboot by themselves (they are `setsid`
processes, not services) — run `arm_watchers.sh` after every reboot.

## Catalog tooling

```bash
python3 acid_catalog_sweep.py    # resume/enumerate 2026/1 offerings (courseids 1..45000)
python3 group_oid_scanner.py     # arm the oid watch
python3 qr_term_watch.py         # arm the per-teacher watch + controller sentinel
./arm_watchers.sh                # arm all three at once (recommended)
```

Start commands durably: `setsid nohup python3 -u <script> > /tmp/<log> 2>&1 < /dev/null &`

## 📅 Selection day status (2026-08-23)

All four target courses selected successfully during the 11:00–15:00 window
(LING100, ICSI311, FNDP100, ICSI265) with the exact groups picked in the
planner. Confirmation (Баталгаажуулах) is a separate web-UI step — see
`SESSION_2026-08-23_SELECTION.md` for the full runbook, live findings
(early isstart flip, req_id-without-success-signal, invoice-bound confirm)
and the staff-role permission analysis.
