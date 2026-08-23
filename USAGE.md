# SISi Toolkit — Usage Playbook

**Your tools:** `sisiprep.py` (intel) · `sisi_bot.py` (auto-selector) · `dashboard.py` (live UI) · `refresh_auth.py` (token) · `run_bot.sh` (24/7)

---

## 🚀 QUICK START (do these once)

```bash
cd ~/projects/sisi_automation

# 1. See your situation instantly
python3 sisiprep.py

# 2. Open the live dashboard in a browser (keep this tab open)
python3 dashboard.py &
# → http://127.0.0.1:8666

# 3. Arm the auto-selector (THE main event — see below)
python3 sisi_bot.py --monitor
```

---

## 📊 1. sisiprep.py — "what should I take?"

```bash
python3 sisiprep.py                     # full report → sisiprep_report.html + data.json
python3 sisiprep.py --no-html           # just the console table
python3 sisiprep.py --json              # raw JSON only
python3 sisiprep.py --electives         # browse ALL elective courses (you need 3 free-credit!)
python3 sisiprep.py --staff "Аззаяа"    # find a professor (room, contacts, office)
```

**Read the output:**
- **COMP score** = competition (ICSI311=141.7 means 4× oversubscribed → grab FIRST)
- **Recommended group** = best schedule (orgtype match → free seats → no conflicts)
- **Room/teacher** = where and with whom each class is
- **Credit progress** = how many credits left per category

---

## 🤖 2. sisi_bot.py — the auto-selector (MAIN EVENT)

### Dry run first (shows payloads, writes NOTHING):
```bash
python3 sisi_bot.py --select --dry-run
```

### Arm it (recommended — polls every 20s, fires when window opens):
```bash
python3 sisi_bot.py --monitor
# options:
python3 sisi_bot.py --monitor --every 10        # faster polling (be gentle)
python3 sisi_bot.py --monitor --courses 26013,26017,26042   # only these courses
python3 sisi_bot.py --monitor --dry-run         # watch but don't actually select
```

### Force attempt right now (fails cleanly if window is closed):
```bash
python3 sisi_bot.py --select
python3 sisi_bot.py --select --pay-ok           # ⚠ also confirms paid courses (creates invoice!)
```

**What happens when it fires:**
1. Picks best group per course (orgtype 8 → free seats → no time conflicts)
2. `POST /crequest` (exact SPA payload) per course
3. Verifies selection appeared
4. `POST /mrequest courseconfirm`
5. Verifies confirmation → desktop notification + log

**Safety built in:** never confirms fee>0 courses unless `--pay-ok`; full audit in `bot.log`; desktop notify on window-open.

---

## 🖥 3. dashboard.py — guided course helper

```bash
python3 dashboard.py                    # starts at :8666, or the next free port
python3 dashboard.py --port 9000
```

The home screen explains the next recommended action in plain language. Use
**Build my schedule** to compare class groups and find timetable conflicts,
**Practice — no changes** to test safely, or **Turn on automatic selection**
to wait for the window. Any action that changes SISi requires confirmation.

The dashboard refreshes every 15 seconds, translates competition scores into
clear pressure labels, and keeps technical logs under an optional details panel.
The schedule page follows SISi's real order: choose the lecture group, then one
seminar or lab option for that group. Selected times are passed to practice,
selection, and monitoring actions. Courses with several required meetings keep
all of those meetings together. Regional schedules remain visible. **Build
schedule variants** ranks alternatives entirely in your browser by course
coverage, available places, campus match, and remaining seats. Every displayed
variant is conflict-free. If all courses cannot fit together, the generator
shows the largest conflict-free subsets and marks which courses were left out.
No course choices are sent to an external timetable service.

On the schedule page, use **Course progress** to jump directly to any course.
Each lecture, seminar, or lab option has its own **Exclude from variants** control;
excluded choices are skipped by the local variant generator until you clear the
exclusions. Building variants does not change the current timetable—you choose
which variant to apply. The compact variant switcher provides numbered tabs,
Previous/Next controls, and keyboard arrow navigation. Applying or clearing a
schedule keeps the generated variants open so you can switch again immediately.
The active variant is shown beside an exact-period timetable preview; switching
tabs updates only that preview. The separate **Applied timetable** changes only
after you press **Use variant** or choose groups manually.

---

## 🔄 4. refresh_auth.py / auto_refresh.py — keep the token alive (EVERY ~8h)

**Automatic (preferred — one-time setup):**
```bash
python3 auto_refresh.py --login      # ONE TIME: sign in once in the Chrome window
python3 auto_refresh.py --daemon 900 # then this keeps the token alive forever
#   → refreshes whenever <1h remains; writes auth_data.json;
#     sisi_bot/dashboard reload it automatically.
```
The login session is saved in `~/.sisi_browser` and reused headlessly.
The bot also self-heals: with <1h left it calls auto_refresh.py on its own.

**Manual fallback (if you prefer):**
```bash
python3 refresh_auth.py
# → protected Chrome opens, silently redirects, and captures the token
# → done. The bot auto-reloads it (no restart needed if --monitor is running)
```

---

## ⏰ 5. run_bot.sh — 24/7 monitoring (auto-restart)

```bash
./run_bot.sh                 # persistent monitor, restarts on crash/expiry
./run_bot.sh --dry-run       # persistent watch-only
nohup ./run_bot.sh > /dev/null 2>&1 &   # run in background
```

---

## 🧠 STRATEGY

1. **Now (window closed):** run `sisiprep.py` weekly-ish; keep `dashboard.py` open;
   check `--electives` for your 3 free-credit gap.
2. **Before window opens:** run `sisi_bot.py --select --dry-run` once — it logs the
   exact payloads it will fire, so you know the plan.
3. **Arm it:** `python3 sisi_bot.py --monitor` (or dashboard ARM button) and walk away.
   It notifies you the instant the window opens and selects everything.
4. **Token:** run `python3 auto_refresh.py --login` once, then
   `python3 auto_refresh.py --daemon 900` (or let the bot self-heal). No more
   manual refreshes.
5. **When window opens:** verify in `bot.log` → check `redis-get-student-confirmed-course`
   via dashboard or `sisi.py`.

---

## ⚠️ Notes
- All writes only touch YOUR account. No paid-course confirmation without `--pay-ok`.
- If `bot.log` says "token expired" → run `refresh_auth.py` (or set up
  `auto_refresh.py --daemon` once so it never happens).
- Token lifetime is 8h; `auth_data.json` is gitignored (contains your identity).
