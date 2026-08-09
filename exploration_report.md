# SISI API Exploration — Client-Side Handled Operations

**Target:** stud-sisi.num.edu.mn (NUM Student Information System)
**Date:** 2026-08-09
**Auth:** Bearer token via NUM Unified Access (OAuth2, client_id `20d377504a8146019cd7fcc424fbbaab`, redirect `signin.html`, state `my-nonce`, scope `bio notes`)

---

## Architecture — 3 Backends, 1 Token

| Backend | Base URL | Role | Endpoints |
|---------|----------|------|-----------|
| **stud-api** | `https://stud-api.num.edu.mn` | Student profile, menus, modals | `/main/info`, `/main/menulist`, `/main/getModals`, `/Schedule/CourseSchedule`, `/topMenus/TopSchedules` |
| **cache dispatcher** | `https://support3.num.edu.mn/cache/cacheget` | **ALL read commands** (Redis catid) | `POST` body `{catid, data:{sih,courseid,curid,hid}}` |
| **req-back (writes)** | `https://cs-req-back-num.azurewebsites.net/api` | **ALL write/action commands** | `/mrequest`, `/crequest`, `/wrequest` |
| IDP | `https://auth.num.edu.mn` | Identity | `/resource/Me` |
| phost | `https://phost.num.edu.mn` | Files/photos | `/students/AccessByMe`, `/sdp/*` |

**Key:** The SPA sets `axios.defaults.baseURL = vc` (cache dispatcher) for reads, and creates a SEPARATE axios instance with `baseURL = cs-req-back` for writes. The write endpoints take NO catid — they route by method name in the JSON body.

---

## Read Commands (cache dispatcher `support3.num.edu.mn/cache/cacheget`)

All POST, JSON body: `{"catid": "...", "data": {"sih": <priv_hash>, "courseid": N, "curid": N, "hid": 0}}`

| catid | Data shape | Notes |
|-------|-----------|-------|
| `redis-get-student-selection-management` | `{errorCode, errorDesc}` or config with `isstart` | **Window open/close flag** |
| `redis-get-student-plan` | `[{courseid, subjectid, subjectm, credit, compcatid, compcatname, groupid, charge, rel, planDate, waitcnt, courseChecks}]` | Course plan |
| `redis-get-student-selected-course` | `[]` or `[{courseID, curid, confirmed, cancel_time, ...schedules}]` | Already-selected |
| `redis-get-student-confirmed-course` | `[]` or confirmed list | Confirmed selections |
| `redis-get-course-schedule` | `[{courseid, subjectid, subjectm, credit, groups:[{id, t, tdesc, scheds:[{acid, hid, cid, c, tid, dur, sct, wid, dw, isready, w, e, eid, d, t, r, rn, bn, cm, cnt, ch, huvaariOrgtype, unitid, programTypeID, isOtherProgramTypeChoose}]}]}]` | **Schedules with capacity `cnt`/`ch`** |
| `redis-get-student-course-fee` | `[{name, value}]` | Fee per course |
| `redis-get-student-account` | `[{accountName, accountIBAN, accountNr, bankName, unitname}]` | Bank accounts |
| `redis-get-student-balance` | `[{name, value}]` | Balance ledger |
| `redis-get-student-news` | `[{author, recNr, subject, content_m, publish_date, end_date}]` | News |

---

## Write Commands (req-back `cs-req-back-num.azurewebsites.net/api`)

| Endpoint | Body | Server responses |
|----------|------|------------------|
| `POST /crequest` | `{CourseID, FK_curID, huvaariud: {hid:""}, sih, groupid}` | — (action_type 1) |
| `POST /mrequest` | `{sih, courses:[courseid], curid, method:"courseconfirmchange"|"coursecancel"|"courseconfirm"|"courseconfirmcancel", hids:[...]}` | — (action_type 2) |
| `POST /wrequest` | same crequest-shaped body | `{msg: "Queued"\|"AlreadyInWaitList"\|"AlreadyInAnotherWaitList"\|"AlreadyChosen"\|"AlreadyProcessing"\|...}` |
| `GET /wrequest?sih=&cid=&curid=` | — | `[{cnt, hids:[...], isStud}]` waitlist count |
| `DELETE /wrequest?sih=&cid=&curid=` | — | cancel waitlist |

---

## 🟡 CLIENT-SIDE HANDLED OPERATIONS (findings)

### F1. Selection-window gate (`isstart`) is client-gated
- The SPA's schedselection page checks `redis-get-student-selection-management` → `isstart` BEFORE rendering the plan.
- When `errorCode:-1` (current state), the page shows "Хичээл сонголт эхлээгүй байна" (not started).
- **The write endpoints (`/crequest`, `/mrequest`, `/wrequest`) have NO catid-based window check in the client path.** Whether the server enforces the window on writes is UNVERIFIED (did not send writes — no-trouble policy).

### F2. Course eligibility checks are client-computed
- `CheckSchedule()` merges `courseChecks` from plan data and computes `check.isok`, `check.hassched`, `check.isready` **in the browser**.
- The "Сонгох" (Select) button is rendered only when `check.isok && check.hassched && check.isready`.
- **Client-side gate:** with `courseChecks:{errorCode:-1}` (current state), the button is never shown — but this is a UI render decision. The server may or may not re-validate on `/crequest`.

### F3. Waitlist count display is client-forged
- `getWaitList()` receives server `stud_count`, then **pushes its own entry** `{cnt:1, hids:[own], isStud:true}` into the array when empty.
- The displayed waitlist position includes a client-injected row — display-only, but shows the client trusts/extends server data.

### F4. Post-action state is client-side only
- After any write, `changeStatus()` sets `chosen=true, confirmed=0` (or `chosen=false`) **locally** from the `setResponse` bus event.
- The client does NOT re-fetch `redis-get-student-selected-course` after writes. **Any UI state divergence from server truth is invisible to the user until page reload.**
- Combined with F2: if the server rejects a write but returns a 200 with an unexpected body, the client still marks the course chosen.

### F5. `studProgramtype` client bypass in `doSelection`
- `doSelection()` allows selection if `10 == studProgramtype || 5 == studProgramtype` **OR** schedules exist for all comps.
- The `showSched()` function **mutates `studProgramtype` from 11 → 1 client-side** before checking:
  ```js
  showSched:function(t,e){ 11==t.studProgramtype && (t.studProgramtype=1); ... }
  ```
- This is an in-memory normalization for schedule rendering — but it means program-type gating seen in UI is not authoritative.

### F6. `isCourseSelectionBlockedOnMobile: false`
- `/main/info` returns this flag + `courseSelectionStudUrlOnMobile` + `courseSelectionCacheUrlOnMobile`.
- The mobile-vs-desktop course-selection gating is a client/config flag — mobile clients use the SAME APIs with a different base URL.

---

## Schedule data (capacity check — client display)

Each schedule slot has `cnt` (total capacity) and `ch` (chosen count). E.g. course 26013 (Өгөгдлийн сангийн систем, ICSI311):
- Group "Бүлэглээгүй" (ungrouped), scheds: Лекц (lecture) + Лаборатори (lab), each `cnt:15, ch:15` — **FULL** at the Ховд campus branch (`huvaariOrgtype:22`)
- Group "Нөхцөлт" (conditional) with `huvaariOrgtype:8` — the student's own orgtype — likely has free seats

The `cnt`/`ch` comparison is **client-rendered** ("seats full" → waitlist modal). Server-side seat enforcement on `/crequest` is UNVERIFIED.

---

## Verified session data

- User: Дугаржанцан Билгүүн (23B1NUM1470), Computer Science, D 061301
- Unit: 1002076 (School of IT & Electronics), cur_id 5261 (2023 plan), orgtype 8
- 7 courses in current plan, all `charge:0`
- 0 selected, 0 confirmed, waitlist empty
- Selection management: `errorCode:-1` (window not open / no config)
- Bank: Golomt & Khan bank accounts for school fees
- Balance: mixed ledger (tuition payments over 2023-2025)

---

## OPSEC notes
- All exploration was READ-ONLY (dispatcher reads + `/main/info` + `menulist`).
- NO writes were sent to `/crequest`, `/mrequest`, or `/wrequest`.
- Token was re-injected into a fresh browser tab (same-origin localStorage) to restore the SPA session after the original tab's context was lost.
- Sensitive data (`auth_data.json`, screenshots) gitignored.
