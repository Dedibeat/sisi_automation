#!/usr/bin/env python3
"""
SISi Dashboard — Live Web Dashboard + Visual Group Planner
============================================================
Local web dashboard showing live selection-window status, course
competition, and a visual group planner where you CLICK your lecture/
seminar choices and conflicts update live.

Endpoints:
  /            — the dashboard page (tabs: Overview | Planner)
  /api/status  — live JSON (window, courses, competition)
  /api/planner — group data per course (teacher/room/time/capacity)
  /api/select  — trigger selection now (POST, dry=1 dry-run)
  /api/monitor — arm the monitor bot (POST)
  /api/log     — tail of bot.log

Usage:
    python3 dashboard.py            # http://127.0.0.1:8666
"""

import argparse
import json
import subprocess
import sys
import threading
import datetime
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from sisi import Client
from sisiprep import Collector, competition_rank
import plan_groups

ROOT = Path(__file__).parent
PORT = 8666

# ── shared state ─────────────────────────────────────────
_state = {
    "status": None,
    "last_refresh": None,
    "bot_running": False,
    "lock": threading.Lock(),
    "bot_process": None,
    "bot_mode": None,
}
_planner = {"data": None, "ts": None}
BAGSH_CALCULATE_URL = "https://bagsh.space/api/huvaari/calculate"


def refresh():
    try:
        c = Client()
        col = Collector(c)
        sel = col.selection_status()
        plan = col.plan() or []
        courses = []
        for p in plan:
            st = col.statistics(p["courseid"]) or {}
            ratio = (st.get("plannedCount") or 0) / max(st.get("capacity") or 1, 1)
            courses.append({
                "courseid": p["courseid"],
                "subjectid": p["subjectid"],
                "subjectm": p["subjectm"],
                "credit": p["credit"],
                "charge": p.get("charge"),
                "comp": round(competition_rank(st), 1),
                "ratio": round(ratio, 2),
                "planned": st.get("plannedCount"),
                "capacity": st.get("capacity"),
                "waitcnt": p.get("waitcnt"),
            })
        courses.sort(key=lambda x: -x["comp"])
        with _state["lock"]:
            _state["status"] = {
                "selection": sel,
                "courses": courses,
                "student": c.name,
                "time": datetime.datetime.now().strftime("%H:%M:%S"),
            }
            _state["last_refresh"] = datetime.datetime.now().isoformat()
    except Exception as e:
        with _state["lock"]:
            _state["status"] = {"error": str(e), "time": datetime.datetime.now().strftime("%H:%M:%S")}


def planner_data():
    """Group data per course (cached 60s)."""
    now = datetime.datetime.now()
    if _planner["data"] and _planner["ts"] and (now - _planner["ts"]).seconds < 60:
        return _planner["data"]
    try:
        c = Client()
        col = Collector(c)
        ids = [x["courseid"] for x in (col.plan() or [])]
        data = plan_groups.collect(c, ids)
        data.sort(key=lambda x: -x["comp"])
        _planner["data"] = {"courses": data, "student": c.name,
                            "time": now.strftime("%H:%M:%S")}
        _planner["ts"] = now
        return _planner["data"]
    except Exception as e:
        return {"error": str(e)}


def bagsh_alternatives():
    """Fetch Bagsh timetable options using only public course identifiers."""
    data = planner_data()
    if data.get("error"):
        return data
    courses = [course for course in data.get("courses", [])
               if course.get("unitid") and course.get("groups")]
    body = {"body": [{"courseId": course["courseid"], "unitId": course["unitid"]}
                     for course in courses]}
    request = urllib.request.Request(
        BAGSH_CALCULATE_URL,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "SISi-Dashboard/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            result = json.loads(response.read(8_000_000))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        return {"error": f"Bagsh Space is unavailable: {exc}"}

    raw_schedules = result.get("schedules") or []
    if not raw_schedules:
        raw_schedules = [sample.get("schedule") for sample in
                         (result.get("conflictSamples") or []) if sample.get("schedule")]
    alternatives = []
    for schedule in raw_schedules[:100]:
        selected = {}
        has_hovd = False
        for day in schedule or []:
            for event in day or []:
                location = " ".join(str(event.get(key) or "")
                                    for key in ("buildingName", "roomName", "unitName"))
                if "Ховд" in location:
                    has_hovd = True
                    break
                courseid = event.get("courseId", event.get("courseid"))
                hid = event.get("hid")
                if courseid is not None and hid is not None:
                    selected.setdefault(str(courseid), []).append(hid)
            if has_hovd:
                break
        if has_hovd:
            continue
        normalized = {courseid: sorted(set(hids)) for courseid, hids in selected.items()}
        if normalized and normalized not in alternatives:
            alternatives.append(normalized)
        if len(alternatives) >= 30:
            break
    return {"alternatives": alternatives, "source": "Bagsh Space",
            "course_count": len(courses)}


# ── HTTP handler ─────────────────────────────────────────
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _html(self, body):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._html(PAGE)
        elif self.path == "/api/status":
            if not _state["status"] or not _state["last_refresh"] or \
               (datetime.datetime.now() - datetime.datetime.fromisoformat(_state["last_refresh"])).seconds > 20:
                threading.Thread(target=refresh, daemon=True).start()
            with _state["lock"]:
                st = dict(_state["status"] or {})
                last_refresh = _state["last_refresh"]
            if last_refresh:
                st["refresh_age"] = (datetime.datetime.now() - datetime.datetime.fromisoformat(last_refresh)).seconds
            st["bot_running"] = _state["bot_running"]
            st["bot_mode"] = _state["bot_mode"]
            self._json(st)
        elif self.path == "/api/planner":
            self._json(planner_data())
        elif self.path == "/api/bagsh":
            self._json(bagsh_alternatives())
        elif self.path == "/api/log":
            try:
                txt = (ROOT / "bot.log").read_text(encoding="utf-8", errors="ignore")[-4000:]
            except Exception:
                txt = ""
            self._json({"log": txt})
        elif self.path == "/api/refresh":
            threading.Thread(target=refresh, daemon=True).start()
            self._json({"ok": True})
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        if self.path.startswith("/api/select"):
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}") if length else {}
            dry = body.get("dry", 1)
            courses = body.get("courses", "")
            schedule = body.get("schedule") or {}
            cmd = [sys.executable, str(ROOT / "sisi_bot.py"), "--select"]
            if dry:
                cmd.append("--dry-run")
            if courses:
                cmd += ["--courses", courses]
            if schedule:
                cmd += ["--schedule-json", json.dumps(schedule, separators=(",", ":"))]
            if _state["bot_running"]:
                self._json({"error": "bot already running"})
                return
            _state["bot_running"] = True
            _state["bot_mode"] = "practice" if dry else "selecting"
            def run():
                try:
                    proc = subprocess.Popen(cmd)
                    _state["bot_process"] = proc
                    proc.wait(timeout=180)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                finally:
                    _state["bot_running"] = False
                    _state["bot_process"] = None
                    _state["bot_mode"] = None
            threading.Thread(target=run, daemon=True).start()
            self._json({"ok": True, "cmd": " ".join(cmd)})
        elif self.path.startswith("/api/monitor"):
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}") if length else {}
            dry = body.get("dry", 1)
            schedule = body.get("schedule") or {}
            cmd = [sys.executable, str(ROOT / "sisi_bot.py"), "--monitor", "--every", "15"]
            if dry:
                cmd.append("--dry-run")
            if schedule:
                cmd += ["--schedule-json", json.dumps(schedule, separators=(",", ":"))]
            if _state["bot_running"]:
                self._json({"error": "bot already running"})
                return
            _state["bot_running"] = True
            _state["bot_mode"] = "practice-monitor" if dry else "monitoring"
            def run():
                try:
                    proc = subprocess.Popen(cmd)
                    _state["bot_process"] = proc
                    proc.wait(timeout=3600)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                finally:
                    _state["bot_running"] = False
                    _state["bot_process"] = None
                    _state["bot_mode"] = None
            threading.Thread(target=run, daemon=True).start()
            self._json({"ok": True, "cmd": " ".join(cmd)})
        elif self.path == "/api/stop":
            proc = _state.get("bot_process")
            if not proc or proc.poll() is not None:
                self._json({"error": "No automatic task is running."})
                return
            proc.terminate()
            self._json({"ok": True})
        else:
            self._json({"error": "not found"}, 404)


PAGE = r"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>SISi Dashboard</title>
<style>
body{font-family:system-ui;background:#0f1117;color:#e6e6e6;margin:0;padding:20px}
h1{font-size:20px;margin:0 0 4px}
.sub{color:#8a8f98;font-size:12px;margin-bottom:14px}
.tabs{display:flex;gap:8px;margin-bottom:16px}
.tab{background:#1d2330;border:none;color:#9aa4b5;padding:8px 18px;border-radius:8px;cursor:pointer;font-size:14px}
.tab.active{background:#2b6cb0;color:#fff}
.banner{border-radius:10px;padding:14px;font-size:18px;font-weight:700;text-align:center;margin-bottom:16px}
.open{background:#1b4332;color:#74d69b;border:1px solid #2d6a4f}
.closed{background:#3d1a1a;color:#ff8a8a;border:1px solid #7f1d1d}
table{width:100%;border-collapse:collapse;font-size:13px;background:#161a22;border-radius:10px;overflow:hidden}
th,td{padding:9px;text-align:left;border-bottom:1px solid #222838}
th{background:#1d2330;color:#9aa4b5;font-size:11px;text-transform:uppercase}
.bar{background:#222838;border-radius:4px;height:14px;width:100px;overflow:hidden}
.bar>div{height:14px}
.btn{background:#2b6cb0;color:#fff;border:none;border-radius:8px;padding:9px 16px;font-size:13px;cursor:pointer;margin:4px}
.btn.red{background:#c53030}.btn.green{background:#2f855a}.btn.dim{background:#2d3748}
.btn:disabled{opacity:.5;cursor:wait}
#log{background:#0a0c10;border:1px solid #222838;border-radius:8px;padding:10px;font-family:monospace;font-size:11px;white-space:pre-wrap;max-height:200px;overflow:auto;color:#9ae6b4}
.badge{padding:2px 8px;border-radius:10px;font-size:11px}
.hot{background:#c53030;color:#fff}.warm{background:#dd6b20;color:#fff}.cool{background:#2f855a;color:#fff}
/* planner */
.ccard{background:#161a22;border:1px solid #222838;border-radius:10px;padding:12px;margin-bottom:12px}
.ccard h3{margin:0 0 6px;font-size:15px}
.ggroup{border:1px solid #2a3350;border-radius:8px;margin:8px 0;padding:8px;cursor:pointer;background:#1a2030;transition:all .15s}
.ggroup:hover{border-color:#4a5a8a}
.ggroup.sel{border-color:#38a169;background:#1c2a22;box-shadow:0 0 8px #38a16944}
.ggroup.conf{border-color:#c53030;background:#2a1c1c}
.gslot{font-size:12px;color:#b8c0d0;padding:2px 0;margin-left:14px}
.gslot.full{color:#e07a7a}
.gslot .tag{display:inline-block;min-width:88px;color:#9aa4b5}
.warn{color:#f6ad55;font-size:12px;margin-top:4px}
.conf-txt{color:#ff8a8a;font-size:12px}
.tg{width:100%;border-collapse:collapse;font-size:12px;margin-top:10px}
.tg th,.tg td{border:1px solid #222838;padding:4px;text-align:center;min-width:110px;height:26px}
.tg th{background:#1d2330}
.tg td{background:#12151d}
.tg .cell{display:block;color:#a8d8a8;font-size:11px}
.tg .cell.conf{color:#ff8a8a}
.summary{display:flex;gap:20px;align-items:center;margin:10px 0}
#confCount{font-size:20px;font-weight:800}
</style></head><body>
<h1>🎓 SISi Dashboard</h1>
<div class="sub" id="sub">loading…</div>
<div class="tabs">
  <button class="tab active" id="tab-overview" onclick="showTab('overview')">📊 Overview</button>
  <button class="tab" id="tab-planner" onclick="showTab('planner')">📅 Planner</button>
</div>

<!-- OVERVIEW -->
<div id="view-overview">
<div class="banner closed" id="banner">…</div>
<div>
<button class="btn green" onclick="action('select',{dry:0})">⚡ SELECT NOW (real)</button>
<button class="btn" onclick="action('select',{dry:1})">🔍 SELECT (dry-run)</button>
<button class="btn red" onclick="action('monitor',{dry:0})">👁 ARM MONITOR</button>
<button class="btn" onclick="action('monitor',{dry:1})">👁 MONITOR (dry)</button>
<button class="btn dim" onclick="fetch('/api/refresh').then(()=>load())">🔄 Refresh</button>
</div>
<table id="tbl"><tr><th>Course</th><th>Cr</th><th>₮</th><th>Demand</th><th>Competition</th><th>Waitlist</th></tr></table>
<h2 style="margin-top:16px">Bot log</h2>
<div id="log">…</div>
</div>

<!-- PLANNER -->
<div id="view-planner" style="display:none">
<div class="summary">
  <div><span id="confCount">0</span> conflicts &nbsp;<span style="color:#8a8f98" id="confDetail"></span></div>
  <div>
    <button class="btn green" onclick="autoPick()">🎯 Auto-recommend</button>
    <button class="btn dim" onclick="resetPicks()">↺ Reset</button>
    <button class="btn dim" onclick="loadPlanner()">🔄 Reload groups</button>
  </div>
</div>
<div id="plannerCourses">loading…</div>
<table class="tg" id="timetable"></table>
</div>

<script>
let busy=false, picks={}, plData=null, selectedDays={};
function showTab(t){
  document.getElementById('tab-overview').classList.toggle('active', t==='overview');
  document.getElementById('tab-planner').classList.toggle('active', t==='planner');
  document.getElementById('view-overview').style.display = t==='overview'?'':'none';
  document.getElementById('view-planner').style.display = t==='planner'?'':'none';
  if(t==='planner') loadPlanner();
}
// ── time utils ──
function ptime(t){ if(!t) return null; const [a,b]=t.split('-'); const m=s=>{const[h,mi]=s.trim().split(':');return +h*60+ +mi}; return [m(a),m(b)]; }
function ov(a,b){ const t1=ptime(a.time),t2=ptime(b.time); if(!t1||!t2) return false; return a.day===b.day && t1[0]<t2[1] && t2[0]<t1[1]; }
function isMass(g){ if(!g.slots.length) return false; const days=new Set(g.slots.map(s=>s.day)); const allLec=g.slots.every(s=>s.type==='Лекц'); return days.size>1 && allLec; }
function groupSlotsFor(g){ if(!isMass(g)) return g.slots; const d=selectedDays[g.gid]; if(d) return g.slots.filter(s=>s.day===d); return [g.slots[0]]; }
// ── conflict computation ──
function computeConflicts(){
  const all=[];
  for(const cid in picks){ const g=picks[cid]; if(!g) continue; all.push(...groupSlotsFor(g)); }
  let total=0, detail=[];
  for(const cid in picks){ const g=picks[cid]; if(!g) continue;
    const others=[]; for(const c2 in picks){ if(c2===cid) continue; const g2=picks[c2]; if(!g2) continue; others.push(...groupSlotsFor(g2)); }
    let n=0; for(const s of groupSlotsFor(g)) if(others.some(o=>ov(s,o))) n++;
    if(n>0){ total+=n; detail.push(cid+'×'+n); }
  }
  return {total, detail};
}
function render(){
  if(!plData) return;
  const conf=computeConflicts();
  document.getElementById('confCount').textContent=conf.total;
  document.getElementById('confDetail').textContent=conf.detail.length?('('+conf.detail.join(', ')+')'):'✓ clean timetable';
  // course cards
  const el=document.getElementById('plannerCourses'); el.innerHTML='';
  for(const c of plData){
    const div=document.createElement('div'); div.className='ccard';
    const comp=c.comp>=90?'<span class="badge hot">'+c.comp+'</span>':(c.comp>=60?'<span class="badge warm">'+c.comp+'</span>':'<span class="badge cool">'+c.comp+'</span>');
    div.innerHTML=`<h3>${c.subjectid} — ${c.subjectm.slice(0,48)} (${c.credit}cr) ${comp}</h3>`;
    const orgs=new Set(c.groups.map(g=>g.orgtype));
    if(c.groups.length && !orgs.has(c.studOrgtype))
      div.innerHTML+=`<div class="warn">⚠ no group at your campus (orgtype ${c.studOrgtype}) — only ${[...orgs].join(',')} available</div>`;
    if(!c.groups.length) div.innerHTML+=`<div class="warn">no schedule assigned yet</div>`;
    for(const g of c.groups){
      const sel=picks[c.courseid]===g;
      const gdiv=document.createElement('div');
      gdiv.className='ggroup'+(sel?' sel':'');
      gdiv.onclick=()=>{ picks[c.courseid]=picks[c.courseid]===g?null:g; if(isMass(g)&&!selectedDays[g.gid]) selectedDays[g.gid]=g.slots[0].day; render(); };
      let h=`<b>${sel?'✅ ':''}Group ${g.gid}</b> ${g.tdesc||''} · orgtype ${g.orgtype} · free ${g.free}`;
      gdiv.innerHTML=h;
      const slots=isMass(g)?[g.slots[0]]:g.slots;
      for(const s of slots){
        const t=ptime(s.time); const full=s.free<=0?' class="full"':'';
        gdiv.innerHTML+=`<div class="gslot${full}"><span class="tag">${s.type}</span> ${s.day} ${s.time} · ${s.room||'?'} · ${s.teacher||'?'} · ${s.ch}/${s.cnt}</div>`;
      }
      if(isMass(g)){
        gdiv.innerHTML+=`<div class="warn">📚 mass lecture — pick your day: `+g.slots.map((s,i)=>{
          const d=s.day;
          const on=()=>{ selectedDays[g.gid]=d; render(); };
          return `<button class="btn dim" style="padding:2px 8px;font-size:11px" onclick="event.stopPropagation();selectedDays['${g.gid}']='${d}';render()">${d}</button>`;
        }).join(' ')+`</div>`;
      }
      div.appendChild(gdiv);
    }
    el.appendChild(div);
  }
  renderTimetable(conf);
}
function renderTimetable(conf){
  const days=['Даваа','Мягмар','Лхагва','Пүрэв','Баасан'];
  const grid={}; days.forEach(d=>grid[d]={});
  const all=[];
  for(const cid in picks){ const g=picks[cid]; if(!g) continue; for(const s of groupSlotsFor(g)) all.push({s,cid}); }
  for(const it of all){ const t=ptime(it.s.time); if(!t||!grid[it.s.day]) continue; grid[it.s.day][t[0]]=it; }
  const el=document.getElementById('timetable');
  let h=`<tr><th>Time</th>`+days.map(d=>`<th>${d}</th>`).join('')+`</tr>`;
  for(let hr=8; hr<20; hr++){
    h+=`<tr><th>${hr}:00</th>`;
    for(const d of days){
      let cell='';
      for(const t0 in grid[d]){ if(+t0<=hr*60 && hr*60< +t0+180){ const it=grid[d][t0]; cell=`<span class="cell">${it.cid} ${it.s.type.slice(0,2)}</span>`; } }
      h+=`<td>${cell}</td>`;
    }
    h+=`</tr>`;
  }
  el.innerHTML=h;
}
// ── auto recommend (search, same logic as python) ──
function autoPick(){
  if(!plData) return;
  const prefs=8;
  const options=plData.map(c=>{
    if(!c.groups.length) return [null];
    const sc=c.groups.map(g=>{let s=0; if(g.orgtype===prefs)s+=100; if(g.free>0)s+=20+Math.min(g.free,10); return [g,s];})
      .sort((a,b)=>b[1]-a[1]).slice(0,3).map(x=>x[0]);
    return sc;
  });
  const daysOf=g=> isMass(g)? new Set(g.slots.map(s=>s.day)) : null;
  const conflictWith=(g, slots)=>{
    if(isMass(g)){ let best=1e9; for(const s of g.slots){ let n=0; for(const cs of slots) if(ov(s,cs)) n++; best=Math.min(best,n);} return best; }
    let n=0; for(const s of g.slots) for(const cs of slots) if(ov(s,cs)) n++; return n;
  };
  let best=null, bestKey=null;
  const stack=[[[],[]]];
  while(stack.length){
    const [picks_,slots]=stack.pop(); const idx=picks_.length;
    if(idx===plData.length){
      let conf=0, score=0;
      picks_.forEach(g=>{ if(!g) return; conf+=conflictWith(g,slots); if(g.orgtype===prefs)score+=100; if(g.free>0)score+=20+Math.min(g.free,10); });
      const key=[conf,-score];
      if(!bestKey||key[0]<bestKey[0]||(key[0]===bestKey[0]&&key[1]<bestKey[1])){ bestKey=key; best=[...picks_]; }
      continue;
    }
    for(const g of options[idx]){
      if(!g){ stack.push([[...picks_,null],slots]); continue; }
      const used=isMass(g)?[g.slots[0]]:g.slots;
      stack.push([[...picks_,g],[...slots,...used]]);
    }
  }
  picks={}; selectedDays={};
  plData.forEach((c,i)=>{ const g=best[i]; if(g){ picks[c.courseid]=g; if(isMass(g)) selectedDays[g.gid]=g.slots[0].day; } });
  render();
}
function resetPicks(){ picks={}; selectedDays={}; render(); }
// ── data loading ──
async function loadPlanner(){
  try{
    const r=await fetch('/api/planner'); const d=await r.json();
    if(d.error){ document.getElementById('plannerCourses').textContent='⚠ '+d.error; return; }
    plData=d.courses; render();
  }catch(e){ document.getElementById('plannerCourses').textContent='⚠ '+e; }
}
async function load(){
  try{
    const r=await fetch('/api/status'); const d=await r.json();
    if(d.error){document.getElementById('sub').textContent='⚠ '+d.error; return;}
    document.getElementById('sub').textContent=`${d.student||''} · refreshed ${d.time} · age ${d.refresh_age||0}s · bot ${d.bot_running?'RUNNING':'idle'}`;
    const open = d.selection && (d.selection.open || d.selection.isstart);
    const b=document.getElementById('banner');
    b.className='banner '+(open?'open':'closed');
    b.textContent = open ? '🟢 SELECTION WINDOW IS OPEN — SELECT NOW!' : '🔴 Selection window closed';
    const tbl=document.getElementById('tbl');
    while(tbl.rows.length>1) tbl.deleteRow(1);
    (d.courses||[]).forEach(c=>{
      const tr=tbl.insertRow();
      tr.insertCell().innerHTML=`<b>${c.subjectid}</b><br><small style="color:#8a8f98">${(c.subjectm||'').slice(0,48)}</small>`;
      tr.insertCell().textContent=c.credit;
      tr.insertCell().textContent=c.charge;
      const ratio=Math.min(100,c.ratio*100);
      const col=c.ratio>=1?'#c53030':(c.ratio>=0.7?'#dd6b20':'#2f855a');
      tr.insertCell().innerHTML=`<div class="bar"><div style="width:${ratio}%;background:${col}"></div></div><small style="color:#8a8f98">${c.planned}/${c.capacity}</small>`;
      const badge=c.comp>=90?'hot':(c.comp>=60?'warm':'cool');
      tr.insertCell().innerHTML=`<span class="badge ${badge}">${c.comp}</span>`;
      tr.insertCell().textContent=c.waitcnt;
    });
    const lr=await fetch('/api/log'); const ld=await lr.json();
    document.getElementById('log').textContent=(ld.log||'').slice(-3000);
  }catch(e){document.getElementById('sub').textContent='⚠ '+e}
}
async function action(kind,opts){
  if(busy) return; busy=true; document.querySelectorAll('.btn').forEach(b=>b.disabled=true);
  try{
    const r=await fetch('/api/'+kind,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(opts)});
    const d=await r.json(); alert(d.error||('✅ '+(d.cmd||'started')));
  }catch(e){alert('⚠ '+e)} finally{busy=false; document.querySelectorAll('.btn').forEach(b=>b.disabled=false);}
}
load(); setInterval(load,15000);
</script></body></html>"""

# The approachable dashboard lives in its own file so copy, layout, and
# accessibility can evolve without touching the HTTP/API implementation.
PAGE = (ROOT / "dashboard.html").read_text(encoding="utf-8")


def main():
    ap = argparse.ArgumentParser(description="SISi Dashboard")
    ap.add_argument("--port", type=int, default=PORT)
    args = ap.parse_args()
    refresh()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"🎓 SISi Dashboard → http://127.0.0.1:{args.port}")
    print("   views: Status | Schedule")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    main()
