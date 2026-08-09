#!/usr/bin/env python3
"""
SISi Dashboard — Live Web Dashboard
====================================
Local web dashboard showing live selection-window status, course
competition, and schedule capacity. One-click bot arming.

Endpoints:
  /            — the dashboard page
  /api/status  — live JSON (window, courses, competition)
  /api/select  — trigger selection now (POST, with dry=1 for dry-run)
  /api/log     — tail of bot.log

Usage:
    python3 dashboard.py            # serve on http://127.0.0.1:8666
    python3 dashboard.py --port 9000
"""

import argparse
import json
import subprocess
import sys
import threading
import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from sisi import Client
from sisiprep import Collector, competition_rank

ROOT = Path(__file__).parent
PORT = 8666

# ── shared state ─────────────────────────────────────────
_state = {
    "status": None,          # last /api/status payload
    "last_refresh": None,
    "bot_running": False,
    "lock": threading.Lock(),
}


def refresh():
    """Fetch live status (best effort)."""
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


# ── HTTP handler ─────────────────────────────────────────
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass  # quiet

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
        if self.path == "/" or self.path == "/index.html":
            self._html(PAGE)
        elif self.path == "/api/status":
            if not _state["status"] or not _state["last_refresh"] or \
               (datetime.datetime.now() - datetime.datetime.fromisoformat(_state["last_refresh"])).seconds > 20:
                threading.Thread(target=refresh, daemon=True).start()
            # give the refresh a moment if stale
            with _state["lock"]:
                st = dict(_state["status"] or {})
            if st.get("last_refresh"):
                st["refresh_age"] = (datetime.datetime.now() - datetime.datetime.fromisoformat(st["last_refresh"])).seconds
            st["bot_running"] = _state["bot_running"]
            self._json(st)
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
            cmd = [sys.executable, str(ROOT / "sisi_bot.py"), "--select"]
            if dry:
                cmd.append("--dry-run")
            if courses:
                cmd += ["--courses", courses]
            if _state["bot_running"]:
                self._json({"error": "bot already running"})
                return
            _state["bot_running"] = True
            def run():
                try:
                    subprocess.run(cmd, timeout=180)
                finally:
                    _state["bot_running"] = False
            threading.Thread(target=run, daemon=True).start()
            self._json({"ok": True, "cmd": " ".join(cmd)})
        elif self.path.startswith("/api/monitor"):
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}") if length else {}
            dry = body.get("dry", 1)
            cmd = [sys.executable, str(ROOT / "sisi_bot.py"), "--monitor", "--every", "15"]
            if dry:
                cmd.append("--dry-run")
            if _state["bot_running"]:
                self._json({"error": "bot already running"})
                return
            _state["bot_running"] = True
            def run():
                try:
                    subprocess.run(cmd, timeout=3600)
                finally:
                    _state["bot_running"] = False
            threading.Thread(target=run, daemon=True).start()
            self._json({"ok": True, "cmd": " ".join(cmd)})
        else:
            self._json({"error": "not found"}, 404)


PAGE = r"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>SISi Dashboard</title>
<style>
body{font-family:system-ui;background:#0f1117;color:#e6e6e6;margin:0;padding:20px}
h1{font-size:20px;margin:0 0 4px}
.sub{color:#8a8f98;font-size:12px;margin-bottom:18px}
.banner{border-radius:10px;padding:16px;font-size:20px;font-weight:700;text-align:center;margin-bottom:18px}
.open{background:#1b4332;color:#74d69b;border:1px solid #2d6a4f}
.closed{background:#3d1a1a;color:#ff8a8a;border:1px solid #7f1d1d}
table{width:100%;border-collapse:collapse;font-size:13px;background:#161a22;border-radius:10px;overflow:hidden}
th,td{padding:10px;text-align:left;border-bottom:1px solid #222838}
th{background:#1d2330;color:#9aa4b5;font-size:11px;text-transform:uppercase}
.bar{background:#222838;border-radius:4px;height:14px;width:100px;overflow:hidden}
.bar>div{height:14px}
.btn{background:#2b6cb0;color:#fff;border:none;border-radius:8px;padding:10px 18px;font-size:14px;cursor:pointer;margin:4px}
.btn.red{background:#c53030}
.btn.green{background:#2f855a}
.btn:disabled{opacity:.5;cursor:wait}
#log{background:#0a0c10;border:1px solid #222838;border-radius:8px;padding:10px;font-family:monospace;font-size:11px;white-space:pre-wrap;max-height:240px;overflow:auto;color:#9ae6b4}
.badge{padding:2px 8px;border-radius:10px;font-size:11px}
.hot{background:#c53030;color:#fff}.warm{background:#dd6b20;color:#fff}.cool{background:#2f855a;color:#fff}
</style></head><body>
<h1>🎓 SISi Dashboard</h1>
<div class="sub" id="sub">loading…</div>
<div class="banner closed" id="banner">…</div>
<div>
<button class="btn green" onclick="action('select',{dry:0})">⚡ SELECT NOW (real)</button>
<button class="btn" onclick="action('select',{dry:1})">🔍 SELECT (dry-run)</button>
<button class="btn red" onclick="action('monitor',{dry:0})">👁 ARM MONITOR (auto-select on open)</button>
<button class="btn" onclick="action('monitor',{dry:1})">👁 MONITOR (dry)</button>
<button class="btn" onclick="fetch('/api/refresh').then(()=>load())">🔄 Refresh</button>
</div>
<table id="tbl"><tr><th>Course</th><th>Cr</th><th>₮</th><th>Demand</th><th>Competition</th><th>Waitlist</th></tr></table>
<h2 style="margin-top:20px">Bot log</h2>
<div id="log">…</div>
<script>
let busy=false;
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


def main():
    ap = argparse.ArgumentParser(description="SISi Dashboard")
    ap.add_argument("--port", type=int, default=PORT)
    args = ap.parse_args()
    refresh()
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"🎓 SISi Dashboard → http://127.0.0.1:{args.port}")
    print("   (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")


if __name__ == "__main__":
    main()
