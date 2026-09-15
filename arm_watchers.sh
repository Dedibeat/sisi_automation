#!/usr/bin/env bash
# arm_watchers.sh — (re)arm the SISi+ oid-hunt watch grid.
# Idempotent: kills existing instances, checks token freshness, starts all three
# detached with setsid so they survive shell teardown. Run after any reboot or
# whenever you want to confirm the watch is up.
#
# Usage:  ./arm_watchers.sh [--logs DIR]
set -u
cd "$(dirname "$0")"
LOGDIR="/tmp"
if [ "${1:-}" = "--logs" ] && [ -n "${2:-}" ]; then LOGDIR="$2"; fi
mkdir -p "$LOGDIR"

PY=python3
TOKEN_MIN=30   # warn if the token expires in less than this

echo "── SISi+ watch grid ──"

# 1. token freshness
$PY - <<'EOF' || echo "  ⚠️  token missing/expired → run: python3 refresh_auth.py"
import json, time, sys
try:
    a = json.load(open('auth_data.json'))
    left = (a.get('expires_epoch', 0) - time.time()) / 60
    print(f"  token: {left:.0f} min remaining")
    sys.exit(0 if left > 30 else 1)
except Exception as e:
    print(f"  token: unreadable ({e})")
    sys.exit(1)
EOF

# 2. stop old instances (bracket trick: don't match this shell)
pkill -f '[g]roup_oid_scanner' 2>/dev/null
pkill -f '[q]r_term_watch'     2>/dev/null
pkill -f '[q]r_payload_analyzer' 2>/dev/null
pkill -f '[o]id_lesson_probe'  2>/dev/null
sleep 1

# 3. start detached
setsid nohup $PY -u group_oid_scanner.py    > "$LOGDIR/oid_scanner.log"  2>&1 < /dev/null &
setsid nohup $PY -u qr_term_watch.py        > "$LOGDIR/qr_watch.log"     2>&1 < /dev/null &
setsid nohup $PY -u qr_payload_analyzer.py --watch > "$LOGDIR/qr_analyzer.log" 2>&1 < /dev/null &
setsid nohup $PY -u oid_lesson_probe.py     > "$LOGDIR/oid_lesson_probe.log" 2>&1 < /dev/null &
sleep 8

# 4. verify
for pat in group_oid_scanner qr_term_watch qr_payload_analyzer oid_lesson_probe; do
    n=$(pgrep -fc "$pat" 2>/dev/null || echo 0)
    if [ "$n" -gt 0 ]; then echo "  ✅ $pat ($n proc)"; else echo "  ❌ $pat NOT running"; fi
done
echo "  logs: $LOGDIR/{oid_scanner,qr_watch,qr_analyzer,oid_lesson_probe}.log"
echo "  coverage: group_oid_scanner polls all grouped (acid,gid) pairs in grouped_pairs.json;"
echo "            oid_lesson_probe times the user's own lesson windows for a mint"
