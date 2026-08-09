#!/usr/bin/env bash
# SISi Bot — persistent runner with auto-restart
# Usage: ./run_bot.sh [--dry-run] [--every N]
set -e
cd "$(dirname "$0")"
ARGS="$*"
while true; do
    echo "── $(date) starting sisi_bot --monitor $ARGS ──"
    python3 sisi_bot.py --monitor $ARGS
    code=$?
    echo "── $(date) bot exited ($code); restarting in 10s ──"
    sleep 10
done
