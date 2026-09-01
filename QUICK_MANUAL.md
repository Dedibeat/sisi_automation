# SISi+ QR Workflow — Brief Manual

## 1. Background loggers

| What | Start | Log | Stop |
|---|---|---|---|
| **Watcher** (polls course tuples + 40-teacher sentinel; auto-mints QR on oid) | `python3 -u qr_term_watch.py > /tmp/qr_watch.log 2>&1 &` | `tail -f /tmp/qr_watch.log` | `pkill -f qr_term_watch` |
| **Analyzer** (auto-decodes captured payloads) | `python3 -u qr_payload_analyzer.py --watch > /tmp/qr_analyzer.log 2>&1 &` | `tail -f /tmp/qr_analyzer.log` | `pkill -f qr_payload_analyzer` |

Check both: `ps aux | grep -E '[q]r_term_watch|[q]r_payload_analyzer'`

Note: `-u` (unbuffered) is required or logs look empty.

## 2. Files they produce

| File | When | Content |
|---|---|---|
| `qr_watch_hits.jsonl` | first hit | every orolt discovery (ts, subject, acid, groupid, raw entries) |
| `qr_payload_<subj>_<acid>_<oid>.json` | QR minted | `{"ttl":…, "data":"…"}` ← the payload |
| `/tmp/qr_watch.log` | always | heartbeat ~10min + 🎯 hits |
| `/tmp/qr_analyzer.log` | on payload | decode + forgeability verdict |

## 3. Manual QR commands

```bash
# courses a teacher has (any valid token + any teacher hash)
python3 sisi_qr.py --courses <priv_hash>

# mint QR for a lesson (needs valid oid, only when orolts exist)
python3 sisi_qr.py --qr <priv_hash> <acid> <groupid> <oid> [--out qr.png]

# event QR (needs eventRegisterId)
python3 sisi_qr.py --qr-event <priv_hash> <eventRegisterId>

# decode + score any captured payload
python3 qr_payload_analyzer.py --file qr_payload_*.json
python3 qr_payload_analyzer.py --raw '<data string>'
```

## 4. On a hit (automatic chain)

```
orolts appear → qr_watch_hits.jsonl → QR mint → qr_payload_*.json → analyzer verdict
```

Latency ≤30s after the server generates journal entries. Nothing to do manually — watch the logs.

## 5. If nothing ever hits

- Server hasn't generated 2026/1 orolts (batch job pending) — it's global, not your courses.
- Trigger that likely forces it: teacher opens Цахим журнал for the course once.
- Token refresh: just overwrite `auth_data.json`; the watcher reloads it automatically (no restart).
- Tor must be up: `ghost.activate('tor')` needs SOCKS5 on 127.0.0.1:9050.

## 6. OPSEC notes

- All target traffic via Tor (ghost mode). Read-only until an oid exists.
- `staff_hashes.json` (personnel PII) + `roster_harvest.jsonl` (student PII) — never commit.
- Don't mint/scan QR for courses you don't own; the chain is authorized-account only.
