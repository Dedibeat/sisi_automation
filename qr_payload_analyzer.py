#!/usr/bin/env python3
"""
qr_payload_analyzer.py — QR payload decoder + forgeability scorer
=================================================================
Takes a captured generateQRdata / sdp/generateQRdata response
({ttl, data} or {status, ttl, data}) and reverse-engineers the
opaque `data` string. Auto-detects encoding (JSON / base64 / JWT /
opaque token), decodes recursively, and scores how hard it is to
FORGE a valid payload without calling the mint endpoint.

Usage:
    python3 qr_payload_analyzer.py --raw  '<data string>'
    python3 qr_payload_analyzer.py --file qr_payload_*.json
    python3 qr_payload_analyzer.py --watch   # auto-analyze new captures
    python3 qr_payload_analyzer.py --self-test
"""
import argparse
import base64
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).parent

# ── decoding primitives ──────────────────────────────────────────

def try_b64(s):
    """Return decoded bytes if s is valid base64, else None."""
    if not s or len(s) % 4 not in (0, 2, 3) and not s.endswith("="):
        pass
    for pad in ("", "=", "=="):
        try:
            b = base64.urlsafe_b64decode(s + pad)
            if len(b) >= 4:  # require meaningful length
                return b
        except Exception:
            continue
    return None


def looks_like_json(s):
    s = s.strip()
    return s.startswith("{") or s.startswith("[")


def looks_like_jwt(s):
    parts = s.split(".")
    return len(parts) == 3 and all(p for p in parts)


def b64url_decode(seg):
    try:
        seg = seg + "=" * (-len(seg) % 4)
        return base64.urlsafe_b64decode(seg)
    except Exception:
        return None


# ── recursive analysis ───────────────────────────────────────────

def analyze_value(v, depth=0, path="data"):
    """Recursively classify a value; returns a list of field descriptors."""
    out = []
    ind = "  " * depth
    if isinstance(v, dict):
        for k, val in v.items():
            out.append(f"{ind}{path}.{k} = <{type(val).__name__}>")
            out += analyze_value(val, depth + 1, f"{path}.{k}")
    elif isinstance(v, list):
        out.append(f"{ind}{path}[] ({len(v)} items)")
        if v:
            out += analyze_value(v[0], depth + 1, f"{path}[0]")
    else:
        s = str(v)
        out.append(f"{ind}{path} = {s[:120]}")
    return out


def forgeability_score(data_str, decoded):
    """Score 0 (trivial) .. 100 (cryptographically bound)."""
    reasons = []
    score = 0
    s = data_str

    if looks_like_jwt(s):
        score += 60
        reasons.append("JWT format (needs secret for HMAC, or public key for RS)")
        hdr = b64url_decode(s.split(".")[0])
        payload = b64url_decode(s.split(".")[1])
        if hdr:
            hdrj = json.loads(hdr or b"{}")
            alg = hdrj.get("alg", "?")
            if alg.lower().startswith("hs"):
                score += 15
                reasons.append(f"HMAC alg={alg} (forgeable ONLY with the shared secret)")
            elif alg.lower().startswith(("rs", "es", "ps")):
                score -= 20
                reasons.append(f"asymmetric alg={alg} (forgeable only with private key)")
        if payload:
            reasons.append(f"JWT payload: {payload.decode('utf-8', 'replace')[:200]}")

    elif looks_like_json(s):
        try:
            obj = json.loads(s)
            keys = set(obj.keys()) if isinstance(obj, dict) else set()
            sig_keys = {k for k in keys if re.search(r'sig|sign|hmac|mac|token|secret|hash', k, re.I)}
            id_keys = {k for k in keys if re.search(r'oid|acid|group|date|lesson|schedule|entry', k, re.I)}
            if sig_keys:
                score += 40
                reasons.append(f"has signature-ish fields: {sorted(sig_keys)}")
            else:
                reasons.append(f"NO signature field — plaintext JSON {sorted(keys)}")
            if id_keys:
                reasons.append(f"carries ids: {sorted(id_keys)}")
                # if plaintext ids and no sig → trivially forgeable
                if not sig_keys:
                    score += 0
                    reasons.append("→ FORGEABLE: replace oid/acid/groupid/date at will")
        except Exception as e:
            reasons.append(f"invalid JSON: {e}")

    else:
        # opaque / hex / uuid / base64 blob — check hex+uuid BEFORE base64
        if re.fullmatch(r"[0-9a-fA-F]{32,}", s or ""):
            score += 10
            reasons.append(f"hex token (len={len(s)}) — likely server-issued nonce/id")
        elif re.fullmatch(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}", s or ""):
            score += 35
            reasons.append("UUID — unguessable unless sequential/leaked")
        else:
            b = try_b64(s)
            if b:
                score += 20
                reasons.append("base64 blob (opaque — entropy/length below)")
                inner = b.decode("utf-8", "replace")
                if looks_like_json(inner):
                    reasons.append("base64(JSON) — see decoded structure above")
                reasons.append(f"blob: {len(b)} bytes, hex={b[:24].hex()}")
            else:
                reasons.append(f"opaque string (len={len(s or '')}) — format unknown")

    # length / entropy heuristic for opaque
    if not looks_like_jwt(s) and not looks_like_json(s) and not try_b64(s):
        if len(s or "") < 16:
            score += 0
            reasons.append("short opaque value → likely small id/date, easy to guess")

    return max(0, min(100, score)), reasons


def analyze(data_str):
    """Full analysis of a raw payload string."""
    print("=" * 72)
    print(f"raw data ({len(data_str)} chars):")
    print(f"  {data_str[:200]}")
    print("-" * 72)

    # 1) direct JSON
    if looks_like_json(data_str):
        print("[+] direct JSON payload")
        try:
            obj = json.loads(data_str)
            for line in analyze_value(obj):
                print("  " + line)
        except Exception as e:
            print(f"  ! JSON parse error: {e}")
        score, reasons = forgeability_score(data_str, None)
        print_verdict(score, reasons)
        return

    # 2) JWT
    if looks_like_jwt(data_str):
        print("[+] JWT (3 segments)")
        hdr, pay, sig = data_str.split(".")
        h = b64url_decode(hdr)
        p = b64url_decode(pay)
        print(f"  header:  {h.decode() if h else '?'}")
        print(f"  payload: {p.decode() if p else '?'}")
        print(f"  signature: {sig[:20]}... ({len(sig)} chars)")
        score, reasons = forgeability_score(data_str, None)
        print_verdict(score, reasons)
        return

    # 3) hex token / UUID (must be checked BEFORE base64 — both are valid base64url chars)
    if re.fullmatch(r"[0-9a-fA-F]{32,}", data_str):
        print(f"[+] hex token (len={len(data_str)}) — likely server-issued nonce/id")
        score, reasons = forgeability_score(data_str, None)
        print_verdict(score, reasons)
        return
    if re.fullmatch(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}", data_str):
        print(f"[+] UUID — unguessable unless sequential/leaked")
        score, reasons = forgeability_score(data_str, None)
        print_verdict(score, reasons)
        return

    # 4) base64
    b = try_b64(data_str)
    if b:
        print(f"[+] base64 ({len(b)} bytes decoded)")
        inner = b.decode("utf-8", "replace")
        print(f"  decoded head: {inner[:200]}")
        if looks_like_json(inner) or looks_like_jwt(inner):
            print("  → recursing into decoded content:")
            analyze(inner)
            return
        else:
            print(f"  decoded is opaque/hex: {b[:32].hex()}")
        score, reasons = forgeability_score(data_str, None)
        print_verdict(score, reasons)
        return

    # 5) opaque
    print("[+] opaque token")
    score, reasons = forgeability_score(data_str, None)
    print_verdict(score, reasons)


def print_verdict(score, reasons):
    print("-" * 72)
    for r in reasons:
        print(f"  • {r}")
    verdict = ("TRIVIAL — forge at will", "EASY — predictable", "MODERATE — needs guessing/leak",
               "HARD — cryptographically bound")[
        (score > 0) + (score > 30) + (score > 60)]
    print(f"  FORGEABILITY SCORE: {score}/100 → {verdict}")
    print("=" * 72)


def analyze_file(path):
    try:
        obj = json.loads(Path(path).read_text())
    except Exception as e:
        print(f"[!] cannot read {path}: {e}")
        return
    ttl = obj.get("ttl")
    data = obj.get("data")
    print(f"capture: {Path(path).name}  (ttl={ttl}s, status={obj.get('status')})")
    if data is None:
        print("[!] no 'data' field — null payload (no active entry)")
        return
    analyze(data)


def watch_dir():
    seen = set(ROOT.glob("qr_payload_*.json"))
    seen = {p for p in seen}
    print(f"[watch] monitoring {ROOT} for qr_payload_*.json (already: {len(seen)})")
    while True:
        for p in sorted(ROOT.glob("qr_payload_*.json")):
            if p not in seen:
                seen.add(p)
                print(f"\n🆕 new capture: {p.name}")
                analyze_file(p)
        time.sleep(3)


def self_test():
    cases = [
        ('{"oid":12345,"acid":181946,"groupid":35635,"date":"2026-09-03"}',
         "plaintext JSON with ids (expect trivial)"),
        ('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJvaWQiOjEyMywiZXhwIjoxNzAwMDAwfQ.sig',
         "JWT HS256 (expect hard)"),
        (base64.urlsafe_b64encode(b'{"oid":42,"nonce":"abc"}').decode(), "base64(JSON) (expect decoded)"),
        ('a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6', "hex token (expect moderate/opaque)"),
        ('550e8400-e29b-41d4-a716-446655440000', "UUID (expect moderate)"),
    ]
    ok = 0
    for data, desc in cases:
        print(f"\n### self-test: {desc}")
        analyze(data)
        ok += 1
    print(f"\nself-test: {ok}/{len(cases)} cases analyzed")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", help="analyze a raw data string")
    ap.add_argument("--file", help="analyze a saved qr_payload_*.json capture")
    ap.add_argument("--watch", action="store_true", help="auto-analyze new captures")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        self_test()
    elif args.raw:
        analyze(args.raw)
    elif args.file:
        analyze_file(args.file)
    elif args.watch:
        watch_dir()
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
