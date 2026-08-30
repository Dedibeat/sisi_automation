#!/usr/bin/env python3
"""
QR Payload Analyzer — offline CTF lab solver.

Analyzes opaque QR payload strings returned by generateQRdata() to:
  1. Identify the serialization format (JWT, base64-JSON, raw JSON, hex, URL-encoded, kv-pairs)
  2. Extract candidate fields (entry_id, group_id, acid, ttl, nonce, signature, etc.)
  3. Print a decision tree reasoning about which fields the server likely validates

No network calls. Pure offline analysis.
"""

import base64
import hashlib
import hmac
import json
import re
import sys
import time
import urllib.parse
from typing import Any, Optional
from dataclasses import dataclass, field


# ---------------------------------------------------------------------------
# Serialization detectors
# ---------------------------------------------------------------------------

def try_jwt(raw: str) -> Optional[dict]:
    """Attempt to parse as a JWT (header.payload.signature)."""
    parts = raw.strip().split(".")
    if len(parts) != 3:
        return None

    def b64url_decode(s: str) -> Optional[bytes]:
        try:
            pad = len(s) % 4
            if pad:
                s += "=" * (4 - pad)
            return base64.urlsafe_b64decode(s)
        except Exception:
            return None

    header_bytes = b64url_decode(parts[0])
    payload_bytes = b64url_decode(parts[1])
    if header_bytes is None or payload_bytes is None:
        return None

    try:
        header = json.loads(header_bytes)
        payload = json.loads(payload_bytes)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None

    if not isinstance(header, dict) or "alg" not in header:
        return None

    result = {
        "format": "JWT",
        "header": header,
        "payload": payload,
        "signature_b64": parts[2],
        "signing_input": f"{parts[0]}.{parts[1]}",
    }

    # Attempt HS256 verification with common/guessed secrets
    if header.get("alg", "").upper() == "HS256":
        result["hs256_verification"] = _verify_hs256(
            result["signing_input"], parts[2], payload
        )

    return result


def _verify_hs256(signing_input: str, sig_b64: str, payload: dict) -> dict:
    """Try to verify HS256 signature with guessed secrets derived from payload."""
    # Candidate secrets: common weak ones + fields from the payload itself
    candidates = [
        "secret", "password", "key", "jwt_secret", "changeme",
        "admin", "test", "qr", "attendance", "supersecret",
        "your-256-bit-secret", "s3cr3t", "1234567890",
    ]
    # Also try string/number field values as secrets
    for v in payload.values():
        if isinstance(v, (str, int)) and len(str(v)) > 2:
            candidates.append(str(v))

    sig_bytes = _b64url_decode_raw(sig_b64)
    if sig_bytes is None:
        return {"verified": False, "reason": "signature not valid base64url"}

    for secret in candidates:
        expected = hmac.new(
            secret.encode(), signing_input.encode(), hashlib.sha256
        ).digest()
        if hmac.compare_digest(expected, sig_bytes):
            return {"verified": True, "secret": secret}

    return {
        "verified": False,
        "reason": f"no match among {len(candidates)} candidate secrets",
        "candidates_tried": len(candidates),
    }


def _b64url_decode_raw(s: str) -> Optional[bytes]:
    try:
        pad = len(s) % 4
        if pad:
            s += "=" * (4 - pad)
        return base64.urlsafe_b64decode(s)
    except Exception:
        return None


def try_base64_json(raw: str) -> Optional[dict]:
    """Attempt base64 (standard or urlsafe) decode → JSON."""
    for decoder in [base64.b64decode, base64.urlsafe_b64decode]:
        for padding in ["", "=", "==", "==="]:
            try:
                decoded = decoder(raw + padding)
                text = decoded.decode("utf-8")
                obj = json.loads(text)
                if isinstance(obj, dict):
                    return {"format": "base64_json", "payload": obj, "encoding": decoder.__name__}
            except Exception:
                continue
    return None


def try_raw_json(raw: str) -> Optional[dict]:
    """Attempt direct JSON parse."""
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return {"format": "raw_json", "payload": obj}
    except json.JSONDecodeError:
        pass
    return None


def try_hex(raw: str) -> Optional[dict]:
    """Attempt hex decode → JSON or structured data."""
    cleaned = raw.strip().replace(" ", "").replace(":", "")
    if not re.fullmatch(r"[0-9a-fA-F]+", cleaned) or len(cleaned) < 8:
        return None
    try:
        decoded = bytes.fromhex(cleaned).decode("utf-8")
        obj = json.loads(decoded)
        if isinstance(obj, dict):
            return {"format": "hex_json", "payload": obj}
    except Exception:
        pass
    # Maybe it's a hex-encoded hash or timestamp
    return {
        "format": "hex_raw",
        "payload": {"hex_data": cleaned, "length_bytes": len(cleaned) // 2},
        "note": "hex but not JSON — could be a hash, timestamp, or binary token",
    }


def try_urlencoded(raw: str) -> Optional[dict]:
    """Attempt URL-encoded key=value&key=value."""
    if "=" not in raw:
        return None
    try:
        parsed = urllib.parse.parse_qs(raw, keep_blank_values=True)
        if parsed and any("=" in raw for _ in [1]):
            flat = {k: v[0] if len(v) == 1 else v for k, v in parsed.items()}
            if len(flat) >= 2:
                return {"format": "urlencoded", "payload": flat}
    except Exception:
        pass
    return None


def try_kv_pairs(raw: str) -> Optional[dict]:
    """Attempt colon/comma or pipe-separated key:value,key:value."""
    for kv_sep, pair_sep in [(":", ","), ("=", ","), ("=", "&"), (":", "|"), ("=", ";")]:
        if kv_sep not in raw:
            continue
        try:
            pairs = raw.split(pair_sep)
            result = {}
            for p in pairs:
                p = p.strip()
                if kv_sep in p:
                    k, v = p.split(kv_sep, 1)
                    result[k.strip()] = v.strip()
            if len(result) >= 2:
                return {"format": f"kv_{kv_sep}{pair_sep}", "payload": result}
        except Exception:
            continue
    return None


# ---------------------------------------------------------------------------
# Field extraction
# ---------------------------------------------------------------------------

FIELD_PATTERNS = {
    "entry_id":       re.compile(r"(entry|lesson|class|session)[_\-]?id", re.I),
    "group_id":       re.compile(r"group[_\-]?id", re.I),
    "acid":           re.compile(r"\bacid\b", re.I),
    "oid":            re.compile(r"\boid\b", re.I),
    "ttl":            re.compile(r"\bttl\b|expir|expiry|expires?[_\-]?at|valid[_\-]?until", re.I),
    "timestamp":      re.compile(r"timestamp|issued[_\-]?at|\biat\b|created|gen[_\-]?time", re.I),
    "nonce":          re.compile(r"nonce|salt|random|jti", re.I),
    "signature":      re.compile(r"signature|sig\b|\bs\b|hmac|mac\b|hash\b|token", re.I),
    "user_id":        re.compile(r"user[_\-]?id|student[_\-]?id|uid\b|roll", re.I),
    "lat":            re.compile(r"\blat(itude)?\b", re.I),
    "lng":            re.compile(r"\b(lng|lon|long)(itude)?\b", re.I),
    "date":           re.compile(r"\bdate\b|\bday\b|\bdt\b", re.I),
    "secret_or_key":  re.compile(r"secret|key\b|pass", re.I),
}


@dataclass
class FieldAnalysis:
    name: str
    value: Any
    confidence: str  # "high", "medium", "low"
    reasoning: str


def extract_fields(payload: dict) -> list:
    """Map payload keys to known field categories."""
    found = []
    for key, value in payload.items():
        for field_name, pattern in FIELD_PATTERNS.items():
            if pattern.search(key):
                confidence = "high" if pattern.search(key) and len(key) <= 30 else "medium"
                reasoning = f"key '{key}' matches pattern for {field_name}"
                found.append(FieldAnalysis(field_name, value, confidence, reasoning))
                break
        else:
            # Unmatched key — still report it
            found.append(FieldAnalysis(
                "unknown", value, "low",
                f"key '{key}' does not match known field patterns"
            ))
    return found


# ---------------------------------------------------------------------------
# Decision tree: what does the server likely validate?
# ---------------------------------------------------------------------------

def build_decision_tree(fields: list, format_info: dict, raw: str) -> list:
    """Produce a list of (question, answer, reasoning) nodes."""
    tree = []
    field_map = {f.name: f for f in fields}

    # --- Branch 1: Signature validation ---
    if format_info.get("format") == "JWT":
        jwt_verif = format_info.get("hs256_verification", {})
        if jwt_verif.get("verified"):
            tree.append((
                "Does server validate signature?",
                "YES — and we cracked it",
                f"HS256 verified with secret '{jwt_verif['secret']}'. "
                "We can forge arbitrary payloads. Server almost certainly validates sig."
            ))
        else:
            has_sig = "signature" in field_map or format_info.get("signature_b64")
            tree.append((
                "Does server validate signature?",
                "LIKELY YES" if has_sig else "UNKNOWN",
                (
                    f"JWT has a signature segment ({len(format_info.get('signature_b64', ''))} chars). "
                    "Could not crack with common secrets, but server likely validates it. "
                    "Try: alg=none attack, key confusion (RS256→HS256), or weak secret brute."
                    if has_sig else
                    "No obvious signature field found. Server may not validate integrity."
                )
            ))
    elif "signature" in field_map:
        tree.append((
            "Does server validate signature?",
            "LIKELY YES",
            f"Found field matching 'signature' pattern: {field_map['signature'].value!r}. "
            "Server probably recomputes and compares. Look for weak HMAC or truncated hash."
        ))
    else:
        tree.append((
            "Does server validate signature?",
            "POSSIBLY NOT",
            "No signature-like field detected in decoded payload. "
            "If server trusts payload content blindly, we can tamper entry_id/group_id/acid. "
            "Test: modify a field and replay to register endpoint."
        ))

    # --- Branch 2: TTL / expiry window ---
    if "ttl" in field_map:
        ttl_val = field_map["ttl"].value
        try:
            ttl_num = int(ttl_val)
            tree.append((
                "Does server validate TTL window?",
                "YES — TTL present",
                f"ttl={ttl_num}s ({ttl_num//60}m {ttl_num%60}s). "
                + (
                    "Short TTL (<300s) suggests strict time validation. "
                    "Replay within window or test if server actually checks."
                    if ttl_num < 300 else
                    "Long TTL (>300s) gives wide replay window. "
                    "Server may not actually enforce it — test with expired token."
                )
            ))
        except (ValueError, TypeError):
            tree.append((
                "Does server validate TTL window?",
                "PROBABLY",
                f"ttl field present but non-numeric: {ttl_val!r}. "
                "Could be a datetime string — parse and compare."
            ))
    elif "timestamp" in field_map:
        tree.append((
            "Does server validate TTL window?",
            "LIKELY — via timestamp",
            f"Found timestamp field: {field_map['timestamp'].value!r}. "
            "Server likely computes now - issued_at and compares against a threshold. "
            "Try shifting timestamp forward/backward."
        ))
    else:
        tree.append((
            "Does server validate TTL window?",
            "UNCLEAR",
            "No ttl or timestamp field found. Server may use server-side session state "
            "keyed by nonce/entry_id, or may not check time at all."
        ))

    # --- Branch 3: Time window (date field) ---
    if "date" in field_map:
        tree.append((
            "Does server validate date matches today?",
            "LIKELY YES",
            f"Found date field: {field_map['date'].value!r}. "
            "Server probably compares against current date. "
            "Test: replay yesterday's QR or modify date field."
        ))
    else:
        tree.append((
            "Does server validate date matches today?",
            "MAYBE — via TTL or server-side",
            "No explicit date field. Time validation may be implicit via TTL "
            "or server-side session expiry."
        ))

    # --- Branch 4: Coordinate bounds ---
    has_lat = "lat" in field_map
    has_lng = "lng" in field_map
    if has_lat or has_lng:
        tree.append((
            "Does server validate coordinate bounds?",
            "LIKELY YES",
            f"Found coordinate fields (lat={field_map.get('lat', FieldAnalysis('lat','?','?','')).value!r}, "
            f"lng={field_map.get('lng', FieldAnalysis('lng','?','?','')).value!r}). "
            "Server may check: (a) lat/lng within campus geofence, "
            "(b) distance from expected classroom, or (c) just presence. "
            "Test: submit coordinates far from campus."
        ))
    else:
        tree.append((
            "Does server validate coordinate bounds?",
            "PROBABLY NOT IN PAYLOAD",
            "No lat/lng in QR payload. Coordinates are submitted separately by the client "
            "to the register endpoint. Server may validate them against the QR's embedded "
            "location (if any) or against a known geofence. "
            "Test: submit arbitrary coordinates with valid QR."
        ))

    # --- Branch 5: Nonce / replay protection ---
    if "nonce" in field_map:
        tree.append((
            "Does server validate nonce (replay protection)?",
            "LIKELY YES",
            f"Found nonce field: {field_map['nonce'].value!r}. "
            "Server may track used nonces. Test: replay same QR twice — "
            "if both succeed, nonce isn't checked."
        ))
    else:
        tree.append((
            "Does server validate nonce (replay protection)?",
            "POSSIBLY NOT",
            "No nonce field detected. If signature covers a timestamp, replay is bounded "
            "by TTL. Otherwise, unlimited replay may be possible."
        ))

    # --- Branch 6: Group/entry binding ---
    if "group_id" in field_map or "entry_id" in field_map:
        ids = []
        if "group_id" in field_map:
            ids.append(f"group_id={field_map['group_id'].value!r}")
        if "entry_id" in field_map:
            ids.append(f"entry_id={field_map['entry_id'].value!r}")
        tree.append((
            "Does server validate group/entry binding?",
            "LIKELY YES",
            f"Found {' and '.join(ids)}. Server probably checks that the QR belongs to "
            "an active session. Test: use entry_id from a different group or a past session."
        ))

    # --- Branch 7: acid / oid ---
    if "acid" in field_map or "oid" in field_map:
        parts = []
        if "acid" in field_map:
            parts.append(f"acid={field_map['acid'].value!r}")
        if "oid" in field_map:
            parts.append(f"oid={field_map['oid'].value!r}")
        tree.append((
            "Does server validate acid/oid?",
            "LIKELY — as lookup keys",
            f"Found {' and '.join(parts)}. These look like internal identifiers "
            "(acid = attendance/class ID?, oid = object/org ID?). "
            "Server probably uses them to look up the session. "
            "Test: swap acid between two concurrent sessions."
        ))

    return tree


# ---------------------------------------------------------------------------
# Main analyzer
# ---------------------------------------------------------------------------

def analyze_payload(raw: str, verbose: bool = True) -> dict:
    """Main entry point: detect format, extract fields, build decision tree."""
    raw = raw.strip()

    # Try detectors in order of specificity
    detectors = [try_jwt, try_base64_json, try_raw_json, try_hex, try_urlencoded, try_kv_pairs]
    format_info = None
    for detector in detectors:
        format_info = detector(raw)
        if format_info:
            break

    if format_info is None:
        return {
            "status": "UNRECOGNIZED",
            "raw_length": len(raw),
            "raw_preview": raw[:100],
            "note": "Could not decode as any known format. "
                    "May be encrypted, custom binary, or multi-layer encoded. "
                    "Try: double base64, XOR with single byte, or AES-ECB with known key."
        }

    # Extract fields
    payload = format_info.get("payload", {})
    fields = extract_fields(payload)

    # Build decision tree
    tree = build_decision_tree(fields, format_info, raw)

    result = {
        "status": "DECODED",
        "format": format_info.get("format"),
        "payload": payload,
        "fields": fields,
        "decision_tree": tree,
    }

    if verbose:
        _print_report(raw, result, format_info)

    return result


def _print_report(raw: str, result: dict, format_info: dict):
    """Pretty-print the analysis report."""
    print("=" * 72)
    print("QR PAYLOAD ANALYSIS REPORT")
    print("=" * 72)
    print(f"\nRaw payload ({len(raw)} chars):")
    print(f"  {raw[:120]}{'...' if len(raw) > 120 else ''}")

    print(f"\n{'─' * 72}")
    print(f"FORMAT: {result['format']}")
    print(f"{'─' * 72}")

    if format_info.get("format") == "JWT":
        print(f"  Header:  {json.dumps(format_info['header'], indent=2)}")
        print(f"  Payload: {json.dumps(format_info['payload'], indent=2)}")
        if "hs256_verification" in format_info:
            v = format_info["hs256_verification"]
            status = "✓ VERIFIED" if v.get("verified") else "✗ NOT VERIFIED"
            print(f"  HS256 Signature: {status}")
            if v.get("verified"):
                print(f"    Cracked secret: {v['secret']!r}")
            else:
                print(f"    Reason: {v.get('reason', 'unknown')}")
    else:
        print(f"  Decoded payload: {json.dumps(format_info.get('payload', {}), indent=2, default=str)}")
        if format_info.get("note"):
            print(f"  Note: {format_info['note']}")

    print(f"\n{'─' * 72}")
    print("EXTRACTED FIELDS")
    print(f"{'─' * 72}")
    for f in result["fields"]:
        print(f"  [{f.confidence.upper():6s}] {f.name:15s} = {str(f.value)[:60]:60s}")
        print(f"           ↳ {f.reasoning}")

    print(f"\n{'─' * 72}")
    print("DECISION TREE — SERVER VALIDATION ANALYSIS")
    print(f"{'─' * 72}")
    for i, (question, answer, reasoning) in enumerate(result["decision_tree"], 1):
        print(f"\n  [{i}] Q: {question}")
        print(f"      A: {answer}")
        print(f"      R: {reasoning}")

    print(f"\n{'─' * 72}")
    print("RECOMMENDED NEXT STEPS")
    print(f"{'─' * 72}")
    _print_recommendations(result)

    print("\n" + "=" * 72)


def _print_recommendations(result: dict):
    """Print actionable next steps based on analysis."""
    recs = []
    fmt = result.get("format", "")
    field_names = {f.name for f in result.get("fields", [])}

    if fmt == "JWT":
        recs.append("• If HS256 cracked: forge payload with modified entry_id/acid/ttl")
        recs.append("• If not cracked: try alg=none, or RS256→HS256 key confusion")
        recs.append("• Try empty signature or stripped signature")
    elif "signature" in field_names:
        recs.append("• Identify hash algorithm (MD5? SHA1? SHA256? truncated?)")
        recs.append("• Try common HMAC key sources: acid, group_id, hardcoded string")
        recs.append("• Test if signature covers all fields or only some")
    else:
        recs.append("• No signature detected — try direct field tampering")
        recs.append("• Modify entry_id/acid/group_id and replay to register endpoint")

    if "ttl" in field_names or "timestamp" in field_names:
        recs.append("• Test TTL enforcement: replay after expiry window")
        recs.append("• Try shifting timestamp ±1 hour")

    if "nonce" in field_names:
        recs.append("• Test replay: submit same QR twice to register endpoint")

    recs.append("• Test coordinate validation: submit lat/lng far from expected location")
    recs.append("• Test group binding: use QR from one group while registered in another")

    for r in recs:
        print(f"  {r}")


# ---------------------------------------------------------------------------
# Demo / test
# ---------------------------------------------------------------------------

def generate_sample_payloads():
    """Generate example payloads simulating what the lab service might return."""
    import time as _time

    now = int(_time.time())
    samples = {}

    # Sample 1: JWT with HS256
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "entry_id": 4821,
        "acid": 103,
        "groupid": 7,
        "oid": 55,
        "iat": now,
        "ttl": 120,
        "nonce": "a1b2c3d4e5f6",
    }
    secret = "attendance_secret_2024"
    h_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
    p_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    sig = hmac.new(secret.encode(), f"{h_b64}.{p_b64}".encode(), hashlib.sha256).digest()
    s_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode()
    samples["jwt_hs256"] = f"{h_b64}.{p_b64}.{s_b64}"

    # Sample 2: Base64-encoded JSON
    obj2 = {
        "entryId": "ENT-2024-4821",
        "groupId": 7,
        "acid": 103,
        "expiry": now + 300,
        "sig": hashlib.md5(f"ENT-2024-4821|7|103|{now+300}".encode()).hexdigest(),
    }
    samples["base64_json"] = base64.b64encode(json.dumps(obj2).encode()).decode()

    # Sample 3: URL-encoded
    samples["urlencoded"] = urllib.parse.urlencode({
        "entry_id": "4821",
        "acid": "103",
        "groupid": "7",
        "ts": str(now),
        "mac": hashlib.sha1(f"4821|103|7|{now}".encode()).hexdigest()[:16],
    })

    # Sample 4: Colon/comma kv
    samples["kv_pairs"] = f"entry:4821,acid:103,group:7,ttl:180,nonce:x9y8z7"

    # Sample 5: Raw JSON
    samples["raw_json"] = json.dumps({
        "eid": 4821,
        "gid": 7,
        "acid": 103,
        "exp": now + 120,
        "n": "q8w7e6r5",
    })

    return samples


def main():
    """Demo: analyze sample payloads."""
    print("\n" + "█" * 72)
    print("  QR PAYLOAD ANALYZER — CTF LAB SOLVER")
    print("  Offline analysis of generateQRdata() output")
    print("█" * 72)

    samples = generate_sample_payloads()

    for name, payload in samples.items():
        print(f"\n\n{'▓' * 72}")
        print(f"  SAMPLE: {name}")
        print(f"{'▓' * 72}")
        result = analyze_payload(payload, verbose=True)

    print("\n\nDone. Feed actual lab payloads via: analyze_payload('<raw_string>')")


if __name__ == "__main__":
    main()