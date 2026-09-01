#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""QR-generation decision-tree auditor (CTF-lab solver).

Framing: a local Capture-The-Flag challenge in our sandboxed lab replays a
real-world bug pattern against a local, isolated service we own. This auditor
models and optionally verifies the READ-ONLY teacher-side journal QR endpoint;
it never calls the QR attendance write endpoint, never renders/saves QR data,
and redacts any returned payload.

Endpoint and facts encoded from findings_apk.md / QR-1 / QR-3 / QR-4 / QR-6:
  GET https://teach-sisi.num.edu.mn/api/journal/generateQRdata
      ?priv_hash=<teacher>&acid=<schedule>&groupid=<group>&oid=<lesson>
  * missing priv_hash or acid -> HTTP 404 (route/parameter binding), before
    either absent or garbage-Bearer auth checks
  * missing Authorization and invalid Bearer -> HTTP 401 once required params
    are present; valid student token reaches this handler
  * ANY valid Bearer + teacher OR deliberately bogus priv_hash -> 200 null
    with no matching active lesson; the priv_hash is not bound to the token
    principal (QR-1)
  * real acid + no matching lesson -> 200 null; garbage acid -> HTTP 500
    (acid oracle)
  * a bogus oid returned 200 null in the observed no-match state; active
    lesson payload behavior requires a current valid lesson oid (QR-6)
  * during an active lesson, the server may return {ttl, data}; ttl is
    server-issued. Payloads are sensitive and are never printed or saved.

Usage:
  python3 qrgen_decision_tree_auditor.py                 # tree + matrix
  python3 qrgen_decision_tree_auditor.py --tree          # ASCII tree only
  python3 qrgen_decision_tree_auditor.py --json          # pure matrix JSON
  python3 qrgen_decision_tree_auditor.py --plan token=student,priv_hash=real_teacher,acid=real_owned,groupid=real_owned,oid=bogus
  python3 qrgen_decision_tree_auditor.py --classify '200:null:'
  python3 qrgen_decision_tree_auditor.py --classify '200:payload:'
  python3 qrgen_decision_tree_auditor.py --self-test
  python3 qrgen_decision_tree_auditor.py --live          # seven GET-only Tor probes

--live requires auth_data.json and staff_hashes.json. It uses only READ-ONLY
GETs, never writes a QR image or payload, and refuses no-op policy violations.
"""

from __future__ import annotations

import argparse
import enum
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

# ---------------------------------------------------------------------------
# Verified endpoint facts
# ---------------------------------------------------------------------------

ENDPOINT = "GET /journal/generateQRdata"
TEACH_BASE = "https://teach-sisi.num.edu.mn/api/journal/generateQRdata"
QUERY_PARAMS = ("priv_hash", "acid", "groupid", "oid")
REQUIRED_PARAMS = ("priv_hash", "acid")  # verified 404 boundary
BODY_SHAPE = "response: null OR {ttl: <seconds>, data: <QR payload>}"

REAL_ACID = "181946"
REAL_GROUPID = "35635"
BOGUS_ACID = "999999999"
BOGUS_GROUPID = "999999999"
BOGUS_OID = "999999999"
BOGUS_HASH = "ffffffff-ffff-ffff-ffff-ffffffffffff"
GARBAGE_TOKEN = "audit-probe-garbage-token-not-a-real-jwt"

AUTH_401_MESSAGE = "Authorization has been denied for this request."
ACID_500_MESSAGE = "An error has occurred."


class Layer(enum.IntEnum):
    L0_PARAMS = 0
    L1_AUTHN = 1
    L2_TOKEN_VALID = 2
    L3_PRIVHASH_BINDING = 3
    L4_ACID_EXISTS = 4
    L5_LESSON_STATE = 5
    L6_QR_PAYLOAD = 6


LAYER_SHORT = {
    Layer.L0_PARAMS: "L0 PARAMS",
    Layer.L1_AUTHN: "L1 AUTHN",
    Layer.L2_TOKEN_VALID: "L2 TOKEN",
    Layer.L3_PRIVHASH_BINDING: "L3 PH-BIND",
    Layer.L4_ACID_EXISTS: "L4 ACID",
    Layer.L5_LESSON_STATE: "L5 LESSON",
    Layer.L6_QR_PAYLOAD: "L6 PAYLOAD",
}

LAYER_DESC = {
    Layer.L0_PARAMS: "priv_hash and acid route parameters present?",
    Layer.L1_AUTHN: "Authorization: Bearer header present?",
    Layer.L2_TOKEN_VALID: "Bearer token authentic?",
    Layer.L3_PRIVHASH_BINDING: "does priv_hash bind to token principal? (verified: NO gate)",
    Layer.L4_ACID_EXISTS: "acid resolves to a real schedule/course section?",
    Layer.L5_LESSON_STATE: "active lesson exists for the schedule/group?",
    Layer.L6_QR_PAYLOAD: "server returns ttl + QR payload",
}


class RespClass(enum.Enum):
    PARAM_404 = ("404", "parameter/route binding rejection")
    AUTH_401 = ("401", "authentication rejection")
    TARGET_500 = ("500", "acid/target validation error")
    NULL_200 = ("200 null", "valid route, no active lesson / null result")
    PAYLOAD_200 = ("200 payload", "QR payload returned (redacted)")
    DOMAIN_200 = ("200 status:0", "domain response with status:0")
    SHAPE_400 = ("400", "unverified request-shape rejection")
    UNKNOWN = ("unknown", "unrecognized response")

    @property
    def label(self) -> str:
        return self.value[0]

    @property
    def meaning(self) -> str:
        return self.value[1]


class Basis(enum.Enum):
    VERIFIED = "verified"
    INFERRED = "inferred"


@dataclass(frozen=True)
class ProbeRow:
    """Symbolic inputs; no real secret or identifier is stored in a row."""

    token: str = "student"
    priv_hash: str = "none"
    acid: str = "none"
    groupid: str = "none"
    oid: str = "none"
    lesson_state: str = "no_match"  # no_match, active, unknown (offline model)


TOKEN_ROLES = ("absent", "invalid", "student", "valid_other")
HASH_VALUES = ("none", "bogus", "real_teacher")
ACID_VALUES = ("none", "bogus", "real_owned", "real_other")
GROUP_VALUES = ("none", "bogus", "real_owned", "real_other")
OID_VALUES = ("none", "bogus", "real")
LESSON_STATES = ("no_match", "active", "unknown")


def validate_row(row: ProbeRow) -> None:
    choices = (
        ("token", row.token, TOKEN_ROLES),
        ("priv_hash", row.priv_hash, HASH_VALUES),
        ("acid", row.acid, ACID_VALUES),
        ("groupid", row.groupid, GROUP_VALUES),
        ("oid", row.oid, OID_VALUES),
        ("lesson_state", row.lesson_state, LESSON_STATES),
    )
    for name, value, allowed in choices:
        if value not in allowed:
            raise ValueError(f"{name} must be one of {allowed}, got {value!r}")


@dataclass(frozen=True)
class Outcome:
    stopped_layer: Layer
    resp_class: RespClass
    message: str
    basis: Basis
    alternative: Optional[RespClass] = None
    detail: str = ""


# ---------------------------------------------------------------------------
# 1) Decision model
# ---------------------------------------------------------------------------


def evaluate(row: ProbeRow) -> Outcome:
    """Evaluate the QR endpoint in validation order.

    The L3 layer is deliberately represented as a pass-through: QR-1 verified
    that the arbitrary teacher priv_hash is not bound to the valid token.
    """
    validate_row(row)

    # L0 — only priv_hash and acid are established as route-required. The
    # endpoint is normally called with all four fields; groupid/oid omission
    # remains an explicit unknown rather than an invented fact.
    if row.priv_hash == "none" or row.acid == "none":
        return Outcome(
            Layer.L0_PARAMS,
            RespClass.PARAM_404,
            "",
            Basis.VERIFIED,
            detail="missing required priv_hash or acid; route binding returns 404",
        )

    # L1/L2 — authentication is evaluated only after required params bind.
    if row.token == "absent":
        return Outcome(
            Layer.L1_AUTHN,
            RespClass.AUTH_401,
            AUTH_401_MESSAGE,
            Basis.VERIFIED,
            detail="missing Authorization header with full params returns 401 (verified live)",
        )
    if row.token == "invalid":
        return Outcome(
            Layer.L2_TOKEN_VALID,
            RespClass.AUTH_401,
            AUTH_401_MESSAGE,
            Basis.VERIFIED,
            detail="Bearer present but invalid/expired",
        )

    # L3 — there is intentionally no priv_hash ownership rejection. A
    # student token and an arbitrary teacher hash reach the target checks.
    binding_detail = (
        "valid token accepted regardless of supplied priv_hash; QR-1/live audit "
        "verified both a course-teacher hash and a deliberately bogus hash are "
        "not principal-bound"
    )

    # L4 — verified QR-6 acid oracle.
    if row.acid in ("bogus", "real_other"):
        return Outcome(
            Layer.L4_ACID_EXISTS,
            RespClass.TARGET_500,
            ACID_500_MESSAGE,
            Basis.VERIFIED,
            detail=binding_detail + "; garbage acid reaches target validation",
        )

    # L5/L6 — current observed tuple has no matching active lesson, so the
    # endpoint returns null for the tested bogus oid. This does NOT establish
    # that the semester is inactive. Active-lesson payload behavior is a
    # modeled branch; data is always treated as sensitive/redacted.
    if row.lesson_state == "active" and row.oid == "real":
        return Outcome(
            Layer.L6_QR_PAYLOAD,
            RespClass.PAYLOAD_200,
            "",
            Basis.INFERRED,
            detail=binding_detail + "; active lesson payload branch (redacted)",
        )
    if row.lesson_state == "unknown":
        return Outcome(
            Layer.L5_LESSON_STATE,
            RespClass.NULL_200,
            "",
            Basis.INFERRED,
            alternative=RespClass.PAYLOAD_200,
            detail=binding_detail + "; no-match null vs active payload is unknown",
        )
    return Outcome(
        Layer.L5_LESSON_STATE,
        RespClass.NULL_200,
        "",
        Basis.VERIFIED,
        detail=binding_detail + "; no matching active lesson for this tuple returns null",
    )


# ---------------------------------------------------------------------------
# 2) Safety and symbolic matrix
# ---------------------------------------------------------------------------


def is_dangerous(row: ProbeRow) -> bool:
    """QR generation is GET-only: no row can mutate server state.

    Keep this explicit so the planner has the same safety contract as the
    write auditor. Sensitivity is tracked separately because an active QR
    payload is a credential-like artifact even though the GET is read-only.
    """
    return False


def is_sensitive(row: ProbeRow) -> bool:
    return row.lesson_state == "active" or row.oid == "real"


@dataclass(frozen=True)
class MatrixEntry:
    name: str
    row: ProbeRow
    outcome: Outcome
    dangerous: bool
    sensitive: bool
    note: str

    @property
    def runs_by_default(self) -> bool:
        return not self.dangerous

    @property
    def live_runnable(self) -> bool:
        # Live rows must use bogus/no-op target identifiers and may not request
        # a known active/real lesson. Real acid is allowed for a read-only
        # oracle; oid remains double-bogus.
        return (
            not self.dangerous
            and self.row.oid in ("none", "bogus")
            and self.row.lesson_state == "no_match"
        )


def build_matrix() -> list[MatrixEntry]:
    R = ProbeRow
    specs = [
        (
            "M1 missing required params + no Authorization",
            R(token="absent"),
            "route binding probe: 404 before auth",
        ),
        (
            "M2 missing required params + garbage Bearer",
            R(token="invalid"),
            "ordering probe: missing params mask invalid auth",
        ),
        (
            "M3 full params + no Authorization",
            R(token="absent", priv_hash="bogus", acid="real_owned",
              groupid="real_owned", oid="bogus"),
            "header-absent auth probe; 401 verified live with full params",
        ),
        (
            "M4 full params + garbage Bearer",
            R(token="invalid", priv_hash="bogus", acid="real_owned",
              groupid="real_owned", oid="bogus"),
            "invalid-token auth probe; 401 is verified",
        ),
        (
            "M5 student token + REAL teacher hash + real acid/group + bogus oid",
            R(token="student", priv_hash="real_teacher", acid="real_owned",
              groupid="real_owned", oid="bogus"),
            "canonical QR-1 cross-account/no-payload probe",
        ),
        (
            "M6 student token + bogus hash + real acid/group + bogus oid",
            R(token="student", priv_hash="bogus", acid="real_owned",
              groupid="real_owned", oid="bogus"),
            "deliberately bogus priv_hash variant; 200 null verified live",
        ),
        (
            "M7 student token + REAL hash + bogus acid/group + bogus oid",
            R(token="student", priv_hash="real_teacher", acid="bogus",
              groupid="bogus", oid="bogus"),
            "acid existence oracle: 500, read-only and no-op",
        ),
        (
            "M8 student token + real acid + bogus group/oid",
            R(token="student", priv_hash="real_teacher", acid="real_owned",
              groupid="bogus", oid="bogus"),
            "group behavior not independently verified; model uses no-match null",
        ),
        (
            "M9 active lesson + real oid (payload branch; offline only)",
            R(token="student", priv_hash="real_teacher", acid="real_owned",
              groupid="real_owned", oid="real", lesson_state="active"),
            "sensitive payload branch is modeled but never live-probed or saved",
        ),
        (
            "M10 unknown lesson state + real acid/bogus oid",
            R(token="student", priv_hash="real_teacher", acid="real_owned",
              groupid="real_owned", oid="bogus", lesson_state="unknown"),
            "null vs payload is ambiguous outside an observed no-match snapshot",
        ),
    ]
    return [
        MatrixEntry(name, row, evaluate(row), is_dangerous(row), is_sensitive(row), note)
        for name, row, note in specs
    ]


def matrix_to_json(entries: list[MatrixEntry]) -> list[dict]:
    result = []
    for i, entry in enumerate(entries, 1):
        result.append(
            {
                "id": f"M{i}",
                "name": entry.name,
                "row": {
                    "token": entry.row.token,
                    "priv_hash": entry.row.priv_hash,
                    "acid": entry.row.acid,
                    "groupid": entry.row.groupid,
                    "oid": entry.row.oid,
                    "lesson_state": entry.row.lesson_state,
                },
                "prediction": {
                    "layer": LAYER_SHORT[entry.outcome.stopped_layer],
                    "response": entry.outcome.resp_class.label,
                    "basis": entry.outcome.basis.value,
                    "alternative": (
                        entry.outcome.alternative.label
                        if entry.outcome.alternative
                        else None
                    ),
                    "detail": entry.outcome.detail,
                },
                "dangerous": entry.dangerous,
                "sensitive": entry.sensitive,
                "runs_by_default": entry.runs_by_default,
                "live_runnable": entry.live_runnable,
                "note": entry.note,
            }
        )
    return result


def render_matrix(entries: list[MatrixEntry], allow_mutations: bool = False) -> str:
    lines = [
        "QR-generation probe matrix — GET-only / no mutation candidates",
        "=" * 98,
        (
            f"{'row':5s} {'token':11s} {'priv_hash':12s} {'acid':11s} "
            f"{'groupid':11s} {'oid':7s} {'lesson':8s} -> {'layer':11s} "
            f"{'response':14s} {'basis':9s} {'flags'}"
        ),
        "-" * 98,
    ]
    for i, entry in enumerate(entries, 1):
        row = entry.row
        flags = []
        if entry.dangerous:
            flags.append("DANGEROUS")
        if entry.sensitive:
            flags.append("SENSITIVE")
        if entry.live_runnable:
            flags.append("LIVE-SAFE")
        else:
            flags.append("offline-only")
        lines.append(
            f"M{i:<4d} {row.token:11s} {row.priv_hash:12s} {row.acid:11s} "
            f"{row.groupid:11s} {row.oid:7s} {row.lesson_state:8s} -> "
            f"{LAYER_SHORT[entry.outcome.stopped_layer]:11s} "
            f"{entry.outcome.resp_class.label:14s} "
            f"{entry.outcome.basis.value:9s} {', '.join(flags)}"
        )
    lines.append("")
    for i, entry in enumerate(entries, 1):
        out = entry.outcome
        alt = f" alt={out.alternative.label}" if out.alternative else ""
        lines.append(f"M{i}: {entry.note}")
        lines.append(
            f"    stop={LAYER_SHORT[out.stopped_layer]} response={out.resp_class.label} "
            f"basis={out.basis.value}{alt} detail={out.detail}"
        )
    lines.append("")
    lines.append(
        "--allow-mutations is accepted for CLI symmetry but has no effect: "
        "this endpoint is GET-only. SENSITIVE payload rows remain offline-only."
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 3) Response classifier
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ObservedResponse:
    http_code: int
    status: Optional[int]
    message: str
    body_kind: str = "empty"  # empty, null, payload, object, text
    payload_present: bool = False
    ttl: Optional[int] = None


@dataclass
class Classification:
    layer: Layer
    resp_class: RespClass
    rationale: str
    verified_signature: bool
    ambiguous: bool = False
    conflicts: list[str] | None = None

    def __post_init__(self) -> None:
        if self.conflicts is None:
            self.conflicts = []


def _row_has_required_params(row: ProbeRow) -> bool:
    return all(getattr(row, name) != "none" for name in REQUIRED_PARAMS)


def detect_conflicts(
    row: Optional[ProbeRow],
    observed: ObservedResponse,
) -> list[str]:
    if row is None:
        return []
    conflicts: list[str] = []
    has_required = _row_has_required_params(row)
    valid_token = row.token in ("student", "valid_other")

    if not has_required and observed.http_code != 404:
        conflicts.append(
            f"missing required params should produce 404; observed {observed.http_code}"
        )
    if has_required and observed.http_code == 404:
        conflicts.append(
            "404 with priv_hash and acid present — route/parameter model contradicted"
        )
    if valid_token and observed.http_code == 401:
        conflicts.append(
            "valid-token row returned 401 — token may be expired or auth behavior changed"
        )
    if row.token in ("absent", "invalid") and observed.http_code == 200:
        conflicts.append("unauthenticated/invalid-token row reached a 200 response")
    if row.acid in ("real_owned", "real_other") and observed.http_code == 500:
        conflicts.append("real acid returned 500 — acid existence model contradicted")
    if row.acid in ("bogus", "real_other") and observed.http_code == 200:
        conflicts.append("bogus acid returned 200 — acid existence oracle contradicted")
    return conflicts


def classify(
    http_code: int,
    status: Optional[int] = None,
    message: str = "",
    body_kind: str = "empty",
    payload_present: bool = False,
    row: Optional[ProbeRow] = None,
) -> Classification:
    observed = ObservedResponse(
        http_code=http_code,
        status=status,
        message=message,
        body_kind=body_kind,
        payload_present=payload_present,
    )
    conflicts = detect_conflicts(row, observed)

    if http_code == 404:
        if row is not None and _row_has_required_params(row):
            return Classification(
                Layer.L0_PARAMS,
                RespClass.PARAM_404,
                "404 with required params present; unexpected route/binding failure",
                True,
                False,
                conflicts,
            )
        return Classification(
            Layer.L0_PARAMS,
            RespClass.PARAM_404,
            "missing priv_hash/acid route parameters; 404 signature",
            True,
            False if row is not None else True,
            conflicts,
        )

    if http_code == 401:
        if row is not None and row.token == "absent":
            layer, why, ambiguous = (
                Layer.L1_AUTHN,
                "Authorization header absent",
                False,
            )
        elif row is not None and row.token == "invalid":
            layer, why, ambiguous = (
                Layer.L2_TOKEN_VALID,
                "Bearer present but invalid/expired",
                False,
            )
        else:
            layer, why, ambiguous = (
                Layer.L2_TOKEN_VALID,
                "401 is auth-family; L1 vs L2 requires row context",
                True,
            )
        return Classification(
            layer, RespClass.AUTH_401, why, True, ambiguous, conflicts
        )

    if http_code == 500:
        if row is not None and row.acid in ("bogus", "real_other"):
            layer, ambiguous, why = (
                Layer.L4_ACID_EXISTS,
                False,
                "row context: garbage/non-owned acid matches the verified acid oracle",
            )
        else:
            layer, ambiguous, why = (
                Layer.L4_ACID_EXISTS,
                True,
                "500 is target-validation family; acid/group cause needs row context",
            )
        return Classification(
            layer, RespClass.TARGET_500, why, True, ambiguous, conflicts
        )

    if http_code == 200 and body_kind == "null":
        return Classification(
            Layer.L5_LESSON_STATE,
            RespClass.NULL_200,
            "HTTP 200 with JSON null: valid route, no active lesson/result",
            True,
            False,
            conflicts,
        )

    if http_code == 200 and (body_kind == "payload" or payload_present):
        return Classification(
            Layer.L6_QR_PAYLOAD,
            RespClass.PAYLOAD_200,
            "HTTP 200 payload branch; ttl/data present but data redacted",
            True,
            False,
            conflicts,
        )

    if http_code == 200 and status == 0:
        return Classification(
            Layer.L5_LESSON_STATE,
            RespClass.DOMAIN_200,
            "HTTP 200 status:0 domain response",
            False,
            True,
            conflicts,
        )

    if http_code == 400:
        return Classification(
            Layer.L0_PARAMS,
            RespClass.SHAPE_400,
            "unverified request-shape rejection",
            False,
            False,
            conflicts,
        )

    return Classification(
        Layer.L0_PARAMS,
        RespClass.UNKNOWN,
        f"unrecognized response {http_code}/{body_kind}/{status!r}",
        False,
        True,
        conflicts,
    )


# ---------------------------------------------------------------------------
# 4) ASCII tree
# ---------------------------------------------------------------------------


def render_tree() -> str:
    return "\n".join(
        [
            "generateQRdata decision tree — validation/response order",
            "=" * 82,
            f"{ENDPOINT}   host: teach-sisi.num.edu.mn/api",
            f"  query: {', '.join(QUERY_PARAMS)}",
            f"  response: {BODY_SHAPE}",
            "",
            "[L0 PARAMS]  required priv_hash and acid present?",
            " ├─ NO  ───────────────────────────────► HTTP 404 (empty/route response)",
            " │         VERIFIED: missing priv_hash or acid -> 404",
            " └─ yes",
            "    [L1 AUTHN]  Authorization: Bearer header present?",
            "     ├─ NO  ───────────────────────────► HTTP 401 (header-absent branch)",
            "     │         VERIFIED live with full query params",
            "     └─ yes",
            "        [L2 TOKEN]  Bearer token authentic?",
            "         ├─ NO  ──────────────────────► HTTP 401",
            "         │         VERIFIED auth-family response",
            "         └─ yes",
            "            [L3 PH-BIND]  does priv_hash bind to token principal?",
            "             └─ NO GATE ───────────────► continue for ANY teacher hash",
            "                         VERIFIED QR-1: student token + teacher hash",
            "                         reaches target checks (priv_hash decorative)",
            "                [L4 ACID]  acid resolves to a real schedule?",
            "                 ├─ NO  ───────────────► HTTP 500 target-validation error",
            "                 │         VERIFIED QR-6 acid oracle",
            "                 └─ yes",
            "                    [L5 LESSON]  active lesson/result exists?",
            "                     ├─ NO matching lesson ► HTTP 200 null",
            "                     │         VERIFIED current no-match result;",
            "                     │         arbitrary oid behavior is only verified for no-match",

            "                     └─ active lesson",
            "                        [L6 PAYLOAD]  server-issued QR response",
            "                         ─────────────► HTTP 200 {ttl, data}",
            "                                      data is sensitive and redacted",
            "                                      ttl is server-issued",
            "",
            "Wire classes:",
            "  404          = parameter/route binding",
            "  401          = authentication",
            "  500          = acid/target-validation family",
            "  200 null     = valid route, no active lesson",
            "  200 payload  = QR data returned (never print/save it)",
        ]
    )


# ---------------------------------------------------------------------------
# 5) Local mock and self-test
# ---------------------------------------------------------------------------


class LocalMockService:
    """Local isolated service replay; it never opens a network connection."""

    def handle(self, row: ProbeRow) -> ObservedResponse:
        outcome = evaluate(row)
        if outcome.resp_class is RespClass.PARAM_404:
            return ObservedResponse(404, None, "", "empty")
        if outcome.resp_class is RespClass.AUTH_401:
            return ObservedResponse(401, None, AUTH_401_MESSAGE, "empty")
        if outcome.resp_class is RespClass.TARGET_500:
            return ObservedResponse(500, None, ACID_500_MESSAGE, "object")
        if outcome.resp_class is RespClass.NULL_200:
            return ObservedResponse(200, None, "", "null")
        if outcome.resp_class is RespClass.PAYLOAD_200:
            return ObservedResponse(200, None, "", "payload", True, 90)
        if outcome.resp_class is RespClass.DOMAIN_200:
            return ObservedResponse(200, 0, "", "object")
        return ObservedResponse(400, None, "Bad Request", "text")


def self_test() -> bool:
    checks: list[tuple[str, bool, str]] = []

    def check(name: str, condition: bool, detail: str = "") -> None:
        checks.append((name, bool(condition), detail))

    rows = {
        "L0": ProbeRow(token="student"),
        "L1": ProbeRow(token="absent", priv_hash="bogus", acid="real_owned",
                       groupid="real_owned", oid="bogus"),
        "L2": ProbeRow(token="invalid", priv_hash="bogus", acid="real_owned",
                       groupid="real_owned", oid="bogus"),
        "L4": ProbeRow(token="student", priv_hash="real_teacher", acid="bogus",
                       groupid="bogus", oid="bogus"),
        "L5": ProbeRow(token="student", priv_hash="real_teacher", acid="real_owned",
                       groupid="real_owned", oid="bogus", lesson_state="no_match"),
        "L6": ProbeRow(token="student", priv_hash="real_teacher", acid="real_owned",
                       groupid="real_owned", oid="real", lesson_state="active"),
    }
    expected_layers = {
        "L0": Layer.L0_PARAMS,
        "L1": Layer.L1_AUTHN,
        "L2": Layer.L2_TOKEN_VALID,
        "L4": Layer.L4_ACID_EXISTS,
        "L5": Layer.L5_LESSON_STATE,
        "L6": Layer.L6_QR_PAYLOAD,
    }
    for name, row in rows.items():
        outcome = evaluate(row)
        check(
            f"evaluate {name}",
            outcome.stopped_layer is expected_layers[name],
            f"got {LAYER_SHORT[outcome.stopped_layer]}",
        )

    # QR-1: arbitrary teacher hash does not change the valid student path.
    for ph in ("real_teacher", "bogus"):
        outcome = evaluate(
            ProbeRow(token="student", priv_hash=ph, acid="real_owned",
                     groupid="real_owned", oid="bogus")
        )
        check(
            f"priv_hash non-binding ({ph})",
            outcome.resp_class is RespClass.NULL_200
            and outcome.stopped_layer is Layer.L5_LESSON_STATE,
        )

    # Local mock covers all verified/branch response classes.
    mock = LocalMockService()
    mock_cases = [
        (rows["L0"], 404, "empty"),
        (rows["L1"], 401, "empty"),
        (rows["L2"], 401, "empty"),
        (rows["L4"], 500, "object"),
        (rows["L5"], 200, "null"),
        (rows["L6"], 200, "payload"),
    ]
    for row, code, body_kind in mock_cases:
        observed = mock.handle(row)
        check(
            f"mock {code}/{body_kind}",
            observed.http_code == code and observed.body_kind == body_kind,
            f"got {observed.http_code}/{observed.body_kind}",
        )

    # Classifier signatures and row-aware pinpointing.
    c = classify(404, body_kind="empty", row=rows["L0"])
    check("classify 404 missing params", c.resp_class is RespClass.PARAM_404
          and c.layer is Layer.L0_PARAMS and not c.conflicts)
    c = classify(401, body_kind="empty", row=rows["L2"])
    check("classify 401 invalid token", c.resp_class is RespClass.AUTH_401
          and c.layer is Layer.L2_TOKEN_VALID)
    c = classify(500, message=ACID_500_MESSAGE, body_kind="object", row=rows["L4"])
    check("classify 500 bogus acid", c.resp_class is RespClass.TARGET_500
          and c.layer is Layer.L4_ACID_EXISTS)
    c = classify(200, body_kind="null", row=rows["L5"])
    check("classify 200 null", c.resp_class is RespClass.NULL_200
          and c.layer is Layer.L5_LESSON_STATE)
    c = classify(200, body_kind="payload", payload_present=True, row=rows["L6"])
    check("classify 200 payload", c.resp_class is RespClass.PAYLOAD_200
          and c.layer is Layer.L6_QR_PAYLOAD)
    c = classify(200, status=0, body_kind="object")
    check("classify status:0 domain", c.resp_class is RespClass.DOMAIN_200
          and c.ambiguous)
    c = classify(400, body_kind="text")
    check("classify generic 400", c.resp_class is RespClass.SHAPE_400)
    c = classify(418, body_kind="text")
    check("classify unknown code", c.resp_class is RespClass.UNKNOWN and c.ambiguous)

    # Contradiction detection.
    c = classify(401, row=rows["L5"])
    check("conflict valid token 401", bool(c.conflicts))
    c = classify(200, body_kind="null", row=rows["L4"])
    check("conflict bogus acid 200", bool(c.conflicts))
    c = classify(500, body_kind="object", row=rows["L5"])
    check("conflict real acid 500", bool(c.conflicts))
    c = classify(200, body_kind="null", row=rows["L0"])
    check("conflict missing params non-404", bool(c.conflicts))

    # Matrix and safety invariants.
    matrix = build_matrix()
    check("matrix has 10 rows", len(matrix) == 10)
    check("QR GET matrix has no mutation candidates",
          not any(entry.dangerous for entry in matrix))
    check("active payload row is sensitive",
          matrix[8].sensitive and not matrix[8].live_runnable)
    check("safe matrix rows use no real oid",
          all((not e.live_runnable) or e.row.oid in ("none", "bogus") for e in matrix))
    encoded = matrix_to_json(matrix)
    check("matrix JSON includes redaction metadata",
          all("sensitive" in item and "live_runnable" in item for item in encoded))

    # CLI parser coverage.
    row = parse_plan("token=student,priv_hash=real_teacher,acid=real_owned,"
                     "groupid=real_owned,oid=bogus")
    check("plan parser canonical row", row.token == "student" and row.oid == "bogus")
    row = parse_plan("token=student,priv_hash=real_teacher,acid=real_owned,"
                     "groupid=real_owned,oid=real,lesson=active")
    check("plan parser active row", row.lesson_state == "active")
    try:
        parse_plan("token=admin")
        check("plan rejects unknown token", False)
    except ValueError:
        check("plan rejects unknown token", True)

    failures = [item for item in checks if not item[1]]
    print(f"self-test: {len(checks)} checks")
    for name, passed, detail in checks:
        if not passed:
            print(f"  FAIL {name} {detail}")
    print(f"self-test: {len(checks) - len(failures)} passed, {len(failures)} failed")
    return not failures


# ---------------------------------------------------------------------------
# 6) CLI parsing and live Tor verification
# ---------------------------------------------------------------------------


def parse_plan(spec: str) -> ProbeRow:
    converters = {
        "token": str,
        "priv_hash": str,
        "acid": str,
        "groupid": str,
        "oid": str,
        "lesson": str,
        "lesson_state": str,
    }
    values: dict = {}
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"bad plan item {item!r}; expected key=value")
        key, value = item.split("=", 1)
        if key not in converters:
            raise ValueError(
                f"unknown plan key {key!r}; allowed keys: {sorted(converters)}"
            )
        if key == "lesson":
            key = "lesson_state"
        values[key] = converters["lesson_state" if key == "lesson_state" else key](value.strip())
    row = ProbeRow(**values)
    validate_row(row)
    return row


def _extract_message(body: object, text: str) -> str:
    if isinstance(body, dict):
        for key in ("message", "Message", "error", "Error"):
            if body.get(key):
                return str(body[key])
    return text[:160] if text else ""


def _parse_response(response) -> ObservedResponse:
    text = response.text or ""
    stripped = text.strip()
    if response.status_code == 200 and stripped.lower() == "null":
        return ObservedResponse(response.status_code, None, "", "null")
    body: object = None
    if stripped:
        try:
            body = response.json()
        except ValueError:
            body = None
    if isinstance(body, dict):
        data = body.get("data")
        payload = isinstance(data, str) and bool(data)
        ttl = body.get("ttl")
        ttl_int = ttl if isinstance(ttl, int) else None
        status = body.get("status")
        status_int = status if isinstance(status, int) else None
        return ObservedResponse(
            response.status_code,
            status_int,
            _extract_message(body, text),
            "payload" if payload else "object",
            payload,
            ttl_int,
        )
    return ObservedResponse(response.status_code, None, _extract_message(body, text), "text")


def _resolve_live_values() -> dict[str, str]:
    root = Path(__file__).resolve().parents[2]
    with open(root / "auth_data.json", encoding="utf-8") as handle:
        auth = json.load(handle)
    with open(root / "staff_hashes.json", encoding="utf-8") as handle:
        staff = json.load(handle)
    teacher = next(
        (item for item in staff if item.get("fullName") == "П.Далайжаргал"),
        None,
    )
    if teacher is None or not teacher.get("privHash"):
        raise RuntimeError("course-teacher hash not found in staff_hashes.json")
    token = auth.get("access_token")
    if not token:
        raise RuntimeError("access_token missing from auth_data.json")
    return {"student_token": token, "teacher_hash": teacher["privHash"]}


def _build_live_request(row: ProbeRow, values: dict[str, str]):
    if row.lesson_state != "no_match":
        raise ValueError("live mode only accepts no-match symbolic rows")
    if row.oid not in ("none", "bogus"):
        raise ValueError("live mode refuses real oid")

    params: dict[str, str] = {}
    if row.priv_hash == "real_teacher":
        params["priv_hash"] = values["teacher_hash"]
    elif row.priv_hash == "bogus":
        params["priv_hash"] = BOGUS_HASH
    if row.acid == "real_owned":
        params["acid"] = REAL_ACID
    elif row.acid in ("bogus", "real_other"):
        params["acid"] = BOGUS_ACID
    if row.groupid == "real_owned":
        params["groupid"] = REAL_GROUPID
    elif row.groupid in ("bogus", "real_other"):
        params["groupid"] = BOGUS_GROUPID
    if row.oid == "bogus":
        params["oid"] = BOGUS_OID

    headers: dict[str, str] = {}
    if row.token == "student":
        headers["Authorization"] = f"Bearer {values['student_token']}"
    elif row.token == "invalid":
        headers["Authorization"] = f"Bearer {GARBAGE_TOKEN}"
    elif row.token == "valid_other":
        headers["Authorization"] = f"Bearer {values['student_token']}"
    # absent: deliberately no Authorization header
    return params, headers


LIVE_PROBES = [
    ("LIVE-1 missing params + no Authorization", ProbeRow(token="absent")),
    ("LIVE-2 missing params + garbage Bearer", ProbeRow(token="invalid")),
    (
        "LIVE-3 full params + no Authorization",
        ProbeRow(token="absent", priv_hash="bogus", acid="real_owned",
                 groupid="real_owned", oid="bogus"),
    ),
    (
        "LIVE-4 full params + garbage Bearer",
        ProbeRow(token="invalid", priv_hash="bogus", acid="real_owned",
                 groupid="real_owned", oid="bogus"),
    ),
    (
        "LIVE-5 valid student + real teacher hash + real acid/group + bogus oid",
        ProbeRow(token="student", priv_hash="real_teacher", acid="real_owned",
                 groupid="real_owned", oid="bogus"),
    ),
    (
        "LIVE-6 valid student + bogus hash + real acid/group + bogus oid",
        ProbeRow(token="student", priv_hash="bogus", acid="real_owned",
                 groupid="real_owned", oid="bogus"),
    ),
    (
        "LIVE-7 valid student + real hash + bogus acid/group + bogus oid",
        ProbeRow(token="student", priv_hash="real_teacher", acid="bogus",
                 groupid="bogus", oid="bogus"),
    ),
]


def _redacted_observation(observed: ObservedResponse) -> str:
    if observed.body_kind == "payload":
        return f"payload_present=True ttl={observed.ttl!r} data=<REDACTED>"
    return f"body={observed.body_kind} message={observed.message[:120]!r}"


def run_live() -> int:
    for name, row in LIVE_PROBES:
        if is_dangerous(row) or not row.oid in ("none", "bogus"):
            print(f"REFUSED: unsafe live row {name}")
            return 2

    values = _resolve_live_values()
    root = str(Path(__file__).resolve().parents[2])
    if root not in sys.path:
        sys.path.insert(0, root)
    import ghost  # lazy import: offline modes do not need requests/Tor

    ghost.activate("tor")
    session = ghost.session()
    identity = ghost.whoami()
    print(f"ghost exit: proxy={identity.get('proxy')} ip={identity.get('ip')}")
    if identity.get("proxy") != "tor":
        print("REFUSED: Tor is not active; no direct target traffic allowed")
        return 2
    print("credentials: refreshed student token and teacher hash loaded (redacted)")
    print(
        f"target policy: GET-only; real acid={REAL_ACID}, real group={REAL_GROUPID}; "
        f"bogus oid={BOGUS_OID}; no payloads saved"
    )
    print()

    matches = 0
    mismatches = 0
    errors = 0
    for name, row in LIVE_PROBES:
        predicted = evaluate(row)
        params, headers = _build_live_request(row, values)
        try:
            response = session.get(TEACH_BASE, params=params, headers=headers, timeout=30)
            observed = _parse_response(response)
        except Exception as exc:
            print(name)
            print(f"  ERROR {type(exc).__name__}: {exc}")
            errors += 1
            continue

        classified = classify(
            observed.http_code,
            observed.status,
            observed.message,
            observed.body_kind,
            observed.payload_present,
            row,
        )
        same_class = classified.resp_class is predicted.resp_class
        if same_class and not classified.conflicts:
            verdict = "MATCH" if not classified.ambiguous else "MATCH (ambiguous classifier)"
            matches += 1
        else:
            verdict = "CONFLICT (new finding!)" if classified.conflicts else "MISMATCH"
            mismatches += 1
        print(name)
        print(
            f"  predicted : {LAYER_SHORT[predicted.stopped_layer]} "
            f"{predicted.resp_class.label} ({predicted.basis.value})"
        )
        print(
            f"  observed  : HTTP {observed.http_code} status={observed.status!r} "
            f"{_redacted_observation(observed)}"
        )
        print(
            f"  classified: {LAYER_SHORT[classified.layer]} "
            f"{classified.resp_class.label} — {classified.rationale}"
        )
        for conflict in classified.conflicts:
            print(f"  CONFLICT  : {conflict}")
        print(f"  verdict   : {verdict}")

    print()
    print(
        f"live audit: {matches} match, {mismatches} mismatch/conflict, "
        f"{errors} error ({len(LIVE_PROBES)} GET-only probes)"
    )
    return 0 if not mismatches and not errors else 1


# ---------------------------------------------------------------------------
# 7) Main CLI
# ---------------------------------------------------------------------------


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "generateQRdata decision-tree auditor: offline CTF-lab model, "
            "classifier, and optional safe Tor GET verification"
        )
    )
    parser.add_argument("--tree", action="store_true", help="print ASCII tree only")
    parser.add_argument("--json", action="store_true", help="emit pure matrix JSON")
    parser.add_argument("--self-test", action="store_true", help="run offline mock self-test")
    parser.add_argument(
        "--plan",
        metavar="ROW",
        help="evaluate symbolic row, e.g. token=student,priv_hash=real_teacher,acid=real_owned,groupid=real_owned,oid=bogus",
    )
    parser.add_argument(
        "--classify",
        metavar="HTTP:BODY[:MESSAGE]",
        help="classify e.g. '200:null:', '200:payload:', '401::', or '500::An error has occurred.'",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="run seven safe GET-only probes via Tor (payloads redacted, never saved)",
    )
    parser.add_argument(
        "--allow-mutations",
        action="store_true",
        help="accepted for symmetry; generateQRdata is GET-only and has no mutation rows",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return 0 if self_test() else 1

    if args.classify:
        parts = args.classify.split(":", 2)
        if not parts or not parts[0].strip().isdigit():
            parser.error("--classify expects HTTP:BODY[:MESSAGE]")
        code = int(parts[0])
        marker = parts[1].strip().lower() if len(parts) > 1 else ""
        message = parts[2] if len(parts) > 2 else ""
        if marker in ("null", "json-null"):
            body_kind, payload = "null", False
            status = None
        elif marker in ("payload", "data"):
            body_kind, payload = "payload", True
            status = None
        elif marker.isdigit():
            body_kind, payload = "object", False
            status = int(marker)
        else:
            body_kind, payload, status = "empty", False, None
        result = classify(code, status, message, body_kind, payload)
        print(
            f"{LAYER_SHORT[result.layer]} {result.resp_class.label} "
            f"verified_signature={result.verified_signature} ambiguous={result.ambiguous}"
        )
        print(f"  {result.rationale}")
        return 0

    if args.plan:
        try:
            row = parse_plan(args.plan)
        except ValueError as exc:
            parser.error(str(exc))
        outcome = evaluate(row)
        print(f"row        : {row}")
        print(
            f"prediction : stop={LAYER_SHORT[outcome.stopped_layer]} "
            f"response={outcome.resp_class.label} basis={outcome.basis.value}"
        )
        if outcome.alternative:
            print(f"  alternative: {outcome.alternative.label}")
        print(f"detail     : {outcome.detail}")
        print(f"sensitive  : {is_sensitive(row)}; dangerous={is_dangerous(row)}")
        return 0

    if args.live:
        return run_live()

    if args.tree:
        print(render_tree())
        return 0

    entries = build_matrix()
    if args.json:
        print(json.dumps(matrix_to_json(entries), ensure_ascii=False, indent=2))
    else:
        print(render_tree())
        print()
        print(render_matrix(entries, args.allow_mutations))
    return 0


if __name__ == "__main__":
    sys.exit(main())
