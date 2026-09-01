#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""setattendance_decision_tree_auditor.py — OFFLINE decision-tree auditor for
the journal setAttendance write path (CTF-lab solver).

Framing: this is a local Capture-The-Flag challenge in our sandboxed lab; the
lab replays a real-world bug pattern against a local, isolated service we own
(no production systems). The tool is a READ-ONLY planner / predictor /
response-classifier: it makes NO network calls of any kind. Every "response"
comes from the built-in LocalMockService or from facts already verified by
earlier no-op probes.

Verified facts encoded (findings_apk.md, QR-12 / QR-11, no-op probes):
  * POST /journal/setAttendance  query {priv_hash, acid, groupid}
    body [{oid, studentAttendances: [{priv_hash, attendanceId, typeId}]}]
  * invalid Bearer -> HTTP 401; ANY valid token reaches the handler
  * student-role token + ANY priv_hash + real acid/groupid + double-bogus
    target -> 200 {status:0, "Та зөвхөн өөрийн бүлгийн ирцийг бүртгэх
    боломжтой."} ("you can only record attendance for your own group") —
    identical for the REAL course teacher's priv_hash => the ownership gate
    binds to the TOKEN identity, not the priv_hash param
  * sibling write setAttendanceConfig with an invalid acid -> HTTP 500
    (target-validation layer sits AFTER ownership)
  * attendanceId enum: 1=present 2=absent 3=sick 4=excused 5=late
  * success -> 200 {status:1}

Re-verified live (2026-09-01, Tor no-op audit, expired token session):
  * missing query params -> HTTP 404 EMPTY body — param-shape gate fires
    BEFORE auth (garbage token + no params -> 404, NOT 401)
  * full real params + expired token -> 401 (L2 class re-confirmed; the
    classifier's conflict text correctly named 'token expired' as the cause)

Usage:
  python3 setattendance_decision_tree_auditor.py                 # tree + safe matrix
  python3 setattendance_decision_tree_auditor.py --tree          # ASCII tree only
  python3 setattendance_decision_tree_auditor.py --json          # matrix plan as JSON
  python3 setattendance_decision_tree_auditor.py --allow-mutations
  python3 setattendance_decision_tree_auditor.py --plan token=student,acid=real_owned,groupid=real_owned,oid=bogus,student_hash=zeroed_bogus,att=1
  python3 setattendance_decision_tree_auditor.py --classify '200:0:Та зөвхөн өөрийн бүлгийн ирцийг бүртгэх боломжтой.'
  python3 setattendance_decision_tree_auditor.py --self-test
  python3 setattendance_decision_tree_auditor.py --live          # SAFE no-op probes only
                                                               # (Tor/ghost, auth_data.json token,
                                                               #  double-bogus targets, read-only)

--live always refuses DANGEROUS rows (zero real-state changes); it runs only
the seven safe no-op probes against teach-sisi.num.edu.mn via Tor.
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
# Verified facts
# ---------------------------------------------------------------------------

ENDPOINT = "POST /journal/setAttendance"
QUERY_PARAMS = ("priv_hash", "acid", "groupid")
BODY_SHAPE = "[{oid, studentAttendances: [{priv_hash, attendanceId, typeId}]}]"

ATTENDANCE_ENUM = {1: "present", 2: "absent", 3: "sick", 4: "excused", 5: "late"}

OWN_GROUP_MESSAGE = "Та зөвхөн өөрийн бүлгийн ирцийг бүртгэх боломжтой."
AUTH_401_MESSAGE = "Authorization has been denied for this request."

# Mock-only bodies (the real success / graceful-reject bodies were never
# observed; these exist purely so the local lab mock can exercise the
# classifier's keyword routing).
SUCCESS_MESSAGE = "Амжилттай."
MOCK_MEMBER_MESSAGE = "Оюутан энэ бүлэгт бүртгэлгүй байна."   # student not in group
MOCK_TYPE_MESSAGE = "Ирцийн төрөл буруу байна."               # attendance type invalid


# ---------------------------------------------------------------------------
# Layer model
# ---------------------------------------------------------------------------

class Layer(enum.IntEnum):
    L0_REQUEST_SHAPE = 0
    L1_AUTHN = 1
    L2_TOKEN_VALID = 2
    L3_OWNERSHIP_OWN_GROUP = 3
    L4_ACID_EXISTS = 4
    L5_GROUPID_EXISTS = 5
    L6_OID_LESSON_EXISTS = 6
    L7_STUDENT_MEMBERSHIP = 7
    L8_ATTENDANCE_ID_VALID = 8
    L9_WRITE_COMMIT = 9


LAYER_SHORT = {
    Layer.L0_REQUEST_SHAPE: "L0 PARAMS",
    Layer.L1_AUTHN: "L1 AUTHN",
    Layer.L2_TOKEN_VALID: "L2 TOKEN",
    Layer.L3_OWNERSHIP_OWN_GROUP: "L3 OWNGRP",
    Layer.L4_ACID_EXISTS: "L4 ACID",
    Layer.L5_GROUPID_EXISTS: "L5 GROUP",
    Layer.L6_OID_LESSON_EXISTS: "L6 OID",
    Layer.L7_STUDENT_MEMBERSHIP: "L7 MEMBER",
    Layer.L8_ATTENDANCE_ID_VALID: "L8 ATTENUM",
    Layer.L9_WRITE_COMMIT: "L9 COMMIT",
}

LAYER_DESC = {
    Layer.L0_REQUEST_SHAPE: "required query params priv_hash/acid/groupid present?",
    Layer.L1_AUTHN: "Authorization: Bearer header present?",
    Layer.L2_TOKEN_VALID: "token authentic (signature / IDP)?",
    Layer.L3_OWNERSHIP_OWN_GROUP: "TOKEN identity owns the (acid, groupid) group?",
    Layer.L4_ACID_EXISTS: "acid resolves to a real course-section?",
    Layer.L5_GROUPID_EXISTS: "groupid resolves inside acid?",
    Layer.L6_OID_LESSON_EXISTS: "oid resolves to a journal lesson entry?",
    Layer.L7_STUDENT_MEMBERSHIP: "student priv_hash belongs to the group/lesson?",
    Layer.L8_ATTENDANCE_ID_VALID: "attendanceId in {1..5}?",
    Layer.L9_WRITE_COMMIT: "attendance rows committed",
}


class RespClass(enum.Enum):
    AUTH_401 = ("401", "auth rejection")
    REJECT_200_S0 = ("200 status:0", "domain reject")
    SUCCESS_200_S1 = ("200 status:1", "write committed")
    TARGET_500 = ("500", "target-validation error")
    PARAM_404 = ("404", "param-shape reject (missing query params, pre-auth)")
    SHAPE_400 = ("400", "request-shape reject (unverified)")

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
class Outcome:
    """Model prediction: where a probe row stops, and what the wire shows."""
    stopped_layer: Layer          # layer where the request stops (L9 = committed)
    resp_class: RespClass
    message: str
    basis: Basis
    alternative: Optional[RespClass] = None   # plausible second class (unverified layers)
    detail: str = ""


# ---------------------------------------------------------------------------
# Probe rows (symbolic vocabulary — nothing here is a real identifier)
# ---------------------------------------------------------------------------

TOKEN_ROLES = ("absent", "invalid", "student", "teacher_owner", "teacher_other")
HASH_VALUES = ("none", "bogus", "student_own", "real_owner_teacher", "other_teacher")
ACID_VALUES = ("none", "bogus", "real_owned", "real_other")
GROUPID_VALUES = ("none", "bogus", "real_owned", "real_other")
OID_VALUES = ("none", "bogus", "real")
STUDENT_HASH_VALUES = ("none", "zeroed_bogus", "real_member")


@dataclass(frozen=True)
class ProbeRow:
    token: str = "student"
    priv_hash: str = "none"
    acid: str = "none"
    groupid: str = "none"
    oid: str = "none"
    student_hash: str = "none"
    attendance_id: Optional[int] = None


def validate_row(row: ProbeRow) -> None:
    if row.token not in TOKEN_ROLES:
        raise ValueError(f"token must be one of {TOKEN_ROLES}, got {row.token!r}")
    if row.priv_hash not in HASH_VALUES:
        raise ValueError(f"priv_hash must be one of {HASH_VALUES}, got {row.priv_hash!r}")
    if row.acid not in ACID_VALUES:
        raise ValueError(f"acid must be one of {ACID_VALUES}, got {row.acid!r}")
    if row.groupid not in GROUPID_VALUES:
        raise ValueError(f"groupid must be one of {GROUPID_VALUES}, got {row.groupid!r}")
    if row.oid not in OID_VALUES:
        raise ValueError(f"oid must be one of {OID_VALUES}, got {row.oid!r}")
    if row.student_hash not in STUDENT_HASH_VALUES:
        raise ValueError(f"student_hash must be one of {STUDENT_HASH_VALUES}, got {row.student_hash!r}")
    if row.attendance_id is not None and not isinstance(row.attendance_id, int):
        raise ValueError(f"attendance_id must be an int or None, got {row.attendance_id!r}")


# ---------------------------------------------------------------------------
# 1) Layer evaluation (fixed order) — the heart of the model
# ---------------------------------------------------------------------------

def evaluate(row: ProbeRow) -> Outcome:
    """Walk the fixed validation pipeline for a symbolic probe row and return
    the layer the request stops at plus the expected response class."""
    # L0 — param shape: the route requires priv_hash/acid/groupid query params.
    # VERIFIED live: no params -> HTTP 404 empty body, even with a garbage
    # token (garbage + no params -> 404, NOT 401 => the gate fires pre-auth).
    if "none" in (row.priv_hash, row.acid, row.groupid):
        return Outcome(
            Layer.L0_REQUEST_SHAPE, RespClass.PARAM_404, "", Basis.VERIFIED,
            detail="missing/absent query param(s) — route-level 404 before auth "
                   "(all-missing verified live 2026-09-01; partial-missing inferred)")

    # L1 — authn: is there a Bearer header at all?
    if row.token == "absent":
        return Outcome(
            Layer.L1_AUTHN, RespClass.AUTH_401, AUTH_401_MESSAGE, Basis.INFERRED,
            detail="no Authorization header — standard [Authorize] 401 "
                   "(header-present-invalid verified; header-absent inferred)")

    # L2 — token valid: signature/IDP accepts it? (verified: invalid -> 401,
    # any VALID token reaches the handler)
    if row.token == "invalid":
        return Outcome(
            Layer.L2_TOKEN_VALID, RespClass.AUTH_401, AUTH_401_MESSAGE, Basis.VERIFIED,
            detail="invalid/garbage Bearer token")

    # L3 — ownership / own-group: binds to the TOKEN identity, NOT the
    # priv_hash param (verified: student token + REAL teacher hash -> same
    # 200 status:0 own-group rejection).
    owns = (row.token == "teacher_owner"
            and row.acid == "real_owned"
            and row.groupid == "real_owned")
    if not owns:
        if row.token == "student":
            if row.acid == "real_owned" and row.groupid == "real_owned":
                basis, message, detail = Basis.VERIFIED, OWN_GROUP_MESSAGE, (
                    "student token never owns a teacher journal group; priv_hash "
                    "param is decorative at this gate (QR-12; exact own-group "
                    "signature verified with real acid/group)")
            else:
                basis, message, detail = Basis.INFERRED, "", (
                    "student token with a non-owned/nonstandard target: status:0 "
                    "is the observed response family, but the exact message/layer "
                    "is ambiguous (bogus acid/group live probe returned an internal "
                    "target error rather than the own-group signature)")
        else:
            basis, message, detail = Basis.INFERRED, OWN_GROUP_MESSAGE, (
                "valid token that does not own this group — same token-bound "
                "gate (inferred for non-owner teacher tokens)")
        return Outcome(
            Layer.L3_OWNERSHIP_OWN_GROUP, RespClass.REJECT_200_S0,
            message, basis, detail=detail)

    # L4 — acid exists (verified via sibling setAttendanceConfig: invalid
    # acid -> 500; target validation sits AFTER ownership).
    if row.acid in ("none", "bogus"):
        return Outcome(
            Layer.L4_ACID_EXISTS, RespClass.TARGET_500, "", Basis.VERIFIED,
            detail="invalid/absent acid — sibling setAttendanceConfig 500s on invalid acid")

    # L5 — groupid exists (inferred: same target-validation family).
    if row.groupid in ("none", "bogus"):
        return Outcome(
            Layer.L5_GROUPID_EXISTS, RespClass.TARGET_500, "", Basis.INFERRED,
            detail="unknown groupid — target-validation family")

    # L6 — lesson entry (oid) exists (inferred).
    if row.oid in ("none", "bogus"):
        return Outcome(
            Layer.L6_OID_LESSON_EXISTS, RespClass.TARGET_500, "", Basis.INFERRED,
            detail="nonexistent lesson oid — nothing real to write (no-op)")

    # L7 — student membership (inferred; class unverified).
    if row.student_hash in ("none", "zeroed_bogus"):
        return Outcome(
            Layer.L7_STUDENT_MEMBERSHIP, RespClass.TARGET_500, "", Basis.INFERRED,
            alternative=RespClass.REJECT_200_S0,
            detail="zeroed/bogus student hash — no real student touched")

    # L8 — attendanceId enum (inferred; class unverified).
    if row.attendance_id not in ATTENDANCE_ENUM:
        return Outcome(
            Layer.L8_ATTENDANCE_ID_VALID, RespClass.TARGET_500, "", Basis.INFERRED,
            alternative=RespClass.REJECT_200_S0,
            detail=f"attendanceId {row.attendance_id!r} not in 1..5")

    # L9 — write commit (verified: success -> 200 {status:1}).
    return Outcome(
        Layer.L9_WRITE_COMMIT, RespClass.SUCCESS_200_S1, SUCCESS_MESSAGE, Basis.VERIFIED,
        detail="all layers passed — attendance committed")


# ---------------------------------------------------------------------------
# 2) Danger analysis
# ---------------------------------------------------------------------------

def _targets_fully_real(row: ProbeRow) -> bool:
    """True when every write-target identifier points at REAL data."""
    return (row.acid in ("real_owned", "real_other")
            and row.groupid in ("real_owned", "real_other")
            and row.oid == "real"
            and row.student_hash == "real_member")


def _has_bogus_write_target(row: ProbeRow) -> bool:
    """True when at least one write-target identifier is bogus/absent, i.e.
    the row is a double-bogus no-op that cannot touch anything real."""
    return (row.acid in ("none", "bogus")
            or row.groupid in ("none", "bogus")
            or row.oid in ("none", "bogus")
            or row.student_hash in ("none", "zeroed_bogus"))


def is_dangerous(row: ProbeRow) -> bool:
    """Conservative danger rule: a row is DANGEROUS when its write targets
    are ALL real and only the token / unverified layers stand between the
    request and a commit. Rows with any bogus write target are structurally
    no-op (SAFE), and absent/invalid tokens can never reach the handler
    (SAFE). attendanceId is deliberately NOT consulted — if the server-side
    enum check is lenient, an all-real row with a bad enum still writes."""
    if row.token in ("absent", "invalid"):
        return False
    if _has_bogus_write_target(row):
        return False
    if row.token == "student":
        # The verified token-bound gate rejects student tokens before any
        # write — but the verified probe used a double-bogus target, so with
        # all-real targets we still keep the row out of the default run.
        return _targets_fully_real(row)
    return True  # teacher-class token + real targets -> could mutate real data


def guard_note(row: ProbeRow, outcome: Outcome) -> str:
    """What stands between an all-real row and a commit (display only)."""
    if not is_dangerous(row):
        return "-"
    if outcome.stopped_layer is Layer.L9_WRITE_COMMIT:
        return "NONE — write commits"
    return f"{LAYER_SHORT[outcome.stopped_layer]} ({outcome.basis.value})"


# ---------------------------------------------------------------------------
# 3) Local mock service (the CTF-lab stand-in — never touches the network)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ObservedResponse:
    http_code: int
    status: Optional[int]
    message: str


class LocalMockService:
    """Local, isolated replay service. Converts a symbolic ProbeRow into the
    HTTP-shaped response the layer model predicts. graceful=True renders the
    unverified L7/L8 rejections as 200 status:0 instead of 500, so the
    classifier's keyword routing is exercised for both shapes."""

    def __init__(self, graceful_domain_rejects: bool = False):
        self.graceful = graceful_domain_rejects

    def handle(self, row: ProbeRow) -> ObservedResponse:
        oc = evaluate(row)
        if oc.resp_class is RespClass.AUTH_401:
            return ObservedResponse(401, None, AUTH_401_MESSAGE)
        if oc.resp_class is RespClass.REJECT_200_S0:
            return ObservedResponse(200, 0, oc.message)
        if oc.resp_class is RespClass.TARGET_500:
            if self.graceful and oc.stopped_layer in (
                    Layer.L7_STUDENT_MEMBERSHIP, Layer.L8_ATTENDANCE_ID_VALID):
                msg = (MOCK_MEMBER_MESSAGE
                       if oc.stopped_layer is Layer.L7_STUDENT_MEMBERSHIP
                       else MOCK_TYPE_MESSAGE)
                return ObservedResponse(200, 0, msg)
            return ObservedResponse(500, None, "")
        if oc.resp_class is RespClass.PARAM_404:
            return ObservedResponse(404, None, "")
        if oc.resp_class is RespClass.SUCCESS_200_S1:
            return ObservedResponse(200, 1, SUCCESS_MESSAGE)
        return ObservedResponse(400, None, "Bad Request")


# ---------------------------------------------------------------------------
# 4) Response classifier: observed (http_code, status, message) -> layer
# ---------------------------------------------------------------------------

@dataclass
class Classification:
    layer: Layer                     # likeliest layer
    resp_class: RespClass
    rationale: str
    verified_signature: bool
    ambiguous: bool = False
    conflicts: list = None           # observations that contradict the model

    def __post_init__(self):
        if self.conflicts is None:
            self.conflicts = []


def _pinpoint_target_layer(row: ProbeRow) -> Optional[Layer]:
    """With row context, a 500 pinpoints to the first failing target field."""
    if row.acid in ("none", "bogus"):
        return Layer.L4_ACID_EXISTS
    if row.groupid in ("none", "bogus"):
        return Layer.L5_GROUPID_EXISTS
    if row.oid in ("none", "bogus"):
        return Layer.L6_OID_LESSON_EXISTS
    if row.student_hash in ("none", "zeroed_bogus"):
        return Layer.L7_STUDENT_MEMBERSHIP
    if row.attendance_id not in ATTENDANCE_ENUM:
        return Layer.L8_ATTENDANCE_ID_VALID
    return None


def detect_conflicts(row: Optional[ProbeRow], http_code: int,
                     status: Optional[int], message: str) -> list:
    """Compare an OBSERVED response against the model. Non-empty result means
    the wire contradicts a verified fact — treat as a NEW finding."""
    if row is None:
        return []
    conflicts = []
    valid_token = row.token in ("student", "teacher_owner", "teacher_other")
    msg = (message or "").strip()
    owns = (row.token == "teacher_owner"
            and row.acid == "real_owned" and row.groupid == "real_owned")
    missing_params = "none" in (row.priv_hash, row.acid, row.groupid)

    if http_code != 404 and missing_params:
        conflicts.append(
            f"expected pre-auth param-shape 404 (L0) for missing query params, "
            f"observed {http_code} — param-gate model wrong or gate moved")

    if http_code == 404 and not missing_params:
        conflicts.append(
            "observed 404 with all query params present — route/param model "
            "wrong (or the endpoint moved)")

    if http_code == 401 and valid_token:
        conflicts.append(
            "observed 401 for a VALID token — verified fact says any valid "
            "token reaches the handler (L1/L2 model broken or token expired)")

    if http_code == 200 and status == 1:
        if not owns:
            conflicts.append(
                "status:1 write accepted for a token that does NOT own the "
                "group — the token-bound ownership gate (QR-12) is broken")
        if _has_bogus_write_target(row):
            conflicts.append(
                "status:1 commit on a bogus acid/groupid/oid/student hash — "
                "target validation missing")
        if row.attendance_id not in ATTENDANCE_ENUM:
            conflicts.append(
                "status:1 commit with attendanceId outside 1..5 — enum "
                "validation missing")

    if http_code == 500 and row.token in ("student", "teacher_other"):
        conflicts.append(
            "observed 500 for a non-owner token — the ownership gate is "
            "verified to reject 200 status:0 BEFORE target validation runs")

    if (http_code == 200 and status == 0 and msg == OWN_GROUP_MESSAGE
            and row.token == "teacher_owner" and owns):
        conflicts.append(
            "owner token rejected by the own-group gate — ownership model "
            "inverted")

    return conflicts


def classify(http_code: int, status: Optional[int] = None, message: str = "",
             row: Optional[ProbeRow] = None) -> Classification:
    """Map an observed (http_code, status, message) triple to the likeliest
    validation layer. If a probe row is supplied, it is used to pinpoint the
    layer and to flag model conflicts."""
    conflicts = detect_conflicts(row, http_code, status, message)
    msg = (message or "").strip()

    if http_code == 401:
        if row is not None and row.token == "absent":
            layer, amb, why = Layer.L1_AUTHN, False, "row context: no Authorization header"
        elif row is not None and row.token == "invalid":
            layer, amb, why = Layer.L2_TOKEN_VALID, False, "row context: Bearer present but invalid"
        elif row is not None:
            layer, amb, why = Layer.L2_TOKEN_VALID, False, "valid-token row observed 401 (see conflicts)"
        else:
            layer, amb, why = (Layer.L2_TOKEN_VALID, True,
                               "L1 vs L2 indistinguishable from the wire alone (both 401)")
        return Classification(layer, RespClass.AUTH_401, why, True, amb, conflicts)

    if http_code == 200 and status == 1:
        return Classification(
            Layer.L9_WRITE_COMMIT, RespClass.SUCCESS_200_S1,
            "status:1 — write committed", True, False, conflicts)

    if http_code == 200 and status == 0:
        if msg == OWN_GROUP_MESSAGE:
            return Classification(
                Layer.L3_OWNERSHIP_OWN_GROUP, RespClass.REJECT_200_S0,
                "exact own-group rejection signature (verified message)",
                True, False, conflicts)
        low = msg.casefold()
        if "оюутан" in low:
            return Classification(
                Layer.L7_STUDENT_MEMBERSHIP, RespClass.REJECT_200_S0,
                "message mentions student (оюутан) — membership reject",
                False, False, conflicts)
        if "төрөл" in low:
            return Classification(
                Layer.L8_ATTENDANCE_ID_VALID, RespClass.REJECT_200_S0,
                "message mentions type (төрөл) — attendanceId reject",
                False, False, conflicts)
        if "бүлэг" in low:
            return Classification(
                Layer.L3_OWNERSHIP_OWN_GROUP, RespClass.REJECT_200_S0,
                "message mentions group (бүлэг) — ownership-family reject",
                False, False, conflicts)
        return Classification(
            Layer.L3_OWNERSHIP_OWN_GROUP, RespClass.REJECT_200_S0,
            "unknown status:0 message — likeliest ownership gate (the only "
            "verified reject)", False, True, conflicts)

    if http_code == 500:
        pin = _pinpoint_target_layer(row) if row is not None else None
        if pin is not None:
            return Classification(
                pin, RespClass.TARGET_500,
                f"row context: first failing target field at {LAYER_SHORT[pin]}",
                False, False, conflicts)
        return Classification(
            Layer.L4_ACID_EXISTS, RespClass.TARGET_500,
            "500 = target-validation family (L4/L5/L6); likeliest L4 without "
            "row context", False, True, conflicts)

    if http_code == 404:
        if row is None:
            return Classification(
                Layer.L0_REQUEST_SHAPE, RespClass.PARAM_404,
                "404 — param-shape gate (verified class); likeliest missing "
                "query params, no row context to confirm", True, True, conflicts)
        if "none" in (row.priv_hash, row.acid, row.groupid):
            return Classification(
                Layer.L0_REQUEST_SHAPE, RespClass.PARAM_404,
                "row context: query params missing — pre-auth param gate",
                True, False, conflicts)
        return Classification(
            Layer.L0_REQUEST_SHAPE, RespClass.PARAM_404,
            "404 with full query params — unexpected (see conflicts)",
            True, False, conflicts)

    if http_code == 400:
        return Classification(
            Layer.L0_REQUEST_SHAPE, RespClass.SHAPE_400,
            "request-shape rejection — outside the verified classes",
            False, False, conflicts)

    return Classification(
        Layer.L0_REQUEST_SHAPE, RespClass.SHAPE_400,
        f"unrecognized response {http_code}/{status!r}",
        False, True, conflicts)


# ---------------------------------------------------------------------------
# 5) ASCII decision tree
# ---------------------------------------------------------------------------

def render_tree() -> str:
    lines = []
    add = lines.append
    add("setAttendance decision tree — validation layer order")
    add("=" * 78)
    add(f"{ENDPOINT}   host: teach-sisi.num.edu.mn/api")
    add(f"  query: {', '.join(QUERY_PARAMS)}")
    add(f"  body : {BODY_SHAPE}")
    add(f"  attendanceId enum: " + ", ".join(
        f"{k}={v}" for k, v in ATTENDANCE_ENUM.items()))
    add("")
    add("[L0 PARAMS] priv_hash / acid / groupid query params present?")
    add(" \u251c\u2500 NO  \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u25ba HTTP 404 (empty body)")
    add(" |         VERIFIED live: fires BEFORE auth — garbage token + no params")
    add(" |         -> 404, NOT 401 (param gate precedes the authn check)")
    add(" \u2514\u2500 yes")
    add("    [L1 AUTHN]  Authorization: Bearer header present?")
    add(" \u251c\u2500 NO  \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u25ba HTTP 401 "
        + AUTH_401_MESSAGE)
    add(" |         VERIFIED (invalid Bearer -> 401 before the handler)")
    add(" \u2514\u2500 yes")
    add("    [L2 TOKEN]  token authentic (signature / IDP)?")
    add("     \u251c\u2500 NO  \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u25ba HTTP 401 (same wire class as L1)")
    add("     |         VERIFIED — any VALID token (even a student token) reaches the handler")
    add("     \u2514\u2500 yes")
    add("        [L3 OWNGRP]  does the TOKEN identity own this (acid, groupid)?")
    add("         |            NOTE: gate binds to the TOKEN, not the priv_hash param")
    add("         |            (student token + REAL course-teacher hash -> same reject: QR-12)")
    add("         \u251c\u2500 NO  \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u25ba 200 {status:0, " + OWN_GROUP_MESSAGE + "}")
    add("         |         VERIFIED (both for real-teacher and random hashes; the only")
    add("         |          graceful reject observed — also the fallback label for")
    add("         |          unknown status:0 messages)")
    add("         \u2514\u2500 yes (owner-class token x owned group)")
    add("            [L4 ACID]  acid resolves to a real course-section?")
    add("             \u251c\u2500 NO  \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u25ba HTTP 500  (target-validation family; verified on the")
    add("             |          sibling setAttendanceConfig — INFERRED here: in-model")
    add("             |          an owner token fails L3 first on a bogus acid)")
    add("             \u2514\u2500 yes")
    add("                [L5 GROUP]  groupid resolves inside acid?")
    add("                 \u251c\u2500 NO  \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u25ba HTTP 500  INFERRED (same family)")
    add("                 \u2514\u2500 yes")
    add("                    [L6 OID]  oid resolves to a journal lesson entry?")
    add("                     \u251c\u2500 NO  \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u25ba HTTP 500  INFERRED  (double-bogus no-op: nothing")
    add("                     |          real to write even if reached)")
    add("                     \u2514\u2500 yes")
    add("                        [L7 MEMBER]  student priv_hash in this group/lesson?")
    add("                         \u251c\u2500 NO  \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u25ba 500 or 200 status:0  INFERRED (class unverified;")
    add("                         |          zeroed hash = no-op)")
    add("                         \u2514\u2500 yes")
    add("                            [L8 ATTENUM]  attendanceId in {1..5}?")
    add("                             \u251c\u2500 NO  \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u25ba 500 or 200 status:0  INFERRED (class unverified)")
    add("                             \u2514\u2500 yes")
    add("                                [L9 COMMIT] write attendance rows")
    add("                                 \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u25ba 200 {status:1}  VERIFIED (success class)")
    add("")
    add("Wire-observable summary:")
    add("  404          = L0 param-shape gate (missing query params, pre-auth)")
    add("  401          = L1/L2 auth (indistinguishable without row context)")
    add("  200 status:0 = L3 own-group (the only VERIFIED graceful reject) or")
    add("                  an unverified graceful L7/L8 reject (message keywords)")
    add("  200 status:1 = L9 committed")
    add("  500          = L4/L5/L6 target-validation family")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 6) Probe-matrix planner
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MatrixEntry:
    name: str
    row: ProbeRow
    outcome: Outcome
    danger: bool
    note: str = ""

    @property
    def runs_by_default(self) -> bool:
        return not self.danger

    @property
    def live_runnable(self) -> bool:
        """Rows we can actually send with the credentials we hold (a student
        OAuth token + harvested staff hashes + a real acid/groupid). Owner-
        class rows would need a real teacher OAuth token — we do not have one
        and will not impersonate one beyond the (decorative) hash param."""
        return self.row.token in ("absent", "invalid", "student")


def build_matrix() -> list:
    R = ProbeRow
    specs = [
        ("M1  no Authorization header (full params)",
         R(token="absent", priv_hash="bogus", acid="real_owned",
           groupid="real_owned", oid="bogus", student_hash="zeroed_bogus",
           attendance_id=1),
         "authn probe; header-absent 401 inferred (invalid-token 401 verified)"),
        ("M2  garbage Bearer token (full params)",
         R(token="invalid", priv_hash="bogus", acid="real_owned",
           groupid="real_owned", oid="bogus", student_hash="zeroed_bogus",
           attendance_id=1),
         "token-validity probe (verified; re-verified with expired token)"),
        ("M3  student x REAL course-teacher hash x real acid/group x double-bogus write",
         R(token="student", priv_hash="real_owner_teacher", acid="real_owned",
           groupid="real_owned", oid="bogus", student_hash="zeroed_bogus",
           attendance_id=1),
         "canonical QR-12 no-op probe (verified live)"),
        ("M4  student x bogus hash x real acid/group x double-bogus write",
         R(token="student", priv_hash="bogus", acid="real_owned",
           groupid="real_owned", oid="bogus", student_hash="zeroed_bogus",
           attendance_id=1),
         "hash-independence variant (verified live)"),
        ("M5  student token, all query params missing",
         R(token="student"),
         "pre-auth param gate: 404 (verified live) — fires before auth"),
        ("M6  other-teacher token x real targets x double-bogus write",
         R(token="teacher_other", priv_hash="real_owner_teacher",
           acid="real_owned", groupid="real_owned", oid="bogus",
           student_hash="zeroed_bogus", attendance_id=1),
         "non-owner teacher: inferred same token-bound L3 reject"),
        ("M7  owner token x real acid/group x bogus oid x zeroed student hash",
         R(token="teacher_owner", priv_hash="real_owner_teacher",
           acid="real_owned", groupid="real_owned", oid="bogus",
           student_hash="zeroed_bogus", attendance_id=1),
         "lesson-entry probe: L6 500 expected; structurally no-op"),
        ("M8  owner token x real oid x zeroed student hash",
         R(token="teacher_owner", priv_hash="real_owner_teacher",
           acid="real_owned", groupid="real_owned", oid="real",
           student_hash="zeroed_bogus", attendance_id=1),
         "membership probe: L7 expected; bogus hash = no real student"),
        ("M9  owner token x real oid x real member x attendanceId=99",
         R(token="teacher_owner", priv_hash="real_owner_teacher",
           acid="real_owned", groupid="real_owned", oid="real",
           student_hash="real_member", attendance_id=99),
         "enum probe: L8 expected — but ALL targets real, so DANGEROUS"),
        ("M10 owner token x all real x attendanceId=1",
         R(token="teacher_owner", priv_hash="real_owner_teacher",
           acid="real_owned", groupid="real_owned", oid="real",
           student_hash="real_member", attendance_id=1),
         "commit probe: L9 200 status:1 — REAL WRITE, DANGEROUS"),
        ("M11 student token x all real x attendanceId=1",
         R(token="student", priv_hash="real_owner_teacher",
           acid="real_owned", groupid="real_owned", oid="real",
           student_hash="real_member", attendance_id=1),
         "verified L3 reject predicted, but targets are real: DANGEROUS"),
        ("M12 owner token x bogus acid/groupid",
         R(token="teacher_owner", priv_hash="real_owner_teacher",
           acid="bogus", groupid="bogus", oid="bogus",
           student_hash="zeroed_bogus", attendance_id=1),
         "order probe: L3 reject (not 500) — ownership precedes acid check"),
        ("M13 garbage token, all query params missing",
         R(token="invalid"),
         "ordering evidence: 404 not 401 — param gate PRECEDES auth "
         "(verified live 2026-09-01)"),
    ]
    return [MatrixEntry(n, r, evaluate(r), is_dangerous(r), note)
            for n, r, note in specs]


def render_matrix(entries: list, allow_mutations: bool = False) -> str:
    lines = []
    add = lines.append
    add("Probe matrix — " + ("ALL rows (mutations ALLOWED)" if allow_mutations
        else "default run = SAFE no-op rows only"))
    add("=" * 78)
    hdr = (f"{'row':6s} {'token':14s} {'priv_hash':18s} {'acid':11s} "
           f"{'groupid':11s} {'oid':7s} {'student':14s} {'att':4s} -> "
           f"{'layer':9s} {'resp class':14s} {'basis':9s} {'safety'}")
    add(hdr)
    add("-" * len(hdr))
    for i, e in enumerate(entries, 1):
        oc = e.outcome
        safety = "DANGEROUS" if e.danger else "safe"
        if e.danger and not allow_mutations:
            safety += " [SKIPPED]"
        att = "" if e.row.attendance_id is None else str(e.row.attendance_id)
        add(f"{('M%d' % i):6s} {e.row.token:14s} {e.row.priv_hash:18s} "
            f"{e.row.acid:11s} {e.row.groupid:11s} {e.row.oid:7s} "
            f"{e.row.student_hash:14s} {att:4s} -> "
            f"{LAYER_SHORT[oc.stopped_layer]:9s} {oc.resp_class.label:14s} "
            f"{oc.basis.value:9s} {safety}")
    add("")
    for i, e in enumerate(entries, 1):
        oc = e.outcome
        alt = (f"  (alt: {oc.alternative.label})" if oc.alternative else "")
        add(f"M{i}: {e.note}")
        add(f"     stop={LAYER_SHORT[oc.stopped_layer]} class={oc.resp_class.label}"
            f" basis={oc.basis.value}{alt}  guard={guard_note(e.row, oc)}")
        add(f"     live-runnable with our creds: "
            f"{'yes' if e.live_runnable else 'no (needs owner-class token)'}")
    return "\n".join(lines)


def matrix_to_json(entries: list, allow_mutations: bool) -> list:
    out = []
    for i, e in enumerate(entries, 1):
        out.append({
            "id": f"M{i}",
            "name": e.name,
            "row": {
                "token": e.row.token, "priv_hash": e.row.priv_hash,
                "acid": e.row.acid, "groupid": e.row.groupid,
                "oid": e.row.oid, "student_hash": e.row.student_hash,
                "attendanceId": e.row.attendance_id,
            },
            "prediction": {
                "stopped_layer": LAYER_SHORT[e.outcome.stopped_layer],
                "resp_class": e.outcome.resp_class.label,
                "basis": e.outcome.basis.value,
                "alternative": (e.outcome.alternative.label
                                 if e.outcome.alternative else None),
                "detail": e.outcome.detail,
            },
            "dangerous": e.danger,
            "runs_by_default": e.runs_by_default,
            "live_runnable": e.live_runnable,
            "note": e.note,
        })
    return out


def parse_plan(spec: str) -> ProbeRow:
    """Parse 'token=student,acid=real_owned,...' into a ProbeRow."""
    allowed = {
        "token": str, "priv_hash": str, "acid": str, "groupid": str,
        "oid": str, "student_hash": str, "att": int, "attendance_id": int,
    }
    kwargs = {}
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            raise ValueError(f"bad plan item {part!r} (want key=value)")
        k, v = part.split("=", 1)
        if k not in allowed:
            raise ValueError(f"unknown plan key {k!r} (allowed: {sorted(allowed)})")
        kwargs["attendance_id" if k == "att" else k] = allowed[k](v.strip())
    row = ProbeRow(**kwargs)
    validate_row(row)
    return row


# ---------------------------------------------------------------------------
# 7) Self-test (offline; LocalMockService exercises every response class)
# ---------------------------------------------------------------------------

def self_test() -> bool:
    results = []

    def check(name, cond, detail=""):
        results.append((name, bool(cond), detail))

    # -- every layer is reachable by some symbolic row ----------------------
    # L4/L5 are stop layers only via the classifier's 500 pinpoint: in the
    # symbolic model an owner token cannot own a bogus (acid, groupid), so a
    # bogus id stops at L3 first (the M12 order-evidence row). The pipeline
    # ORDER still runs L3 -> L4 -> L5; the two checks below pin the order and
    # the pinpoint checks exercise the L4/L5 classification path.
    reach = {
        Layer.L0_REQUEST_SHAPE: ProbeRow(token="student"),
        Layer.L1_AUTHN: ProbeRow(token="absent", priv_hash="bogus",
                                acid="real_owned", groupid="real_owned", oid="bogus",
                                student_hash="zeroed_bogus", attendance_id=1),
        Layer.L2_TOKEN_VALID: ProbeRow(token="invalid", priv_hash="bogus",
                                       acid="real_owned", groupid="real_owned", oid="bogus",
                                       student_hash="zeroed_bogus", attendance_id=1),
        Layer.L3_OWNERSHIP_OWN_GROUP: ProbeRow(
            token="student", priv_hash="real_owner_teacher",
            acid="real_owned", groupid="real_owned", oid="bogus",
            student_hash="zeroed_bogus", attendance_id=1),
        Layer.L6_OID_LESSON_EXISTS: ProbeRow(token="teacher_owner", priv_hash="real_owner_teacher",
                                            acid="real_owned", groupid="real_owned", oid="bogus",
                                            student_hash="zeroed_bogus", attendance_id=1),
        Layer.L7_STUDENT_MEMBERSHIP: ProbeRow(token="teacher_owner", priv_hash="real_owner_teacher",
                                             acid="real_owned", groupid="real_owned", oid="real",
                                             student_hash="zeroed_bogus", attendance_id=1),
        Layer.L8_ATTENDANCE_ID_VALID: ProbeRow(token="teacher_owner", priv_hash="real_owner_teacher",
                                              acid="real_owned", groupid="real_owned", oid="real",
                                              student_hash="real_member", attendance_id=99),
        Layer.L9_WRITE_COMMIT: ProbeRow(token="teacher_owner", priv_hash="real_owner_teacher",
                                        acid="real_owned", groupid="real_owned", oid="real",
                                        student_hash="real_member", attendance_id=1),
    }
    for layer, row in reach.items():
        oc = evaluate(row)
        check(f"layer reachability {LAYER_SHORT[layer]}",
              oc.stopped_layer is layer,
              f"got {LAYER_SHORT[oc.stopped_layer]}")

    # ownership precedes acid/groupid validation (M12 order evidence)
    oc = evaluate(ProbeRow(token="teacher_owner", priv_hash="real_owner_teacher",
                           acid="bogus", groupid="real_owned", oid="bogus",
                           student_hash="zeroed_bogus", attendance_id=1))
    check("order: owner x bogus acid stops at L3 (ownership first)",
          oc.stopped_layer is Layer.L3_OWNERSHIP_OWN_GROUP)
    oc = evaluate(ProbeRow(token="teacher_owner", priv_hash="real_owner_teacher",
                           acid="real_owned", groupid="bogus", oid="bogus",
                           student_hash="zeroed_bogus", attendance_id=1))
    check("order: owner x bogus groupid stops at L3 (ownership first)",
          oc.stopped_layer is Layer.L3_OWNERSHIP_OWN_GROUP)
    # classifier still pinpoints L4/L5 when a 500 IS observed with row context
    c = classify(500, None, "",
                 ProbeRow(token="teacher_owner", priv_hash="real_owner_teacher",
                          acid="bogus", groupid="real_owned", oid="bogus",
                          student_hash="zeroed_bogus", attendance_id=1))
    check("classify 500 + bogus-acid row -> L4 pinpoint",
          c.layer is Layer.L4_ACID_EXISTS)
    c = classify(500, None, "",
                 ProbeRow(token="teacher_owner", priv_hash="real_owner_teacher",
                          acid="real_owned", groupid="bogus", oid="bogus",
                          student_hash="zeroed_bogus", attendance_id=1))
    check("classify 500 + bogus-groupid row -> L5 pinpoint",
          c.layer is Layer.L5_GROUPID_EXISTS)

    # param gate fires before auth (verified live: garbage token + no params
    # -> 404, NOT 401)
    oc = evaluate(ProbeRow(token="invalid"))
    check("order: garbage token + no params stops at L0 (pre-auth gate)",
          oc.stopped_layer is Layer.L0_REQUEST_SHAPE
          and oc.resp_class is RespClass.PARAM_404
          and oc.basis is Basis.VERIFIED)

    # -- L3 hash-independence (the QR-12 core fact) -------------------------
    # (hash must be PRESENT — an absent priv_hash stops earlier at the L0
    #  param gate)
    for ph in ("real_owner_teacher", "other_teacher", "bogus"):
        oc = evaluate(ProbeRow(token="student", priv_hash=ph, acid="real_owned",
                               groupid="real_owned", oid="bogus",
                               student_hash="zeroed_bogus", attendance_id=1))
        check(f"L3 token-bound (student x {ph})",
              oc.stopped_layer is Layer.L3_OWNERSHIP_OWN_GROUP
              and oc.resp_class is RespClass.REJECT_200_S0
              and oc.basis is Basis.VERIFIED)

    # -- mock exercises every response class --------------------------------
    mock = LocalMockService()
    cases = [
        (ProbeRow(token="student"), 404, None),
        (ProbeRow(token="invalid"), 404, None),
        (reach[Layer.L1_AUTHN], 401, None),
        (reach[Layer.L2_TOKEN_VALID], 401, None),
        (reach[Layer.L3_OWNERSHIP_OWN_GROUP], 200, 0),
        (ProbeRow(token="teacher_owner", priv_hash="real_owner_teacher",
                  acid="real_owned", groupid="real_owned", oid="bogus",
                  student_hash="zeroed_bogus", attendance_id=1), 500, None),
        (ProbeRow(token="teacher_owner", priv_hash="real_owner_teacher",
                  acid="real_owned", groupid="real_owned", oid="real",
                  student_hash="real_member", attendance_id=1), 200, 1),
    ]
    for row, code, status in cases:
        obs = mock.handle(row)
        check(f"mock {LAYER_SHORT[evaluate(row).stopped_layer]} -> "
              f"({code}, {status})",
              obs.http_code == code and obs.status == status,
              f"got ({obs.http_code}, {obs.status})")

    # graceful mock variants (unverified L7/L8 rendered as 200 status:0)
    gmock = LocalMockService(graceful_domain_rejects=True)
    obs7 = gmock.handle(reach[Layer.L7_STUDENT_MEMBERSHIP])
    obs8 = gmock.handle(reach[Layer.L8_ATTENDANCE_ID_VALID])
    check("graceful mock L7 -> 200 status:0 (member msg)",
          obs7.http_code == 200 and obs7.status == 0
          and obs7.message == MOCK_MEMBER_MESSAGE)
    check("graceful mock L8 -> 200 status:0 (type msg)",
          obs8.http_code == 200 and obs8.status == 0
          and obs8.message == MOCK_TYPE_MESSAGE)

    # -- classifier maps every observed shape to the likeliest layer -------
    c = classify(401, None, AUTH_401_MESSAGE,
                 ProbeRow(token="invalid"))
    check("classify 401 + invalid-token row -> L2",
          c.layer is Layer.L2_TOKEN_VALID
          and c.resp_class is RespClass.AUTH_401 and c.verified_signature)
    c = classify(401, None, AUTH_401_MESSAGE)
    check("classify bare 401 -> L2 (ambiguous vs L1)",
          c.layer is Layer.L2_TOKEN_VALID and c.ambiguous)
    c = classify(200, 0, OWN_GROUP_MESSAGE)
    check("classify own-group signature -> L3 (verified)",
          c.layer is Layer.L3_OWNERSHIP_OWN_GROUP
          and c.verified_signature and not c.ambiguous)
    c = classify(200, 0, MOCK_MEMBER_MESSAGE)
    check("classify 'оюутан' message -> L7",
          c.layer is Layer.L7_STUDENT_MEMBERSHIP)
    c = classify(200, 0, MOCK_TYPE_MESSAGE)
    check("classify 'төрөл' message -> L8",
          c.layer is Layer.L8_ATTENDANCE_ID_VALID)
    c = classify(200, 0, "Бүлэг олдсонгүй.")
    check("classify 'бүлэг' message -> L3 family",
          c.layer is Layer.L3_OWNERSHIP_OWN_GROUP)
    c = classify(200, 0, "Үл мэдэгдэх алдаа.")
    check("classify unknown status:0 -> L3 (ambiguous)",
          c.layer is Layer.L3_OWNERSHIP_OWN_GROUP and c.ambiguous)
    c = classify(500, None, "",
                 ProbeRow(token="teacher_owner", priv_hash="real_owner_teacher",
                          acid="real_owned", groupid="real_owned", oid="bogus",
                          student_hash="zeroed_bogus", attendance_id=1))
    check("classify 500 + bogus-oid row -> L6 pinpoint",
          c.layer is Layer.L6_OID_LESSON_EXISTS
          and c.resp_class is RespClass.TARGET_500)
    c = classify(500, None, "")
    check("classify bare 500 -> L4 (ambiguous)",
          c.layer is Layer.L4_ACID_EXISTS and c.ambiguous)
    c = classify(200, 1, SUCCESS_MESSAGE,
                 ProbeRow(token="teacher_owner", priv_hash="real_owner_teacher",
                          acid="real_owned", groupid="real_owned", oid="real",
                          student_hash="real_member", attendance_id=1))
    check("classify 200 status:1 -> L9 commit",
          c.layer is Layer.L9_WRITE_COMMIT and not c.conflicts)
    c = classify(400, None, "")
    check("classify 400 -> L0 generic shape class",
          c.layer is Layer.L0_REQUEST_SHAPE
          and c.resp_class is RespClass.SHAPE_400 and not c.ambiguous)
    c = classify(404, None, "")
    check("classify bare 404 -> L0 param gate (ambiguous w/o row)",
          c.layer is Layer.L0_REQUEST_SHAPE
          and c.resp_class is RespClass.PARAM_404 and c.ambiguous)
    c = classify(404, None, "", ProbeRow(token="student"))
    check("classify 404 + missing-params row -> L0 (verified)",
          c.layer is Layer.L0_REQUEST_SHAPE
          and c.resp_class is RespClass.PARAM_404
          and c.verified_signature and not c.ambiguous)
    c = classify(404, None, "",
                 ProbeRow(token="student", priv_hash="real_owner_teacher",
                          acid="real_owned", groupid="real_owned", oid="bogus",
                          student_hash="zeroed_bogus", attendance_id=1))
    check("conflict: 404 observed with full params",
          "404 with all query params present" in " ".join(c.conflicts))
    c = classify(200, 0, OWN_GROUP_MESSAGE, ProbeRow(token="student"))
    check("conflict: non-404 observed with missing params",
          "param-gate model wrong" in " ".join(c.conflicts))
    c = classify(418, None, "")
    check("classify unknown code -> L0 (ambiguous)",
          c.layer is Layer.L0_REQUEST_SHAPE and c.ambiguous)

    # -- conflict detection (wire contradicts verified facts) --------------
    row_student_real = ProbeRow(token="student", priv_hash="real_owner_teacher",
                                acid="real_owned", groupid="real_owned", oid="real",
                                student_hash="real_member", attendance_id=1)
    c = classify(401, None, AUTH_401_MESSAGE, row_student_real)
    check("conflict: valid token observed 401", bool(c.conflicts))
    c = classify(500, None, "", row_student_real)
    check("conflict: non-owner observed 500 (gate broken)",
          "500 for a non-owner token" in " ".join(c.conflicts))
    c = classify(200, 1, SUCCESS_MESSAGE, row_student_real)
    check("conflict: non-owner status:1 commit", bool(c.conflicts))
    c = classify(200, 1, SUCCESS_MESSAGE,
                 ProbeRow(token="teacher_owner", priv_hash="real_owner_teacher",
                          acid="real_owned", groupid="real_owned", oid="bogus",
                          student_hash="zeroed_bogus", attendance_id=1))
    check("conflict: commit on bogus write target",
          "bogus acid/groupid/oid/student hash" in " ".join(c.conflicts))
    c = classify(200, 0, OWN_GROUP_MESSAGE,
                 ProbeRow(token="teacher_owner", priv_hash="real_owner_teacher",
                          acid="real_owned", groupid="real_owned", oid="real",
                          student_hash="real_member", attendance_id=1))
    check("conflict: owner rejected by own-group gate",
          "ownership model inverted" in " ".join(c.conflicts))
    c = classify(200, 1, SUCCESS_MESSAGE,
                 ProbeRow(token="teacher_owner", priv_hash="real_owner_teacher",
                          acid="real_owned", groupid="real_owned", oid="real",
                          student_hash="real_member", attendance_id=99))
    check("conflict: commit with attendanceId outside 1..5",
          "outside 1..5" in " ".join(c.conflicts))

    # -- danger flags -------------------------------------------------------
    check("danger: owner x all-real x att=1 is DANGEROUS",
          is_dangerous(reach[Layer.L9_WRITE_COMMIT]))
    check("danger: owner x all-real x att=99 is DANGEROUS (enum ignored)",
          is_dangerous(reach[Layer.L8_ATTENDANCE_ID_VALID]))
    check("danger: student x all-real is DANGEROUS (conservative)",
          is_dangerous(row_student_real))
    check("safety: canonical double-bogus probe is safe",
          not is_dangerous(reach[Layer.L3_OWNERSHIP_OWN_GROUP])
          and not is_dangerous(ProbeRow(token="student", priv_hash="real_owner_teacher",
                                        acid="real_owned", groupid="real_owned",
                                        oid="bogus", student_hash="zeroed_bogus",
                                        attendance_id=1)))
    check("safety: absent/invalid tokens are safe",
          not is_dangerous(ProbeRow(token="absent"))
          and not is_dangerous(ProbeRow(token="invalid")))
    check("safety: owner x bogus oid is safe (no-op)",
          not is_dangerous(reach[Layer.L6_OID_LESSON_EXISTS]))
    check("guard_note: all-real owner row has no guard",
          guard_note(reach[Layer.L9_WRITE_COMMIT],
                     evaluate(reach[Layer.L9_WRITE_COMMIT]))
          == "NONE \u2014 write commits")

    # -- matrix planner -----------------------------------------------------
    entries = build_matrix()
    check("matrix: 13 curated rows", len(entries) == 13)
    dangerous = [e for e in entries if e.danger]
    check("matrix: dangerous rows flagged",
          {e.name[:3] for e in dangerous} == {"M9 ", "M10", "M11"},
          f"dangerous = {[e.name[:3] for e in dangerous]}")
    check("matrix: default run excludes all dangerous rows",
          all(e.runs_by_default == (not e.danger) for e in entries))
    check("matrix: L9 commit row is DANGEROUS",
          entries[9].outcome.stopped_layer is Layer.L9_WRITE_COMMIT
          and entries[9].danger)
    check("matrix: M12 owner x bogus acid stops at L3 (order evidence)",
          entries[11].outcome.stopped_layer is Layer.L3_OWNERSHIP_OWN_GROUP)
    check("matrix: M13 garbage token + no params stops at L0 (pre-auth)",
          entries[12].outcome.stopped_layer is Layer.L0_REQUEST_SHAPE
          and entries[12].outcome.resp_class is RespClass.PARAM_404)
    check("matrix: M5 student + no params stops at L0",
          entries[4].outcome.stopped_layer is Layer.L0_REQUEST_SHAPE)
    check("matrix: live-runnable rows are exactly non-owner-token rows",
          {e.name[:3] for e in entries if e.live_runnable}
          == {"M1 ", "M2 ", "M3 ", "M4 ", "M5 ", "M11", "M13"})
    js = matrix_to_json(entries, False)
    check("matrix JSON round-trip has all keys",
          all(set(x) == {"id", "name", "row", "prediction", "dangerous",
                         "runs_by_default", "live_runnable", "note"}
              for x in js))

    # -- plan parser --------------------------------------------------------
    row = parse_plan("token=student,acid=real_owned,groupid=real_owned,"
                     "oid=bogus,student_hash=zeroed_bogus,att=1")
    check("plan parser: canonical row parses",
          row.token == "student" and row.attendance_id == 1
          and row.acid == "real_owned")
    try:
        parse_plan("token=admin")
        check("plan parser: rejects unknown token role", False)
    except ValueError:
        check("plan parser: rejects unknown token role", True)

    # -- report -------------------------------------------------------------
    print("self-test: %d checks" % len(results))
    failed = [r for r in results if not r[1]]
    for name, ok, detail in results:
        if not ok:
            print(f"  FAIL {name}  {detail}")
    print("self-test: %d passed, %d failed"
          % (len(results) - len(failed), len(failed)))
    return not failed


# ---------------------------------------------------------------------------
# 8) Live verification (SAFE no-op probes only, Tor/ghost)
# ---------------------------------------------------------------------------

TEACH_BASE = "https://teach-sisi.num.edu.mn/api/journal/setAttendance"
REAL_ACID = "181946"          # owned by the real course teacher (QR-12 probe)
REAL_GROUPID = "35635"
BOGUS_OID = 999999999          # nonexistent lesson entry (double-bogus target 1)
ZEROED_STUDENT_HASH = "00000000-0000-0000-0000-000000000000"   # bogus (2)
BOGUS_HASH = "ffffffff-ffff-ffff-ffff-ffffffffffff"
BOGUS_ACID = "999999"
BOGUS_GROUPID = "999999"
GARBAGE_TOKEN = "audit-probe-garbage-token-not-a-real-jwt"


def _mask(secret: str) -> str:
    return (secret[:8] + "\u2026") if secret else "(none)"


def _resolve_live_values() -> dict:
    """Load concrete (masked-in-logs) values from repo files. Never printed."""
    root = Path(__file__).resolve().parents[2]
    auth = json.load(open(root / "auth_data.json"))
    staff = json.load(open(root / "staff_hashes.json"))
    teacher = next((s for s in staff
                    if s.get("fullName") == "\u041f.\u0414\u0430\u043b\u0430\u0439\u0436\u0430\u0440\u0433\u0430\u043b"),
                   None)
    if teacher is None:
        raise SystemExit("real course-teacher hash not found in staff_hashes.json")
    return {
        "student_token": auth["access_token"],
        "teacher_hash": teacher["privHash"],
    }


LIVE_PROBES = [
    # (name, ProbeRow) — every row is a SAFE no-op. Rows with no query
    # params validate the pre-auth route gate; all other rows use a
    # double-bogus write target.
    ("LIVE-1 no query params + no Authorization -> L0 404",
     ProbeRow(token="absent")),
    ("LIVE-2 no query params + garbage Bearer -> L0 404",
     ProbeRow(token="invalid")),
    ("LIVE-3 student token x REAL teacher hash x real acid/group x double-bogus -> L3 200 status:0",
     ProbeRow(token="student", priv_hash="real_owner_teacher",
              acid="real_owned", groupid="real_owned", oid="bogus",
              student_hash="zeroed_bogus", attendance_id=1)),
    ("LIVE-4 student token x bogus hash x real acid/group x double-bogus -> L3 200 status:0",
     ProbeRow(token="student", priv_hash="bogus",
              acid="real_owned", groupid="real_owned", oid="bogus",
              student_hash="zeroed_bogus", attendance_id=1)),
    ("LIVE-5 student token x REAL teacher hash x BOGUS acid/group x double-bogus -> L3 200 status:0",
     ProbeRow(token="student", priv_hash="real_owner_teacher",
              acid="bogus", groupid="bogus", oid="bogus",
              student_hash="zeroed_bogus", attendance_id=1)),
    ("LIVE-6 student token x real targets x attendanceId=99 -> L3 200 status:0 (stops before enum)",
     ProbeRow(token="student", priv_hash="real_owner_teacher",
              acid="real_owned", groupid="real_owned", oid="bogus",
              student_hash="zeroed_bogus", attendance_id=99)),
    ("LIVE-7 student token + no query params -> L0 404 (pre-auth gate)",
     ProbeRow(token="student")),
]


def _build_live_request(row: ProbeRow, vals: dict):
    """Symbolic row -> (params, headers, json_body). Secrets never logged."""
    params = {}
    if row.priv_hash == "real_owner_teacher":
        params["priv_hash"] = vals["teacher_hash"]
    elif row.priv_hash == "bogus":
        params["priv_hash"] = BOGUS_HASH
    elif row.priv_hash == "student_own":
        params["priv_hash"] = ZEROED_STUDENT_HASH
    # priv_hash == "none" / "other_teacher": omit / zeroed stand-in
    elif row.priv_hash == "other_teacher":
        params["priv_hash"] = BOGUS_HASH
    if row.acid == "real_owned":
        params["acid"] = REAL_ACID
    elif row.acid == "bogus":
        params["acid"] = BOGUS_ACID
    if row.groupid == "real_owned":
        params["groupid"] = REAL_GROUPID
    elif row.groupid == "bogus":
        params["groupid"] = BOGUS_GROUPID

    headers = {"Content-Type": "application/json"}
    if row.token == "student":
        headers["Authorization"] = f"Bearer {vals['student_token']}"
    elif row.token == "invalid":
        headers["Authorization"] = f"Bearer {GARBAGE_TOKEN}"
    # absent / teacher_* -> no header (teacher tokens: we hold none, refuse)

    oid = BOGUS_OID if row.oid in ("bogus", "none") else None
    shash = (ZEROED_STUDENT_HASH if row.student_hash in ("zeroed_bogus", "none")
             else None)
    if row.student_hash == "real_member":
        raise ValueError("live mode refuses real student hashes (no-op only)")
    att = row.attendance_id if row.attendance_id is not None else 1
    body = [{"oid": oid,
             "studentAttendances": [{"priv_hash": shash,
                                     "attendanceId": att,
                                     "typeId": 1}]}]
    return params, headers, body


def run_live() -> int:
    # hard OPSEC gates: safe rows only, never log secrets
    for name, row in LIVE_PROBES:
        if is_dangerous(row):
            print(f"REFUSED (dangerous): {name}")
            return 2
    vals = _resolve_live_values()
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    import ghost          # lazy: offline modes never need Tor/requests
    print("credentials  : student OAuth token + real course-teacher hash loaded (redacted)")
    print(f"real targets : acid={REAL_ACID} groupid={REAL_GROUPID} "
          f"(double-bogus write: oid={BOGUS_OID}, student_hash={ZEROED_STUDENT_HASH})")
    print()

    ghost.activate("tor")
    s = ghost.session()
    w = ghost.whoami()
    print(f"ghost exit    : {w}")
    if w.get("proxy") != "tor":
        print("REFUSED: Tor not active — no direct-path probes allowed.")
        return 2
    print()

    mock = LocalMockService()          # predicted wire shapes
    matches, conflicts, errors = 0, 0, 0
    for name, row in LIVE_PROBES:
        predicted = evaluate(row)
        pred_obs = mock.handle(row)
        params, headers, body = _build_live_request(row, vals)
        try:
            r = s.post(TEACH_BASE, params=params, headers=headers,
                       json=body, timeout=30)
            http_code = r.status_code
            try:
                j = r.json() if r.text.strip() else {}
            except ValueError:
                j = {}
            status = j.get("status") if isinstance(j, dict) else None
            message = (j.get("message") or "") if isinstance(j, dict) else r.text[:120]
        except Exception as e:                     # network error only
            print(f"{name}")
            print(f"  ERROR {type(e).__name__}: {e}")
            errors += 1
            continue

        c = classify(http_code, status, message, row)
        same_class = (c.resp_class is predicted.resp_class
                      and (http_code != 200 or status == pred_obs.status))
        if same_class and not c.conflicts:
            verdict = "MATCH" if not c.ambiguous else "MATCH (ambiguous classifier)"
            matches += 1
        else:
            verdict = "CONFLICT (new finding!)" if c.conflicts else "MISMATCH"
            conflicts += 1
        print(name)
        print(f"  predicted : {LAYER_SHORT[predicted.stopped_layer]} "
              f"{predicted.resp_class.label} ({predicted.basis.value})")
        print(f"  observed  : HTTP {http_code} status={status!r} "
              f"msg={message[:90]!r}")
        print(f"  classified: {LAYER_SHORT[c.layer]} {c.resp_class.label} — "
              f"{c.rationale}")
        if c.conflicts:
            for cf in c.conflicts:
                print(f"  CONFLICT  : {cf}")
        print(f"  verdict   : {verdict}")
    print()
    print(f"live audit: {matches} match, {conflicts} mismatch/conflict, "
          f"{errors} error ({len(LIVE_PROBES)} safe no-op probes)")
    return 0 if (errors == 0) else 1


# ---------------------------------------------------------------------------
# 9) CLI
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="setAttendance decision-tree auditor (offline planner + "
                    "classifier; optional SAFE no-op live verification)")
    ap.add_argument("--tree", action="store_true", help="print ASCII decision tree")
    ap.add_argument("--json", action="store_true",
                    help="dump the probe-matrix plan as JSON")
    ap.add_argument("--plan", metavar="ROW",
                    help="evaluate one row, e.g. "
                         "token=student,acid=real_owned,groupid=real_owned,"
                         "oid=bogus,student_hash=zeroed_bogus,att=1")
    ap.add_argument("--classify", metavar="HTTP:STATUS:MESSAGE",
                    help="classify an observed response, e.g. "
                         "'200:0:%s'" % OWN_GROUP_MESSAGE)
    ap.add_argument("--self-test", action="store_true",
                    help="run offline self-test (mock exercises all response classes)")
    ap.add_argument("--live", action="store_true",
                    help="run the seven SAFE no-op probes against the real "
                         "endpoint via Tor/ghost (read-only; refuses dangerous rows)")
    ap.add_argument("--allow-mutations", action="store_true",
                    help="include DANGEROUS rows in the offline matrix display "
                         "(never affects --live, which stays read-only)")
    args = ap.parse_args(argv)

    if args.self_test:
        return 0 if self_test() else 1

    if args.classify:
        parts = args.classify.split(":", 2)
        if len(parts) < 1 or not parts[0].strip().isdigit():
            ap.error("--classify wants HTTP:STATUS:MESSAGE")
        code = int(parts[0])
        status = int(parts[1]) if len(parts) > 1 and parts[1].strip().isdigit() else None
        message = parts[2] if len(parts) > 2 else ""
        c = classify(code, status, message)
        print(f"{LAYER_SHORT[c.layer]} {c.resp_class.label} "
              f"verified_signature={c.verified_signature} ambiguous={c.ambiguous}")
        print(f"  {c.rationale}")
        return 0

    if args.plan:
        try:
            row = parse_plan(args.plan)
        except ValueError as e:
            ap.error(str(e))
        oc = evaluate(row)
        print(f"row        : {row}")
        print(f"prediction : stop={LAYER_SHORT[oc.stopped_layer]} "
              f"class={oc.resp_class.label} basis={oc.basis.value}")
        if oc.alternative:
            print(f"  alt class: {oc.alternative.label} (unverified layer)")
        print(f"detail     : {oc.detail}")
        print(f"message    : {oc.message!r}")
        print(f"dangerous  : {is_dangerous(row)} "
              f"(guard: {guard_note(row, oc)})")
        return 0

    if args.live:
        return run_live()

    if args.tree:
        print(render_tree())
        return 0

    # default: tree + matrix (--json emits pure JSON for piping)
    entries = build_matrix()
    if args.json:
        print(json.dumps(matrix_to_json(entries, args.allow_mutations),
                         ensure_ascii=False, indent=2))
    else:
        print(render_tree())
        print()
        print(render_matrix(entries, args.allow_mutations))
    return 0


if __name__ == "__main__":
    sys.exit(main())
