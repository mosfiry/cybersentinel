"""B3-C5 second-pass attacker review (Session 63): bounded proof validity window.

The Session 61 battery proved that a crafted (resigned with the in-process
secret, the established structural threat model) proof with a MALFORMED
window is rejected deterministically, and that the TOCTOU mission gate
re-checks expiry. This battery closes the adjacent class: a captured or
crafted proof whose window is WELL-FORMED but far wider than anything the
system ever issues (expiry alone never catches it while it is still valid)
must be rejected with a classified rejection from verify() and
validate_against_mission(), and derive() must clamp the minted window so an
inflated ttl_seconds argument can never buy a longer replay horizon.

Every rejection case is derivation/validation-side: no tool handler is ever
reached.
"""

from __future__ import annotations
from security.execution_plan_runtime import verified_mission_plan_identity  # Session 80 (B3-H2) migration: direct gate calls must pass the verified plan identity

import hashlib
import hmac
import inspect
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import security.execution_proof as ep_module
from runtime_authorization import make_test_snapshot

from agent.mission import MissionStore
from agent.mission_runtime import MissionRuntime
from agent.planning import Plan, PlanStep
from security.execution_proof import (
    MAX_PROOF_VALIDITY_SECONDS,
    PROOF_TTL_SECONDS,
    ExecutionAuthorizationProof,
    RejectionCode,
)
from security.mission_authorization import MissionAuthorizationSnapshot


def _runtime(tmp_path):
    return MissionRuntime(
        MissionStore(Path(tmp_path) / "missions.sqlite3"),
        executor=lambda *_: {},
        authorization_snapshot_factory=make_test_snapshot,
    )


def _mission(runtime, action="status"):
    plan = Plan.initial("objective").replan(
        steps=(PlanStep("s1", "objective", action=action),), reason="test"
    )
    mission = runtime.create("request", "objective", plan, completion_criteria=[{"criterion_id": "goal"}], request_id="req-63")
    mission.progress["model_run_id"] = "run-live"
    return mission


def _snapshot_of(mission):
    return MissionAuthorizationSnapshot.from_dict(dict(mission.authorization_snapshot or {}))


def _derive(mission, **overrides):
    kwargs = dict(
        execution_class="MISSION_BOUND",
        mission_id=mission.mission_id,
        request_id=mission.request_id,
        tool="status",
        argument=None,
        snapshot=_snapshot_of(mission),
        tool_call_id="call_x",
        run_id=str(mission.progress["model_run_id"]),
        plan_hash=mission.plan.fingerprint,
        scope=mission.scope_snapshot,
        mission_status=mission.status.value,
        lifecycle_revision=len(mission.transitions),
    )
    kwargs.update(overrides)
    return ExecutionAuthorizationProof.derive(**kwargs)


def _owner_decision(tmp_path, monkeypatch, *, tool="status", argument=None, request_id="req-63-direct"):
    import security.owner_policy as owner_policy
    from security.authorization import authorize_tool
    from security.authorization_context import AuthorizationContext

    monkeypatch.setattr(owner_policy, "STATE_PATH", tmp_path / "owner-policy.json")
    evidence = owner_policy._issue_evidence("username_password", request_id, "proof")
    context = AuthorizationContext(request_id=request_id, owner_evidence=evidence, policy_snapshot=owner_policy.capture_policy_snapshot(request_id, evidence))
    return authorize_tool([tool, argument], context=context)


def _resign(proof, **changes):
    """Re-sign a mutated proof with the in-process secret (structural threat model)."""
    data = proof.to_dict()
    data.update(changes)
    forged = ExecutionAuthorizationProof.from_dict(data)
    object.__setattr__(forged, "execution_binding_hash", forged._computed_binding_hash())
    from security.authorization_context import _DECISION_SECRET
    signature = hmac.new(_DECISION_SECRET, forged.execution_binding_hash.encode("utf-8"), hashlib.sha256).hexdigest()
    object.__setattr__(forged, "proof_signature", signature)
    return forged


def _window_seconds(proof):
    from security.execution_proof import _parse
    return (_parse(proof.expires_at) - _parse(proof.created_at)).total_seconds()


def test_derive_clamps_inflated_ttl_argument(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = _derive(mission, ttl_seconds=10**9)
    assert _window_seconds(proof) <= MAX_PROOF_VALIDITY_SECONDS


def test_derive_clamps_inflated_ttl_for_owner_direct(tmp_path, monkeypatch):
    decision_bundle = _owner_decision(tmp_path, monkeypatch)
    proof = ExecutionAuthorizationProof.derive(
        execution_class="OWNER_DIRECT",
        mission_id="",
        request_id="req-63-direct",
        tool="status",
        argument=None,
        ttl_seconds=10**9,
        decision=decision_bundle.decision,
     tool_call_id="test:owner-call")
    assert _window_seconds(proof) <= MAX_PROOF_VALIDITY_SECONDS


def test_default_window_is_the_documented_ttl(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = _derive(mission)
    assert _window_seconds(proof) <= PROOF_TTL_SECONDS + 1


def test_verify_rejects_resigned_proof_with_year_long_window(tmp_path):
    mission = _mission(_runtime(tmp_path))
    now = datetime.now(timezone.utc)
    proof = _resign(
        _derive(mission),
        created_at=(now - timedelta(seconds=1)).isoformat(),
        expires_at=(now + timedelta(days=365)).isoformat(),
    )
    ok, reason, code = ExecutionAuthorizationProof.verify(proof, name="status", argument=None)
    assert ok is False
    assert code == RejectionCode.PROOF_INVALID.value
    assert "validity window exceeds the maximum" in reason


def test_verify_rejects_resigned_proof_just_over_the_cap(tmp_path):
    mission = _mission(_runtime(tmp_path))
    now = datetime.now(timezone.utc)
    proof = _resign(
        _derive(mission),
        created_at=(now - timedelta(seconds=1)).isoformat(),
        expires_at=(now + timedelta(seconds=MAX_PROOF_VALIDITY_SECONDS + 60)).isoformat(),
    )
    ok, reason, code = ExecutionAuthorizationProof.verify(proof, name="status", argument=None)
    assert ok is False
    assert code == RejectionCode.PROOF_INVALID.value
    assert "validity window exceeds the maximum" in reason


def test_mission_gate_rejects_year_long_window(tmp_path):
    mission = _mission(_runtime(tmp_path))
    now = datetime.now(timezone.utc)
    proof = _resign(
        _derive(mission),
        created_at=(now - timedelta(seconds=1)).isoformat(),
        expires_at=(now + timedelta(days=365)).isoformat(),
    )
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, mission, plan_identity=verified_mission_plan_identity(mission))
    assert ok is False
    assert code == RejectionCode.PROOF_INVALID.value
    assert "validity window exceeds the maximum" in reason


def test_mission_gate_rejects_window_just_over_the_cap(tmp_path):
    mission = _mission(_runtime(tmp_path))
    now = datetime.now(timezone.utc)
    proof = _resign(
        _derive(mission),
        created_at=(now - timedelta(seconds=1)).isoformat(),
        expires_at=(now + timedelta(seconds=MAX_PROOF_VALIDITY_SECONDS + 60)).isoformat(),
    )
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, mission, plan_identity=verified_mission_plan_identity(mission))
    assert ok is False
    assert code == RejectionCode.PROOF_INVALID.value
    assert "validity window exceeds the maximum" in reason


def test_crafted_owner_direct_year_long_window_is_classified(tmp_path):
    mission = _mission(_runtime(tmp_path))
    now = datetime.now(timezone.utc)
    base = _derive(mission).to_dict()
    base.update({
        "execution_class": "OWNER_DIRECT",
        "mission_id": "",
        "snapshot": {},
        "snapshot_hash": "",
        "snapshot_version": 0,
        "plan_hash": "",
        "run_id": "",
        "mission_status": "OWNER_DIRECT",
        "lifecycle_revision": 0,
        "created_at": (now - timedelta(seconds=1)).isoformat(),
        "expires_at": (now + timedelta(days=365)).isoformat(),
    })
    forged = _resign(ExecutionAuthorizationProof.from_dict(base))
    ok, reason, code = ExecutionAuthorizationProof.verify(forged, name="status", argument=None)
    # The window-cap guard fires before the OWNER_DIRECT completeness check:
    # a crafted proof is rejected structurally, never by exception.
    assert ok is False
    assert code == RejectionCode.PROOF_INVALID.value
    assert "validity window exceeds the maximum" in reason


def test_expiry_precedence_preserved_for_still_wide_expired_window(tmp_path):
    mission = _mission(_runtime(tmp_path))
    now = datetime.now(timezone.utc)
    proof = _resign(
        _derive(mission),
        created_at=(now - timedelta(seconds=800)).isoformat(),
        expires_at=(now - timedelta(seconds=700)).isoformat(),
    )
    ok, reason, code = ExecutionAuthorizationProof.verify(proof, name="status", argument=None)
    assert ok is False
    assert code == RejectionCode.PROOF_EXPIRED.value


def test_valid_default_window_still_passes_both_gates(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = _derive(mission)
    ok_v, reason_v, _ = ExecutionAuthorizationProof.verify(
        proof, name="status", argument=None,
        mission_id=mission.mission_id, request_id=mission.request_id,
        run_id=str(mission.progress["model_run_id"]),
    )
    assert ok_v, reason_v
    ok, reason, _ = ExecutionAuthorizationProof.validate_against_mission(proof, mission, plan_identity=verified_mission_plan_identity(mission))
    assert ok, reason


def test_proof_window_cap_drift_guard():
    src = inspect.getsource(ep_module)
    assert "MAX_PROOF_VALIDITY_SECONDS" in src
    # Both gates enforce the cap.
    assert src.count("execution proof validity window exceeds the maximum") == 2
    # derive() clamps the minted window for both execution classes.
    assert src.count("min(int(ttl_seconds), MAX_PROOF_VALIDITY_SECONDS)") == 2
    # Session 61 anchors are unchanged (both gates re-check the window).
    assert src.count("try:\n            expired = proof.is_expired(at=at)") == 2
