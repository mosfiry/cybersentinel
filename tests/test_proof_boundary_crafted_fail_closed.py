"""B3-C5 second-pass attacker review (Session 61): crafted-proof fail-closed.

The Session 58/59/60 batteries proved that a proof resigned with the
in-process secret (the established structural threat model) is rejected
whenever a mandatory binding is missing. This battery closes the adjacent
class: a crafted typed proof with a MALFORMED structure must produce a
deterministic, classified rejection from verify() and
validate_against_mission() — never an unclassified ValueError/TypeError
escaping the registry execution boundary or the TOCTOU mission gate — and
the TOCTOU gate must re-check the proof's own validity window, which until
now was enforced only at verify() (registry) and not at the mission gate.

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
    mission = runtime.create("request", "objective", plan, completion_criteria=[{"criterion_id": "goal"}], request_id="req-61")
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


def test_verify_rejects_resigned_proof_with_malformed_created_at(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = _resign(_derive(mission), created_at="not-a-timestamp")
    ok, reason, code = ExecutionAuthorizationProof.verify(proof, name="status", argument=None)
    assert ok is False
    assert code == RejectionCode.PROOF_INVALID.value
    assert "malformed" in reason


def test_verify_rejects_resigned_proof_with_malformed_expires_at(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = _resign(_derive(mission), expires_at="")
    ok, reason, code = ExecutionAuthorizationProof.verify(proof, name="status", argument=None)
    assert ok is False
    assert code == RejectionCode.PROOF_INVALID.value
    assert "malformed" in reason


def test_verify_rejects_malformed_caller_moment(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = _derive(mission)
    ok, reason, code = ExecutionAuthorizationProof.verify(proof, name="status", argument=None, at="garbage-moment")
    assert ok is False
    assert code == RejectionCode.PROOF_INVALID.value
    assert "malformed" in reason


def test_crafted_owner_direct_proof_with_malformed_window_is_classified(tmp_path):
    mission = _mission(_runtime(tmp_path))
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
        "created_at": "garbage",
    })
    forged = _resign(ExecutionAuthorizationProof.from_dict(base))
    ok, reason, code = ExecutionAuthorizationProof.verify(forged, name="status", argument=None)
    # The malformed-window guard fires before the OWNER_DIRECT completeness
    # check: a crafted proof is rejected structurally, never by exception.
    assert ok is False
    assert code == RejectionCode.PROOF_INVALID.value
    assert "malformed" in reason


def test_mission_gate_rejects_proof_whose_window_elapsed_after_derivation(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = _resign(
        _derive(mission),
        created_at=(datetime.now(timezone.utc) - timedelta(seconds=500)).isoformat(),
        expires_at=(datetime.now(timezone.utc) - timedelta(seconds=100)).isoformat(),
    )
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, mission, plan_identity=verified_mission_plan_identity(mission))
    assert ok is False
    assert code == RejectionCode.PROOF_EXPIRED.value


def test_mission_gate_rejects_malformed_window_deterministically(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = _resign(_derive(mission), created_at="junk")
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, mission, plan_identity=verified_mission_plan_identity(mission))
    assert ok is False
    assert code == RejectionCode.PROOF_INVALID.value
    assert "malformed" in reason


def test_mission_gate_without_plan_object_fails_closed(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = _derive(mission)
    mission.plan = None
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, mission, plan_identity=verified_mission_plan_identity(mission))
    assert ok is False
    assert code == RejectionCode.PLAN_MISMATCH.value


def test_valid_proof_still_passes_both_gates(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = _derive(mission)
    ok_v, reason_v, _ = ExecutionAuthorizationProof.verify(proof, name="status", argument=None, mission_id=mission.mission_id, request_id=mission.request_id, run_id=str(mission.progress["model_run_id"]))
    assert ok_v, reason_v
    ok, reason, _ = ExecutionAuthorizationProof.validate_against_mission(proof, mission, plan_identity=verified_mission_plan_identity(mission))
    assert ok, reason


@pytest.mark.parametrize("mutation", [{"created_at": "junk"}, {"expires_at": None}])
def test_no_unclassified_exception_escapes_any_gate(tmp_path, mutation):
    mission = _mission(_runtime(tmp_path))
    proof = _resign(_derive(mission), **mutation)
    gates = (
        lambda: ExecutionAuthorizationProof.verify(proof, name="status", argument=None),
        lambda: ExecutionAuthorizationProof.validate_against_mission(proof, mission, plan_identity=verified_mission_plan_identity(mission)),
    )
    for gate in gates:
        ok, reason, code = gate()
        assert ok is False
        assert code in {RejectionCode.PROOF_INVALID.value, RejectionCode.PROOF_EXPIRED.value}


def test_proof_boundary_crafted_guard_drift_guard():
    src = inspect.getsource(ep_module)
    assert "timestamps are malformed" in src
    # The bare plan-identity fallback (unclassified AttributeError) is gone.
    assert "pass\n    return mission.plan.fingerprint" not in src
    # The TOCTOU gate re-checks the proof window at both gates.
    assert src.count("execution proof expired") >= 2
    assert src.count("try:\n            expired = proof.is_expired(at=at)") == 2
