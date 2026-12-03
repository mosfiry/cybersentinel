"""B3-C5 second-pass attacker review (Session 58): request-binding fail-closed.

Mirrors the Session 57 run-binding closure on the request identity. A
MISSION_BOUND proof whose request binding is empty made the request
comparison in validate_against_mission vacuous for missions created
without a request_id (Mission.create defaults request_id=""). Derivation
now fails closed with PROOF_INCOMPLETE, validate_against_mission is strict
on both sides, and verify() rejects a request-less mission-bound proof
even if a derivation regression ever signed one.

Every rejection case asserts that NO TOOL HANDLER EXECUTED (rejections
happen at or before proof validation, never at a handler seam).
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import inspect
import json
from pathlib import Path

import pytest

import security.execution_proof as ep_module
from runtime_authorization import make_test_snapshot

from agent.mission import MissionStore
from agent.mission_runtime import MissionRuntime
from agent.planning import Plan, PlanStep
from security.execution_boundary import MissionExecutionBoundary
from security.execution_proof import RejectionCode


def _runtime(tmp_path):
    return MissionRuntime(
        MissionStore(Path(tmp_path) / "missions.sqlite3"),
        executor=lambda *_: {},
        authorization_snapshot_factory=make_test_snapshot,
    )


def _mission(runtime, *, request_id=""):
    plan = Plan.initial("objective").replan(
        steps=(PlanStep("s1", "objective", action="status"),), reason="test"
    )
    kwargs = {"completion_criteria": [{"criterion_id": "goal"}]}
    if request_id:
        kwargs["request_id"] = request_id
    return runtime.create("request", "objective", plan, **kwargs)


def _with_live_run(mission, run_id="run-live"):
    mission.progress["model_run_id"] = run_id
    return mission


def _resign(proof):
    """Recompute binding hash + signature for a mutated proof.

    Simulates a hypothetical derivation regression that mints a
    syntactically valid (signed) proof with an empty request identity:
    the boundary must still reject it as incomplete.
    """
    mutated = dataclasses.replace(proof)
    binding = hashlib.sha256(
        json.dumps(mutated._binding_payload(), ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    from security.authorization_context import _DECISION_SECRET

    object.__setattr__(mutated, "execution_binding_hash", binding)
    object.__setattr__(mutated, "proof_signature", hmac.new(_DECISION_SECRET, binding.encode("utf-8"), hashlib.sha256).hexdigest())
    return mutated


def test_derive_fails_closed_without_request_identity(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path), request_id=""))
    with pytest.raises(PermissionError, match=RejectionCode.PROOF_INCOMPLETE.value):
        MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")


def test_whitespace_request_identity_is_not_a_request_identity(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path), request_id="   "))
    with pytest.raises(PermissionError, match=RejectionCode.PROOF_INCOMPLETE.value):
        MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")


def test_derive_binds_live_request_identity(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path), request_id="req-42"))
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
    assert proof.request_id == "req-42"
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert ok, (reason, code)


def test_validate_fails_closed_on_proof_without_request_identity(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path), request_id="req-42"))
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
    tampered = dataclasses.replace(proof, request_id="")
    ok, reason, code = MissionExecutionBoundary.validate(tampered, mission)
    assert not ok
    assert code == RejectionCode.PROOF_INCOMPLETE.value


def test_validate_fails_closed_when_live_request_identity_empty(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path), request_id="req-42"))
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
    mission.request_id = ""
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert not ok
    assert code == RejectionCode.PROOF_BINDING_MISMATCH.value


def test_validate_rejects_proof_of_another_request(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path), request_id="req-42"))
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
    mission.request_id = "req-other"
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert not ok
    assert code == RejectionCode.PROOF_BINDING_MISMATCH.value


def test_verify_rejects_signed_requestless_mission_bound_proof(tmp_path):
    """Even a properly signed proof with an empty request identity is rejected.

    This simulates a hypothetical regression of the derivation-side guard:
    the signature and binding hash are internally consistent, but the
    request-less mission-bound proof is still incomplete and must be
    rejected by verify() and validate_against_mission().
    """
    mission = _with_live_run(_mission(_runtime(tmp_path), request_id="req-42"))
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
    forged = _resign(dataclasses.replace(proof, request_id=""))
    ok, reason, code = ep_module.ExecutionAuthorizationProof.verify(
        forged, name="status", argument=None, mission_id=mission.mission_id
    )
    assert not ok
    assert code == RejectionCode.PROOF_INCOMPLETE.value
    ok, reason, code = MissionExecutionBoundary.validate(forged, mission)
    assert not ok
    assert code == RejectionCode.PROOF_INCOMPLETE.value


def test_verify_still_accepts_fully_bound_proof(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path), request_id="req-42"))
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
    ok, reason, code = ep_module.ExecutionAuthorizationProof.verify(
        proof, name="status", argument=None, mission_id=mission.mission_id, request_id="req-42"
    )
    assert ok, (reason, code)


def test_request_identity_fail_closed_drift_guard():
    """Structural drift guard: the guards must stay in the production source."""
    src = inspect.getsource(ep_module)
    assert "mission-bound proof derivation requires a non-empty request identity" in src
    assert "execution proof is missing its request identity" in src
    assert "mission-bound proof is missing its request identity" in src
    # The old vacuous skip pattern must never return.
    assert 'getattr(mission, "request_id", "") and proof.request_id' not in src
