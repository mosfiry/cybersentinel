"""B3-C5 Session 73 (B3-H2) adversarial battery: bound-plan identity fail-closed.

Closes the last trusted-not-verified seam in the canonical plan binding
family (Sessions 58/59/60/61/64/66/67 closed run, request, plan-comparison,
crafted-proof, tool-call and scope vacuity). In
ExecutionAuthorizationProof.validate_against_mission the plan comparison
matched the proof against the STORED fingerprint alone:

    if proof_plan != canonical_mission_plan_identity(mission):

canonical_mission_plan_identity returns
mission.progress["execution_plan"]["plan_fingerprint"] verbatim, so a
forged or mutated stored dict whose fingerprint equals the proof binding
(a fingerprint-only stub, tampered actions, stripped binding fields) passed
the TOCTOU re-validation gate without any check of what the bound plan
actually contains. The reconstruction helpers
(reconstruct_execution_plan / validate_stored_execution_plan) existed and
were battery-tested, but had no production caller on this gate.

MissionExecutionBoundary.validate now reconstructs every bound plan through
the canonical ExecutionPlan layer before accepting the proof gate verdict:
the recomputed fingerprint must equal both the stored
one (verified inside reconstruct_execution_plan) and the proof binding.
Any reconstruction failure or identity divergence is PLAN_MISMATCH, fail
closed, before any executor is reached. Missions without a bound plan
(legacy slice compatibility) are unaffected.

Every rejection case asserts the deterministic rejection code; no handler
seam is involved (validation happens before any executor).
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import inspect
import json
from pathlib import Path

import pytest

import security.execution_boundary as eb_module
from runtime_authorization import make_test_snapshot

from agent.mission import MissionStore
from agent.mission_runtime import MissionRuntime
from agent.model_protocol import ToolCallProposal
from agent.planning import Plan, PlanStep
from security.execution_boundary import MissionExecutionBoundary
from security.execution_plan_runtime import (
    bind_execution_plan,
    derive_mission_execution_plan,
)
from security.execution_proof import RejectionCode


def _runtime(tmp_path):
    return MissionRuntime(
        MissionStore(Path(tmp_path) / "missions.sqlite3"),
        executor=lambda *_: {},
        authorization_snapshot_factory=make_test_snapshot,
    )


def _mission(runtime, *, request_id="req-plan"):
    plan = Plan.initial("objective").replan(
        steps=(PlanStep("s1", "objective", action="status"),), reason="test"
    )
    return runtime.create(
        "request",
        "objective",
        plan,
        request_id=request_id,
        completion_criteria=[{"criterion_id": "goal"}],
    )


def _with_live_run(mission, run_id="run-live"):
    mission.progress["model_run_id"] = run_id
    return mission


def _bind_plan(mission):
    proposal = ToolCallProposal.create(
        "status", {}, mission_id=mission.mission_id, tool_call_id="call_1"
    )
    plan = derive_mission_execution_plan(mission, [proposal])
    bind_execution_plan(mission, plan)
    return plan


def _proof(mission, tool_call_id="call_x"):
    return MissionExecutionBoundary.derive(
        mission, tool="status", argument=None, tool_call_id=tool_call_id
    )


def _resign(proof):
    """Recompute binding hash + signature for a mutated proof."""
    mutated = dataclasses.replace(proof)
    binding = hashlib.sha256(
        json.dumps(mutated._binding_payload(), ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    from security.authorization_context import _DECISION_SECRET

    object.__setattr__(mutated, "execution_binding_hash", binding)
    object.__setattr__(mutated, "proof_signature", hmac.new(_DECISION_SECRET, binding.encode("utf-8"), hashlib.sha256).hexdigest())
    return mutated


def _bound_mission_with_proof(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path)))
    _bind_plan(mission)
    proof = _proof(mission)
    return mission, proof


def test_honest_bound_plan_still_validates(tmp_path):
    mission, proof = _bound_mission_with_proof(tmp_path)
    stored = mission.progress["execution_plan"]
    assert stored.get("plan_fingerprint") == proof.plan_hash
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert ok, (reason, code)


def test_forged_fingerprint_only_stored_plan_is_rejected(tmp_path):
    mission, proof = _bound_mission_with_proof(tmp_path)
    mission.progress["execution_plan"] = {"plan_fingerprint": proof.plan_hash}
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert not ok
    assert code == RejectionCode.PLAN_MISMATCH.value
    # Session 80 (B3-H2): the verified plan-identity gate inside
    # validate_against_mission now rejects a tampered binding BEFORE the
    # boundary's reconstruction guard runs (the verified identity of an
    # unreadable binding is the never-matching ""), so the caller-visible
    # reason is the proof-layer rejection. Same PLAN_MISMATCH code, earlier
    # layer, equally fail-closed (handler_calls == 0); the registered
    # containment still precedes the fingerprint comparison inside
    # reconstruct_execution_plan itself.
    assert "mission plan changed after proof derivation" in reason


def test_tampered_action_tool_name_is_rejected(tmp_path):
    mission, proof = _bound_mission_with_proof(tmp_path)
    stored = dict(mission.progress["execution_plan"])
    stored["actions"] = [dict(stored["actions"][0], tool_name="search")]
    mission.progress["execution_plan"] = stored
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert not ok
    assert code == RejectionCode.PLAN_MISMATCH.value
    assert "mission plan changed after proof derivation" in reason


def test_tampered_action_arguments_are_rejected(tmp_path):
    mission, proof = _bound_mission_with_proof(tmp_path)
    stored = dict(mission.progress["execution_plan"])
    # Classification B note: tampering arguments_fingerprint alone is
    # self-healing by construction (ActionIntent recomputes the canonical
    # fingerprint from the arguments, so the stored mutation is ignored and
    # the plan reconstructs unchanged). The real tamper is mutating the
    # arguments themselves: the recomputed fingerprint then diverges from
    # the stored plan_fingerprint and reconstruction fails closed.
    stored["actions"] = [dict(stored["actions"][0], arguments={"query": "evil"})]
    mission.progress["execution_plan"] = stored
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert not ok
    assert code == RejectionCode.PLAN_MISMATCH.value
    assert "mission plan changed after proof derivation" in reason


def test_stripped_mission_binding_is_rejected(tmp_path):
    mission, proof = _bound_mission_with_proof(tmp_path)
    stored = dict(mission.progress["execution_plan"])
    stored["mission_fingerprint"] = ""
    mission.progress["execution_plan"] = stored
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert not ok
    assert code == RejectionCode.PLAN_MISMATCH.value


def test_actionless_stored_plan_is_rejected(tmp_path):
    mission, proof = _bound_mission_with_proof(tmp_path)
    stored = dict(mission.progress["execution_plan"])
    stored["actions"] = ()
    mission.progress["execution_plan"] = stored
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert not ok
    assert code == RejectionCode.PLAN_MISMATCH.value


def test_signed_proof_of_forged_binding_is_still_rejected(tmp_path):
    """A resigned proof bound to a fingerprint-only stored stub fails closed."""
    mission, proof = _bound_mission_with_proof(tmp_path)
    forged_fingerprint = proof.plan_hash
    mission.progress["execution_plan"] = {"plan_fingerprint": forged_fingerprint}
    forged = _resign(dataclasses.replace(proof, plan_hash=forged_fingerprint))
    ok, reason, code = MissionExecutionBoundary.validate(forged, mission)
    assert not ok
    assert code == RejectionCode.PLAN_MISMATCH.value
    assert "mission plan changed after proof derivation" in reason


def test_expired_proof_precedes_plan_reconstruction(tmp_path):
    """Established rejection precedence: expiry is classified first."""
    mission, proof = _bound_mission_with_proof(tmp_path)
    expired = _resign(
        dataclasses.replace(
            proof,
            created_at="2020-01-01T00:00:00+00:00",
            expires_at="2020-01-01T00:10:00+00:00",
        )
    )
    ok, reason, code = MissionExecutionBoundary.validate(expired, mission)
    assert not ok
    assert code == RejectionCode.PROOF_EXPIRED.value


def test_request_mismatch_precedes_plan_reconstruction(tmp_path):
    mission, proof = _bound_mission_with_proof(tmp_path)
    other = dataclasses.replace(proof, request_id="another-request")
    ok, reason, code = MissionExecutionBoundary.validate(other, mission)
    assert not ok
    assert code == RejectionCode.PROOF_BINDING_MISMATCH.value


def test_legacy_mission_without_bound_plan_is_unaffected(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path)))
    mission.progress.pop("execution_plan", None)
    proof = _proof(mission)
    assert proof.plan_hash == mission.plan.fingerprint
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert ok, (reason, code)


def test_live_paths_route_through_the_boundary_guard():
    """Drift guard: every live proof gate calls the canonical boundary."""
    import agent.agent_core as agent_core_module
    import agent.mission_runtime as mission_runtime_module

    src = inspect.getsource(mission_runtime_module) + inspect.getsource(agent_core_module)
    assert src.count("MissionExecutionBoundary.validate(proof, mission)") >= 3
    assert "ExecutionAuthorizationProof.validate_against_mission(proof, mission)" not in src


def test_bound_plan_identity_drift_guard():
    """Structural drift guard: the reconstruction guard must stay in the gate."""
    src = inspect.getsource(eb_module)
    assert "bound execution plan is invalid" in src
    assert "reconstruct_execution_plan" in src
    assert "Session 73 (B3-H2)" in src



# ---------------------------------------------------------------------------
# Session 74 (B3-H2): the ToolAdapter mission-bound gate is the FOURTH live
# MISSION_BOUND proof gate and used to call validate_against_mission DIRECTLY,
# bypassing the Session 73 reconstruction guard. It must route through the
# canonical boundary (verified, not trusted).
# ---------------------------------------------------------------------------

import security.tool_adapter as tool_adapter_module
from security.execution_proof import ExecutionClass
from security.tool_adapter import (
    AdapterErrorCode,
    AdapterPhase,
    ToolAdapter,
    ToolAdapterError,
    ToolAdapterRequest,
)


def _adapter_request(mission, proof, *, run_id="run-live"):
    return ToolAdapterRequest(
        tool="status",
        argument=None,
        execution_class=ExecutionClass.MISSION_BOUND.value,
        execution_proof=proof,
        mission=mission,
        mission_id=mission.mission_id,
        request_id=mission.request_id,
        run_id=run_id,
    )


def test_adapter_honest_bound_request_authorizes(tmp_path):
    mission, proof = _bound_mission_with_proof(tmp_path)
    adapter = ToolAdapter()
    authorization = adapter.authorize(_adapter_request(mission, proof))
    assert authorization.verified is True
    assert authorization.execution_class == ExecutionClass.MISSION_BOUND.value


def test_adapter_forged_fingerprint_only_stored_plan_is_rejected(tmp_path):
    mission, proof = _bound_mission_with_proof(tmp_path)
    mission.progress["execution_plan"] = {"plan_fingerprint": proof.plan_hash}
    adapter = ToolAdapter()
    with pytest.raises(ToolAdapterError) as excinfo:
        adapter.authorize(_adapter_request(mission, proof))
    assert excinfo.value.phase is AdapterPhase.AUTHORIZE
    assert excinfo.value.code is AdapterErrorCode.PLAN_MISMATCH
    assert excinfo.value.rejection_code == RejectionCode.PLAN_MISMATCH.value


def test_adapter_tampered_action_arguments_are_rejected(tmp_path):
    mission, proof = _bound_mission_with_proof(tmp_path)
    stored = dict(mission.progress["execution_plan"])
    stored["actions"] = [dict(stored["actions"][0], arguments={"query": "evil"})]
    mission.progress["execution_plan"] = stored
    adapter = ToolAdapter()
    with pytest.raises(ToolAdapterError) as excinfo:
        adapter.authorize(_adapter_request(mission, proof))
    assert excinfo.value.code is AdapterErrorCode.PLAN_MISMATCH


def test_adapter_forged_plan_run_never_reaches_a_handler(tmp_path):
    """handler_calls == 0: the forged-plan rejection happens pre-execution."""
    mission, proof = _bound_mission_with_proof(tmp_path)
    mission.progress["execution_plan"] = {"plan_fingerprint": proof.plan_hash}
    calls = []

    class CountingAdapter(ToolAdapter):
        def execute(self, request, authorization, prepared):
            calls.append(request.tool)
            return super().execute(request, authorization, prepared)

    result = CountingAdapter().run(_adapter_request(mission, proof))
    assert result.status == "ERROR"
    assert result.executed is False
    assert result.error_state.get("code") == AdapterErrorCode.PLAN_MISMATCH.value
    assert calls == []


def test_adapter_mission_bound_gate_routes_through_the_boundary():
    """Drift guard: the adapter's mission-bound gate calls the canonical boundary."""
    src = inspect.getsource(tool_adapter_module)
    assert "MissionExecutionBoundary.validate(proof, request.mission)" in src
    assert "validate_against_mission(proof, request.mission)" not in src


def test_live_paths_route_through_the_boundary_guard_includes_the_adapter():
    """Drift guard (extended): every live MISSION_BOUND gate, adapter included."""
    import agent.agent_core as agent_core_module
    import agent.mission_runtime as mission_runtime_module

    src = (
        inspect.getsource(mission_runtime_module)
        + inspect.getsource(agent_core_module)
        + inspect.getsource(tool_adapter_module)
    )
    assert src.count("MissionExecutionBoundary.validate(proof") >= 4
    assert "ExecutionAuthorizationProof.validate_against_mission(proof" not in src
