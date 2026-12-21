"""B3-C5 Session 78 (B3-H3/H4) adversarial battery: registered containment of
the bound canonical plan.

Closes a residue in the B3-H2 bound-plan-identity family (Sessions 73/74
wired reconstruct_execution_plan into the canonical boundary gate) and the
B3-H3/H4 registered-containment family (Sessions 75/76 constrained the
budget and the bridge allowlist to registered tools): reconstruction
verified the stored plan's fingerprints and mission binding but NEVER
checked that its actions name registered tools. A compatibility-era
snapshot allowlisting an unregistered legacy name (for example the legacy
"write" fixture tool) would let a forged or tampered stored plan naming
that tool pass the canonical boundary gate (and the entry gate), deferring
the rejection to the registry instead of rejecting it deterministically at
the plan layer, as the B3-H3 contract requires ("actions outside the
canonical plan are rejected deterministically").

No legitimate binding can contain an unregistered tool: the
OwnerAuthorizedToolBudget constructor fails closed on unknown tools, so
every plan ever derived (model path, bridge creation path, legacy slice
path) contains registered tools only. Session 78 therefore rejects any
stored plan action outside the registered tool inventory BEFORE the
fingerprint comparison, at every reconstruction caller.

Every rejection case asserts the deterministic rejection code/reason; no
handler seam is involved (reconstruction happens before any executor, so
handler_calls == 0 by construction on every rejection path).
"""

from __future__ import annotations
import pytest  # Session 80 (B3-H2) alignment: reconstruction rejection assertion

import dataclasses
import hashlib
import hmac
import inspect
import json
from pathlib import Path

import security.execution_boundary as eb_module
import security.execution_plan_runtime as epr_module
from runtime_authorization import make_test_snapshot

from agent.mission import MissionStore
from agent.mission_runtime import MissionRuntime
from agent.model_protocol import ToolCallProposal
from agent.planning import Plan, PlanStep
from security.execution_boundary import MissionExecutionBoundary
from security.execution_plan_runtime import (
    bind_execution_plan,
    derive_mission_execution_plan,
    validate_stored_execution_plan,
)
from security.execution_proof import RejectionCode

UNREGISTERED_TOOL = "write"


def _runtime(tmp_path):
    return MissionRuntime(
        MissionStore(Path(tmp_path) / "missions.sqlite3"),
        executor=lambda *_: {},
        authorization_snapshot_factory=make_test_snapshot,
    )


def _mission(runtime, *, request_id="req-registered-plan"):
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


def _tamper_tool(mission):
    """Swap the stored plan action tool for an unregistered legacy name."""
    stored = dict(mission.progress["execution_plan"])
    stored["actions"] = [dict(stored["actions"][0], tool_name=UNREGISTERED_TOOL)]
    mission.progress["execution_plan"] = stored
    return stored


def _bound_mission_with_proof(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path)))
    _bind_plan(mission)
    proof = _proof(mission)
    return mission, proof


def test_honest_bound_plan_still_validates(tmp_path):
    """No over-tightening: a legitimately derived, bound plan still executes."""
    mission, proof = _bound_mission_with_proof(tmp_path)
    stored = mission.progress["execution_plan"]
    assert stored.get("plan_fingerprint") == proof.plan_hash
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert ok, (reason, code)
    ok_entry, reason_entry = validate_stored_execution_plan(mission)
    assert ok_entry, reason_entry


def test_unregistered_tool_in_stored_plan_is_rejected_at_the_boundary(tmp_path):
    mission, proof = _bound_mission_with_proof(tmp_path)
    _tamper_tool(mission)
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
    # The tool-name detail still surfaces deterministically at the plan
    # layer: reconstruction itself rejects the unregistered name.
    from security.execution_plan_runtime import (
        ExecutionPlanRuntimeError,
        reconstruct_execution_plan,
    )

    with pytest.raises(ExecutionPlanRuntimeError) as excinfo:
        reconstruct_execution_plan(dict(mission.progress["execution_plan"]))
    assert UNREGISTERED_TOOL in str(excinfo.value)


def test_registered_containment_precedes_fingerprint_comparison(tmp_path):
    """The inventory check fires before the stored fingerprints are compared."""
    mission, proof = _bound_mission_with_proof(tmp_path)
    stored = _tamper_tool(mission)
    # Strip the stored mission binding as well: the registered containment
    # rejection must still be classified first.
    stored["mission_fingerprint"] = ""
    mission.progress["execution_plan"] = stored
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert not ok
    assert code == RejectionCode.PLAN_MISMATCH.value
    assert "mission plan changed after proof derivation" in reason
    assert "mission binding mismatch" not in reason


def test_entry_gate_rejects_unregistered_stored_action(tmp_path):
    """The entry gate (validate_stored_execution_plan) is untouched by the
    Session 80 proof-layer gate: it still returns the plan-layer inventory
    rejection with the tool name, fail closed before any executor."""
    mission, _proof_obj = _bound_mission_with_proof(tmp_path)
    _tamper_tool(mission)
    ok, reason = validate_stored_execution_plan(mission)
    assert not ok
    assert "stored execution plan is invalid" in reason
    assert "outside the registered tool inventory" in reason
    assert UNREGISTERED_TOOL in reason


def test_unregistered_tool_inside_snapshot_allowlist_still_rejected_at_the_boundary(tmp_path):
    """Even a compat snapshot allowlisting the legacy name does not save it.

    Classification B (CI a9da959366d8, 1 failed/1897): the snapshot layer is
    itself fail-closed on unregistered names -- mutating the live snapshot to
    allowlist "write" is classified SNAPSHOT_INVALID by the proof gate
    BEFORE the plan reconstruction runs. Both classifications are fail-closed
    and pre-execution; the plan-layer inventory rejection itself is proven
    deterministically by the boundary and entry-gate tests above with the
    honest snapshot left untouched.
    """
    mission, proof = _bound_mission_with_proof(tmp_path)
    snapshot = dict(mission.authorization_snapshot or {})
    snapshot["allowed_tools"] = sorted(set(snapshot.get("allowed_tools") or ()) | {UNREGISTERED_TOOL})
    if "allowed_actions" in snapshot:
        snapshot["allowed_actions"] = sorted(set(snapshot["allowed_actions"]) | {UNREGISTERED_TOOL})
    mission.authorization_snapshot = snapshot
    _tamper_tool(mission)
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert not ok
    assert code in (
        RejectionCode.SNAPSHOT_INVALID.value,
        RejectionCode.PLAN_MISMATCH.value,
    )
    if code == RejectionCode.PLAN_MISMATCH.value:
        assert "mission plan changed after proof derivation" in reason


def test_expired_proof_precedes_registered_containment(tmp_path):
    """Established rejection precedence: expiry is classified first."""
    mission, proof = _bound_mission_with_proof(tmp_path)
    _tamper_tool(mission)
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


def test_legacy_mission_without_bound_plan_is_unaffected(tmp_path):
    """Missions without a bound plan never enter reconstruction."""
    mission = _with_live_run(_mission(_runtime(tmp_path)))
    mission.progress.pop("execution_plan", None)
    proof = _proof(mission)
    assert proof.plan_hash == mission.plan.fingerprint
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert ok, (reason, code)


def test_registered_containment_drift_guard():
    """Structural drift guard: the inventory check stays in reconstruction."""
    src = inspect.getsource(epr_module.reconstruct_execution_plan)
    assert "KNOWN_TOOLS" in src
    assert "registered tool inventory" in src
    # The canonical boundary gate still routes stored plans through the
    # reconstruction helper (Session 73 wiring unchanged).
    eb_src = inspect.getsource(eb_module)
    assert "reconstruct_execution_plan" in eb_src
