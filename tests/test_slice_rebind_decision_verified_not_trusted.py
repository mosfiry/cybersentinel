"""B3-C5 Session 91 (B3-H2) adversarial battery: slice re-bind decision verified, not trusted.

Closes the last verbatim fingerprint-field trust read in the canonical plan
binding family. In MissionRuntime.run_slice the re-bind decision compared the
stored binding's plan_fingerprint FIELD with the freshly derived canonical
plan's fingerprint:

    if not isinstance(stored_plan, dict) or stored_plan.get("plan_fingerprint") != canonical_plan.plan_fingerprint:
        bind_execution_plan(mission, canonical_plan)

That is the exact anti-pattern Sessions 73/79/80 closed on the validation and
derivation sides: a tampered or forged stored binding that PRESERVED the
fingerprint field escaped re-binding to ground truth, and the verified
derivation-side identity (verified_mission_plan_identity) then returned "" so
no MISSION_BOUND proof could ever be minted for the mission. The entry
authorization gate (validate_stored_execution_plan inside
_mission_authorization) already contains every unreadable binding fail-closed
BEFORE the slice body runs, so the surface is latent (no live bypass, no
widening); this unit closes the surface itself, the same way Sessions 84/87
closed latent authority surfaces with no live caller.

Contract after the closure:

- the stored binding is re-bound to the freshly derived canonical plan unless
  it RECONSTRUCTS (content, registered containment, mission binding and plan
  fingerprints) to exactly that plan;
- any reconstruction failure re-binds to ground truth (never trust the field);
- an honest binding equal to the canonical plan is NOT re-bound (no history
  churn, no duplicate binding entries);
- nothing widens: the plan gate and every proof derivation use the freshly
  derived canonical_plan, never the stored dict.
"""

from __future__ import annotations

import inspect
from pathlib import Path

import agent.mission_runtime as mission_runtime_module
from agent.mission import MissionStore
from agent.mission_runtime import MissionRuntime
from agent.model_protocol import ToolCallProposal
from agent.planning import Plan, PlanStep
from runtime_authorization import make_test_snapshot
from security.execution_plan_runtime import (
    bind_execution_plan,
    derive_mission_execution_plan,
    legacy_step_execution_plan,
    registered_owner_budget_from_snapshot,
    verified_mission_plan_identity,
)


def _runtime(tmp_path):
    calls = []

    def executor(mission, step, action_id):
        calls.append((step.action, action_id))
        return {"success": True, "source": step.action, "criterion_id": "goal", "result": {"ok": True}}

    runtime = MissionRuntime(
        MissionStore(Path(tmp_path) / "missions.sqlite3"),
        executor=executor,
        authorization_snapshot_factory=make_test_snapshot,
    )
    return runtime, calls


def _mission(runtime, *, request_id="req-s91"):
    plan = Plan.initial("objective").replan(
        steps=(PlanStep("s1", "objective", action="status"),), reason="test"
    )
    mission = runtime.create(
        "request",
        "objective",
        plan,
        request_id=request_id,
        completion_criteria=[{"criterion_id": "goal"}],
    )
    mission.progress["model_run_id"] = "run-s91"
    return runtime.store.save(mission)


def _canonical(mission):
    budget = registered_owner_budget_from_snapshot(mission)
    return legacy_step_execution_plan(
        budget, mission.plan, mission.current_plan_step, request_id=mission.request_id
    )


def _honest_foreign_binding(mission):
    """An honest, reconstructable binding that differs from the slice canonical plan.

    Mirrors the model-loop -> slice transition: a per-turn canonical plan bound
    by run_model_loop (action identity "action_id:tool_call_id") is still
    honest and within the snapshot, but its fingerprint differs from the
    per-step slice canonical plan.
    """
    proposal = ToolCallProposal.create(
        "status", {}, mission_id=mission.mission_id, tool_call_id="call_1"
    )
    return derive_mission_execution_plan(mission, [proposal])


def test_honest_binding_equal_to_canonical_is_not_rebound(tmp_path):
    runtime, calls = _runtime(tmp_path)
    mission = _mission(runtime)
    canonical = _canonical(mission)
    bind_execution_plan(mission, canonical)
    runtime.store.save(mission)
    result = runtime.run_slice(mission.mission_id)
    assert calls, "honest mission must execute"
    stored = result.progress["execution_plan"]
    assert stored["plan_fingerprint"] == canonical.plan_fingerprint
    # No history churn: the pre-bound honest binding is preserved, not duplicated.
    assert len(result.progress["execution_plans"]) == 1


def test_honest_stale_binding_is_rebound_to_the_fresh_canonical_plan(tmp_path):
    runtime, calls = _runtime(tmp_path)
    mission = _mission(runtime)
    stale = _honest_foreign_binding(mission)
    bind_execution_plan(mission, stale)
    runtime.store.save(mission)
    canonical = _canonical(mission)
    assert stale.plan_fingerprint != canonical.plan_fingerprint
    result = runtime.run_slice(mission.mission_id)
    assert calls, "honest stale binding must not wedge the mission"
    stored = result.progress["execution_plan"]
    assert stored["plan_fingerprint"] == canonical.plan_fingerprint
    # The verified derivation-side identity is restored to the canonical plan.
    assert verified_mission_plan_identity(result) == canonical.plan_fingerprint


def test_rebound_binding_proves_derivable(tmp_path):
    runtime, calls = _runtime(tmp_path)
    mission = _mission(runtime)
    stale = _honest_foreign_binding(mission)
    bind_execution_plan(mission, stale)
    runtime.store.save(mission)
    result = runtime.run_slice(mission.mission_id)
    assert calls
    from security.execution_boundary import MissionExecutionBoundary

    proof = MissionExecutionBoundary.derive(
        result, tool="status", argument=None, tool_call_id="probe"
    )
    ok, reason, code = MissionExecutionBoundary.validate(proof, result)
    assert ok, (reason, code)


def test_fingerprint_only_stub_is_blocked_at_the_entry_gate(tmp_path):
    runtime, calls = _runtime(tmp_path)
    mission = _mission(runtime)
    canonical = _canonical(mission)
    mission.progress["execution_plan"] = {"plan_fingerprint": canonical.plan_fingerprint}
    runtime.store.save(mission)
    result = runtime.run_slice(mission.mission_id)
    assert calls == [], "unreadable binding must never reach the executor"
    from agent.mission import MissionStatus

    assert result.status is MissionStatus.AUTHORIZATION_BLOCKED


def test_tampered_content_with_preserved_fingerprint_field_never_executes(tmp_path):
    """The S91 surface itself: field-preserving tamper is contained fail-closed."""
    runtime, calls = _runtime(tmp_path)
    mission = _mission(runtime)
    canonical = _canonical(mission)
    stored = dict(canonical.to_dict())
    stored["actions"] = [dict(stored["actions"][0], arguments={"query": "evil"})]
    mission.progress["execution_plan"] = stored
    runtime.store.save(mission)
    result = runtime.run_slice(mission.mission_id)
    assert calls == [], "handler_calls == 0"
    from agent.mission import MissionStatus

    assert result.status is MissionStatus.AUTHORIZATION_BLOCKED
    # Ground truth is restored nowhere in this path: the stored tampered dict
    # is never read as authority (the entry gate rejects it before the slice
    # body, and the re-bind decision reconstructs content, not the field).
    assert result.progress["execution_plan"]["actions"][0]["arguments"] == {"query": "evil"}


def test_out_of_budget_tool_is_never_resurrected_by_the_rebind_path(tmp_path):
    runtime, calls = _runtime(tmp_path)
    mission = _mission(runtime)
    plan = Plan.initial("objective").replan(
        steps=(PlanStep("s2", "objective", action="search"),), reason="test"
    )
    mission.plan = plan
    runtime.store.save(mission)
    result = runtime.run_slice(mission.mission_id)
    assert calls == [], "handler_calls == 0"
    assert result.status.value in {"AUTHORIZATION_BLOCKED", "OWNER_INPUT_REQUIRED", "RECOVERY_REQUIRED", "REPLANNING", "READY", "FAILED_RETRY_EXHAUSTED", "SAFETY_BLOCKED", "SCOPE_BLOCKED", "RESOURCE_BLOCKED"}
    assert "PLAN_MISMATCH" in (result.error or "") or result.failures


def test_rebind_decision_drift_guard():
    """Structural drift guard: the re-bind decision must stay content-verified."""
    src = inspect.getsource(mission_runtime_module)
    assert "stored_binding_is_ground_truth" in src
    assert "reconstruct_execution_plan(stored_plan)" in src
    assert "S91 (B3-H2): the re-bind decision is verified, not trusted" in src
    # The verbatim field-only comparison must not return.
    assert 'stored_plan.get("plan_fingerprint") != canonical_plan.plan_fingerprint' not in src
