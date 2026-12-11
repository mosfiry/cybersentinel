"""B3-C5 second-pass attacker review (Session 65): execution-class precedence fail-closed.

The registry classifies every governed execution deterministically from the
mission-governance kwargs the caller actually carries (mission_authorization,
workspace, evidence_store, mission_id). The previous class resolution,
``str(execution_class or ...)``, let a caller-supplied
``execution_class="OWNER_DIRECT"`` DOWNGRADE an execution carrying mission
governance kwargs to the owner-direct class, silently skipping the mission
snapshot validation path (the live snapshot hash comparison and
``snapshot.check``) for that execution: an execution class label -- not the
governance facts -- selected the weaker gate.

The registry now fixes the classification precedence: a mission-governed
execution is always MISSION_BOUND, and any other requested class on such an
execution is rejected with EXECUTION_CLASS_MISMATCH before any proof
inspection, decision check, or handler. OWNER_DIRECT stays available exactly
where it belongs: owner-authenticated non-mission executions.

Every rejection case asserts handler_calls == 0.
"""

from __future__ import annotations

import inspect
from pathlib import Path

import pytest

import tools.registry
from runtime_authorization import make_test_snapshot
from security.execution_proof import RejectionCode
from tools.registry import ToolSpec, execute as registry_execute


def _register_status(monkeypatch, calls):
    def fake_handler(argument):
        calls.append(argument)
        return {"ok": True, "seen": argument}

    monkeypatch.setitem(tools.registry.REGISTRY, "status", ToolSpec("status", "test probe", "read", True, None, fake_handler))


def _owner_decision(tmp_path, monkeypatch, *, tool="status", argument=None, request_id="req-direct"):
    import security.owner_policy as owner_policy
    from security.authorization import authorize_tool
    from security.authorization_context import AuthorizationContext

    monkeypatch.setattr(owner_policy, "STATE_PATH", tmp_path / "owner-policy.json")
    evidence = owner_policy._issue_evidence("username_password", request_id, "proof")
    context = AuthorizationContext(request_id=request_id, owner_evidence=evidence, policy_snapshot=owner_policy.capture_policy_snapshot(request_id, evidence))
    return authorize_tool([tool, argument], context=context)


def _runtime(tmp_path):
    from agent.mission import MissionStore
    from agent.mission_runtime import MissionRuntime

    return MissionRuntime(
        MissionStore(Path(tmp_path) / "missions.sqlite3"),
        executor=lambda *_: {},
        authorization_snapshot_factory=make_test_snapshot,
    )


def _mission(runtime):
    from agent.planning import Plan, PlanStep

    plan = Plan.initial("objective").replan(steps=(PlanStep("s1", "objective", action="status"),), reason="test")
    mission = runtime.create("request", "objective", plan, completion_criteria=[{"criterion_id": "goal"}], request_id="req-65")
    mission.progress["model_run_id"] = "run-65"
    return mission


def test_mission_bound_happy_path_unchanged(tmp_path, monkeypatch):
    """Regression: an honest mission-governed MISSION_BOUND execution still executes."""
    from security.execution_boundary import MissionExecutionBoundary

    calls = []
    _register_status(monkeypatch, calls)
    mission = _mission(_runtime(tmp_path))
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call-65")
    result = registry_execute(
        "status",
        mission_authorization=dict(mission.authorization_snapshot or {}),
        mission_id=mission.mission_id,
        request_id=mission.request_id,
        execution_run_id="run-65",
        execution_proof=proof,
        execution_class="MISSION_BOUND",
    )
    assert result == {"ok": True, "seen": None}
    assert len(calls) == 1


def test_empty_class_label_with_mission_kwargs_resolves_mission_bound(tmp_path, monkeypatch):
    """Backward compatibility: an empty class label keeps the derived classification."""
    from security.execution_boundary import MissionExecutionBoundary

    calls = []
    _register_status(monkeypatch, calls)
    mission = _mission(_runtime(tmp_path))
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call-65")
    result = registry_execute(
        "status",
        mission_authorization=dict(mission.authorization_snapshot or {}),
        mission_id=mission.mission_id,
        request_id=mission.request_id,
        execution_run_id="run-65",
        execution_proof=proof,
        execution_class="",
    )
    assert result == {"ok": True, "seen": None}
    assert len(calls) == 1


def test_owner_direct_happy_path_without_mission_kwargs_unchanged(tmp_path, monkeypatch):
    """Regression: the owner-direct chat/task path is untouched."""
    from security.execution_boundary import OwnerDirectBoundary

    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-direct", tool_call_id="test:owner-call")
    result = registry_execute(
        "status",
        authorization_decision=decision.decision,
        request_id="req-direct",
        execution_proof=proof,
        execution_class="OWNER_DIRECT",
    )
    assert result == {"ok": True, "seen": None}
    assert len(calls) == 1


def test_downgrade_via_class_label_with_mission_snapshot_rejected(tmp_path, monkeypatch):
    """The core finding: execution_class="OWNER_DIRECT" on a mission-governed
    execution is rejected before any proof inspection or handler."""
    from security.execution_boundary import OwnerDirectBoundary

    calls = []
    _register_status(monkeypatch, calls)
    mission = _mission(_runtime(tmp_path))
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-direct", tool_call_id="test:owner-call")
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            mission_authorization=dict(mission.authorization_snapshot or {}),
            mission_id=mission.mission_id,
            request_id=mission.request_id,
            execution_run_id="run-65",
            execution_proof=proof,
            execution_class="OWNER_DIRECT",
        )
    assert str(excinfo.value).startswith(RejectionCode.EXECUTION_CLASS_MISMATCH.value + ":")
    assert "downgraded" in str(excinfo.value)
    assert calls == [], "a downgraded mission execution must never reach the handler"


def test_downgrade_via_mission_id_kwarg_rejected(tmp_path, monkeypatch):
    from security.execution_boundary import OwnerDirectBoundary

    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-direct", tool_call_id="test:owner-call")
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            mission_id="mission-1",
            request_id="req-direct",
            execution_proof=proof,
            execution_class="OWNER_DIRECT",
        )
    assert str(excinfo.value).startswith(RejectionCode.EXECUTION_CLASS_MISMATCH.value + ":")
    assert calls == []


def test_downgrade_via_workspace_kwarg_rejected(tmp_path, monkeypatch):
    from security.execution_boundary import OwnerDirectBoundary

    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-direct", tool_call_id="test:owner-call")
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            workspace=object(),
            request_id="req-direct",
            execution_proof=proof,
            execution_class="OWNER_DIRECT",
        )
    assert str(excinfo.value).startswith(RejectionCode.EXECUTION_CLASS_MISMATCH.value + ":")
    assert calls == []


def test_downgrade_gate_precedes_proof_inspection(tmp_path, monkeypatch):
    """Classification is deterministic regardless of the proof: even with no
    proof at all, the downgrade rejection carries the class-precedence code."""
    calls = []
    _register_status(monkeypatch, calls)
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            mission_id="mission-1",
            execution_class="OWNER_DIRECT",
        )
    assert str(excinfo.value).startswith(RejectionCode.EXECUTION_CLASS_MISMATCH.value + ":")
    assert calls == []


def test_mission_bound_proof_cannot_claim_owner_direct_class(tmp_path, monkeypatch):
    """The reverse direction keeps its existing gate: a MISSION_BOUND proof
    presented under an OWNER_DIRECT class label (no mission kwargs) is a
    class mismatch, never an execution."""
    from security.execution_boundary import MissionExecutionBoundary

    calls = []
    _register_status(monkeypatch, calls)
    mission = _mission(_runtime(tmp_path))
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call-65")
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            request_id=mission.request_id,
            execution_run_id="run-65",
            execution_proof=proof,
            execution_class="OWNER_DIRECT",
        )
    assert str(excinfo.value).startswith(RejectionCode.EXECUTION_CLASS_MISMATCH.value + ":")
    assert calls == []


def test_unknown_class_label_without_mission_kwargs_still_class_mismatches(tmp_path, monkeypatch):
    """A nonsense class label cannot become an execution class."""
    from security.execution_boundary import OwnerDirectBoundary

    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-direct", tool_call_id="test:owner-call")
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            authorization_decision=decision.decision,
            request_id="req-direct",
            execution_proof=proof,
            execution_class="MODEL_SAYS_OK",
        )
    assert str(excinfo.value).startswith(RejectionCode.EXECUTION_CLASS_MISMATCH.value + ":")
    assert calls == []


def test_execution_class_precedence_drift_guard():
    """Structural drift guard: the precedence gate must stay in the production source."""
    src = inspect.getsource(tools.registry)
    execute_src = src.split("def execute(")[-1]
    assert src.count("a mission-governed execution can never be downgraded") == 1
    assert "requested_class" in execute_src
    assert RejectionCode.EXECUTION_CLASS_MISMATCH.value in execute_src
    # The classification must derive from the mission-governance kwargs.
    assert "mission_authorization is not None or workspace is not None" in execute_src


def test_offensive_bridge_call_site_still_mission_bound():
    """The only production explicit-class call site keeps the MISSION_BOUND label."""
    import agent.offensive_bridge as bridge

    src = inspect.getsource(bridge)
    assert 'execution_class="MISSION_BOUND"' in src or "execution_class=ExecutionClass.MISSION_BOUND.value" in src
    assert 'execution_class="OWNER_DIRECT"' not in src
