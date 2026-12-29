from __future__ import annotations

"""Session 88 (S88): the Owner decision surface on MissionRuntime is typed-only.

provide_owner_decision used to accept any payload (or none at all) for an
allow decision and minted the magic default {"owner_decision": "allow"} as
the mission authorization context. This battery proves the closed contract:

- allow requires a dict that parses as a fully validated typed
  AuthorizationContext (Owner evidence checked by owner_policy);
- the magic default and every untyped/forged payload are rejected with
  PermissionError BEFORE any mutation or persistence (the mission stays
  OWNER_INPUT_REQUIRED, the executor is never called);
- evidence is single-use per runtime instance and per mission provenance
  (anti-replay, Finding C): the same evidence can never unblock a second
  mission;
- fresh evidence is accepted (no over-tightening) and the deny path is
  unchanged.
"""

from pathlib import Path

import pytest

from agent.mission import MissionStatus, MissionStore
from agent.mission_runtime import MissionRuntime
from agent.planning import Plan, PlanStep
from runtime_authorization import make_test_authorization_context, make_test_snapshot


def runtime(tmp_path, executor, **kwargs):
    return MissionRuntime(MissionStore(Path(tmp_path) / "missions.sqlite3"), executor=executor, **kwargs, authorization_snapshot_factory=make_test_snapshot)


def waiting_mission(tmp_path, executor):
    plan = Plan.initial("sensitive").replan(steps=(PlanStep("sensitive", "sensitive", action="status", authorization_requirement="owner"),), reason="initial")
    rt = runtime(tmp_path, executor)
    mission = rt.create("do sensitive", "sensitive", plan, completion_criteria=[{"criterion_id": "sensitive"}])
    assert rt.run_slice(mission.mission_id).status is MissionStatus.OWNER_INPUT_REQUIRED
    return rt, mission


def test_allow_without_any_context_is_rejected_before_mutation(tmp_path):
    executed = []

    def execute(mission, step, action_id):
        executed.append(action_id)
        return {"success": True, "criterion_id": "sensitive", "source": "tool"}

    rt, mission = waiting_mission(tmp_path, execute)
    with pytest.raises(PermissionError):
        rt.provide_owner_decision(mission.mission_id, allow=True)
    persisted = MissionStore(Path(tmp_path) / "missions.sqlite3").load(mission.mission_id)
    assert persisted.status is MissionStatus.OWNER_INPUT_REQUIRED
    assert not persisted.authorization_context
    assert "owner_decision_fingerprints" not in (persisted.provenance or {})
    assert executed == []


def test_magic_decision_dict_is_rejected(tmp_path):
    executed = []

    def execute(mission, step, action_id):
        executed.append(action_id)
        return {"success": True, "criterion_id": "sensitive", "source": "tool"}

    rt, mission = waiting_mission(tmp_path, execute)
    with pytest.raises(PermissionError):
        rt.provide_owner_decision(mission.mission_id, allow=True, authorization_context={"owner_decision": "allow"})
    persisted = MissionStore(Path(tmp_path) / "missions.sqlite3").load(mission.mission_id)
    assert persisted.status is MissionStatus.OWNER_INPUT_REQUIRED
    assert not persisted.authorization_context
    assert executed == []


def test_forged_owner_role_dict_is_rejected(tmp_path):
    executed = []

    def execute(mission, step, action_id):
        executed.append(action_id)
        return {"success": True, "criterion_id": "sensitive", "source": "tool"}

    rt, mission = waiting_mission(tmp_path, execute)
    forged = {"owner_decision": "allow", "role": "owner", "owner_authenticated": True, "is_owner": True}
    with pytest.raises(PermissionError):
        rt.provide_owner_decision(mission.mission_id, allow=True, authorization_context=forged)
    persisted = MissionStore(Path(tmp_path) / "missions.sqlite3").load(mission.mission_id)
    assert persisted.status is MissionStatus.OWNER_INPUT_REQUIRED
    assert executed == []


@pytest.mark.parametrize("payload", ["allow", True, ["allow"], {"owner_evidence": "fake"}])
def test_untyped_payloads_are_rejected(tmp_path, payload):
    def execute(mission, step, action_id):
        return {"success": True, "criterion_id": "sensitive", "source": "tool"}

    rt, mission = waiting_mission(tmp_path, execute)
    with pytest.raises(PermissionError):
        rt.provide_owner_decision(mission.mission_id, allow=True, authorization_context=payload)
    persisted = MissionStore(Path(tmp_path) / "missions.sqlite3").load(mission.mission_id)
    assert persisted.status is MissionStatus.OWNER_INPUT_REQUIRED


def test_typed_context_unblocks_and_records_provenance(tmp_path):
    executed = []

    def execute(mission, step, action_id):
        executed.append(action_id)
        return {"success": True, "criterion_id": "sensitive", "source": "tool"}

    rt, mission = waiting_mission(tmp_path, execute)
    context = make_test_authorization_context("decision-request-1", state_dir=tmp_path)
    allowed = rt.provide_owner_decision(mission.mission_id, allow=True, authorization_context=context.to_dict())
    assert allowed.status is MissionStatus.READY
    assert allowed.provenance["owner_decision_source"] == "typed_authorization_context"
    assert context.owner_evidence_fingerprint in allowed.provenance["owner_decision_fingerprints"]
    completed = rt.run_to_completion(mission.mission_id)
    assert completed.status is MissionStatus.GOAL_COMPLETED
    assert len(executed) == 1


def test_same_evidence_cannot_replay_on_a_second_mission(tmp_path):
    def execute(mission, step, action_id):
        return {"success": True, "criterion_id": "sensitive", "source": "tool"}

    rt, first = waiting_mission(tmp_path, execute)
    context = make_test_authorization_context("decision-request-2", state_dir=tmp_path)
    payload = context.to_dict()
    assert rt.provide_owner_decision(first.mission_id, allow=True, authorization_context=payload).status is MissionStatus.READY

    plan = Plan.initial("sensitive two").replan(steps=(PlanStep("sensitive", "sensitive", action="status", authorization_requirement="owner"),), reason="initial")
    second = rt.create("do sensitive two", "sensitive two", plan, completion_criteria=[{"criterion_id": "sensitive"}])
    assert rt.run_slice(second.mission_id).status is MissionStatus.OWNER_INPUT_REQUIRED
    with pytest.raises(PermissionError):
        rt.provide_owner_decision(second.mission_id, allow=True, authorization_context=payload)
    persisted = MissionStore(Path(tmp_path) / "missions.sqlite3").load(second.mission_id)
    assert persisted.status is MissionStatus.OWNER_INPUT_REQUIRED
    assert not persisted.authorization_context


def test_fresh_evidence_on_second_mission_is_accepted(tmp_path):
    def execute(mission, step, action_id):
        return {"success": True, "criterion_id": "sensitive", "source": "tool"}

    rt, first = waiting_mission(tmp_path, execute)
    first_context = make_test_authorization_context("decision-request-3", state_dir=tmp_path)
    assert rt.provide_owner_decision(first.mission_id, allow=True, authorization_context=first_context.to_dict()).status is MissionStatus.READY

    plan = Plan.initial("sensitive two").replan(steps=(PlanStep("sensitive", "sensitive", action="status", authorization_requirement="owner"),), reason="initial")
    second = rt.create("do sensitive two", "sensitive two", plan, completion_criteria=[{"criterion_id": "sensitive"}])
    assert rt.run_slice(second.mission_id).status is MissionStatus.OWNER_INPUT_REQUIRED
    second_context = make_test_authorization_context("decision-request-4", state_dir=tmp_path)
    allowed = rt.provide_owner_decision(second.mission_id, allow=True, authorization_context=second_context.to_dict())
    assert allowed.status is MissionStatus.READY


def test_deny_path_persists_authorization_blocked(tmp_path):
    executed = []

    def execute(mission, step, action_id):
        executed.append(action_id)
        return {"success": True, "criterion_id": "sensitive", "source": "tool"}

    rt, mission = waiting_mission(tmp_path, execute)
    denied = rt.provide_owner_decision(mission.mission_id, allow=False)
    assert denied.status is MissionStatus.AUTHORIZATION_BLOCKED
    persisted = MissionStore(Path(tmp_path) / "missions.sqlite3").load(mission.mission_id)
    assert persisted.status is MissionStatus.AUTHORIZATION_BLOCKED
    assert executed == []


def test_decision_outside_owner_input_required_is_rejected(tmp_path):
    def execute(mission, step, action_id):
        return {"success": True, "criterion_id": "step", "source": "tool"}

    plan = Plan.initial("once").replan(steps=(PlanStep("step", "step", action="status"),), reason="initial")
    rt = runtime(tmp_path, execute)
    mission = rt.create("once", "once", plan)
    with pytest.raises(ValueError):
        rt.provide_owner_decision(mission.mission_id, allow=True, authorization_context={})


def test_drift_guard_no_magic_default_in_module_source():
    import inspect

    import agent.mission_runtime as module

    source = inspect.getsource(module)
    assert 'authorization_context or {"owner_decision": "allow"}' not in source
    assert '"owner_decision": "allow"' not in source
    assert "typed_authorization_context" in source
    assert "_consumed_owner_decision_fingerprints" in source


def test_drift_guard_typed_validation_in_provide_owner_decision():
    import inspect

    from agent.mission_runtime import MissionRuntime

    source = inspect.getsource(MissionRuntime.provide_owner_decision)
    assert "AuthorizationContext.from_dict" in source
    assert "owner_evidence_fingerprint" in source
    assert "PermissionError" in source
