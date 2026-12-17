"""Session 76 (B3-H4): the live per-turn ExecutionPlan derivation filters the
Owner budget through the registered-only reconstruction, exactly like the
legacy slice path. Compatibility-era snapshots that name tools predating the
registry are narrowed (never widened), registered in-budget tools still
derive and execute, and every fail-closed path keeps the handlers untouched
(handler_calls == 0).

Hermetic: scripted model, monkeypatched registry, local snapshot factories,
typed Owner authorization context (tests/runtime_authorization.py).
"""
from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

from runtime_authorization import make_test_authorization_context, make_test_snapshot

from agent.mission import MissionStatus, MissionStore
from agent.mission_runtime import MissionRuntime
from agent.model_protocol import ModelTurn, ToolCallProposal
from agent.planning import Plan, PlanStep
from security.execution_plan_runtime import derive_mission_execution_plan, registered_owner_budget_from_snapshot
from tools.registry import KNOWN_TOOLS

UNREGISTERED = "legacy_write"


class ScriptedProposer:
    """Yields scripted tool-call turns, then a final content turn."""

    def __init__(self, mission_id, turns):
        self.mission_id = mission_id
        self.turns = list(turns)
        self.count = 0

    def complete(self, messages, tools, *, mission_id, run_id, turn_id, plan_version):
        self.count += 1
        if self.count <= len(self.turns):
            proposals = tuple(
                ToolCallProposal.create(name, args, mission_id=mission_id, run_id=run_id, turn_id=turn_id, request_id="req-test", plan_version=plan_version, step_id="s1", action_id=action_id, tool_call_id=call_id)
                for name, args, action_id, call_id in self.turns[self.count - 1]
            )
            return ModelTurn(turn_id, tool_calls=proposals)
        return ModelTurn(turn_id, content="goal verified", finish_reason="stop")


def _runtime(tmp_path, factory):
    return MissionRuntime(MissionStore(Path(tmp_path) / "missions.sqlite3"), executor=lambda *_: {}, authorization_snapshot_factory=factory)


def _compat_snapshot_factory(extra=(UNREGISTERED,)):
    """make_test_snapshot plus compatibility-era unregistered tool names."""

    def factory(mission):
        snapshot = make_test_snapshot(mission)
        actions = tuple(dict.fromkeys(snapshot.allowed_actions + tuple(extra)))
        return replace(snapshot, allowed_actions=actions, allowed_tools=actions, authorization_hash="", rate_limits={**snapshot.rate_limits, **{tool: 10 for tool in extra}})

    return factory


def _unregistered_only_factory(mission):
    snapshot = make_test_snapshot(mission)
    actions = (UNREGISTERED,)
    return replace(snapshot, allowed_actions=actions, allowed_tools=actions, authorization_hash="", rate_limits={UNREGISTERED: 10})


def _mission(runtime, action="status", *, state_dir):
    plan = Plan.initial("objective").replan(steps=(PlanStep("s1", "objective", action=action),), reason="test")
    return runtime.create("req-test", "objective", plan, completion_criteria=[{"criterion_id": "goal"}], request_id="req-test", authorization_context=make_test_authorization_context("req-test", Path(state_dir)).to_dict())


def _recording_registry(monkeypatch):
    calls = []

    def record(name, argument=None, **kwargs):
        calls.append(name)
        return {"ok": True, "criterion_id": "goal", "source": "fixture-result"}

    monkeypatch.setattr("tools.registry.execute", record)
    return calls


def _tool_results(result):
    return result.progress["model_loop"]["tool_results"]


def test_per_turn_loop_narrows_compatibility_snapshot_to_registered_tools(tmp_path, monkeypatch):
    """Mixed turn: the unregistered snapshot name never enters the derived
    plan nor any handler; the registered in-budget tool still executes."""
    calls = _recording_registry(monkeypatch)
    runtime = _runtime(tmp_path, _compat_snapshot_factory())
    mission = _mission(runtime, state_dir=tmp_path)

    result = runtime.run_model_loop(
        mission.mission_id,
        ScriptedProposer(mission.mission_id, [((UNREGISTERED, {"query": "x"}, "a1", "call_1"), ("status", {"query": "in-budget"}, "a2", "call_2"))]),
        tools=[],
        max_turns=3,
    )

    assert result.status is MissionStatus.GOAL_COMPLETED
    assert calls == ["status"]
    rejected = [item for item in _tool_results(result) if item["tool_call_id"] == "call_1"]
    assert rejected and rejected[0]["ok"] is False
    assert "PLAN_MISMATCH" in rejected[0]["error"]
    bound_plan = result.progress["execution_plan"]
    assert [action["tool_name"] for action in bound_plan["actions"]] == ["status"]


def test_single_unregistered_proposal_fails_closed_whole_turn(tmp_path, monkeypatch):
    """The only proposal names a snapshot-allowed but unregistered tool: the
    registered budget view intersects empty and the whole turn fails closed
    before any gate or handler (never a fallback grant)."""
    calls = _recording_registry(monkeypatch)
    runtime = _runtime(tmp_path, _compat_snapshot_factory())
    mission = _mission(runtime, state_dir=tmp_path)

    result = runtime.run_model_loop(
        mission.mission_id,
        ScriptedProposer(mission.mission_id, [((UNREGISTERED, {"query": "x"}, "a1", "call_1"))]),
        tools=[],
        max_turns=2,
    )

    assert result.status is MissionStatus.AUTHORIZATION_BLOCKED
    assert calls == []
    assert "TOOL_NOT_ALLOWED" in _tool_results(result)[0]["error"]
    assert "execution_plan" not in result.progress


def test_unregistered_only_snapshot_fails_closed_whole_turn(tmp_path, monkeypatch):
    """A compatibility snapshot whose allowlist is entirely unregistered
    derives an empty budget: derivation fails closed, nothing executes."""
    calls = _recording_registry(monkeypatch)
    runtime = _runtime(tmp_path, _unregistered_only_factory)
    mission = _mission(runtime, action=UNREGISTERED, state_dir=tmp_path)

    result = runtime.run_model_loop(
        mission.mission_id,
        ScriptedProposer(mission.mission_id, [((UNREGISTERED, {"query": "x"}, "a1", "call_1"))]),
        tools=[],
        max_turns=2,
    )

    assert result.status is MissionStatus.AUTHORIZATION_BLOCKED
    assert calls == []
    assert "TOOL_NOT_ALLOWED" in _tool_results(result)[0]["error"]


def test_registered_budget_reconstruction_is_pure_narrowing(tmp_path):
    """The registered reconstruction is a subset of the snapshot allowlist
    intersected with the registry; the per-turn derivation never widens it."""
    runtime = _runtime(tmp_path, _compat_snapshot_factory((UNREGISTERED, "also_gone")))
    mission = _mission(runtime, state_dir=tmp_path)

    snapshot_tools = set(mission.authorization_snapshot["allowed_tools"])
    assert {UNREGISTERED, "also_gone"} <= snapshot_tools
    assert snapshot_tools - KNOWN_TOOLS

    budget = registered_owner_budget_from_snapshot(mission)
    assert budget.tools <= KNOWN_TOOLS
    assert budget.tools <= snapshot_tools
    assert "status" in budget.tools
    assert UNREGISTERED not in budget.tools

    proposals = tuple(
        ToolCallProposal.create(name, {"query": "q"}, mission_id=mission.mission_id, tool_call_id=f"call_{index}", action_id=f"a{index}")
        for index, name in enumerate(("status", UNREGISTERED, "search"))
    )
    plan = derive_mission_execution_plan(mission, proposals)
    tools = {action.tool_name for action in plan.actions}
    assert tools <= budget.tools
    assert UNREGISTERED not in tools and "also_gone" not in tools


def test_registered_proposal_still_executes_on_compatibility_snapshot(tmp_path, monkeypatch):
    """Serial single-proposal happy path: on a compatibility snapshot the
    registered in-budget tool derives, gates, and executes normally."""
    calls = _recording_registry(monkeypatch)
    runtime = _runtime(tmp_path, _compat_snapshot_factory())
    mission = _mission(runtime)

    result = runtime.run_model_loop(
        mission.mission_id,
        ScriptedProposer(mission.mission_id, [(("status", {"query": "in-budget"}, "a1", "call_1"))]),
        tools=[],
        max_turns=3,
    )

    assert result.status is MissionStatus.GOAL_COMPLETED
    assert calls == ["status"]
    assert _tool_results(result)[0]["ok"] is True


def test_derive_mission_execution_plan_routes_through_registered_budget():
    """Source drift guard: the per-turn derivation keeps routing its budget
    through the registered-only reconstruction (never the strict variant)."""
    source = (Path(__file__).resolve().parents[1] / "security" / "execution_plan_runtime.py").read_text(encoding="utf-8")
    block = source.split("def derive_mission_execution_plan", 1)[1].split("\ndef ", 1)[0]
    assert "registered_owner_budget_from_snapshot(mission)" in block
    assert re.search(r"(?<!registered_)owner_budget_from_snapshot\(mission\)", block) is None
