"""B3-H3 adversarial battery: the bridge client-supplied legacy Plan/PlanStep
is never authority. The bridge /api/missions snapshot factory must derive the
Owner-minted allowlist ONLY from the canonical ExecutionPlan produced by the
trusted adapter (Owner Policy budget intersect validated plan steps), bind it
as the mission plan identity at creation, and fail closed on any plan that
cannot enter a canonical ExecutionPlan within the Owner budget (handler-free:
no snapshot, no mission, no binding).
"""
from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest

import bridge
from agent.planning import Plan, PlanStep
from security.execution_plan_runtime import reconstruct_execution_plan, validate_stored_execution_plan
from security.owner_budget import OwnerBudgetError
from security.owner_policy import load_policy
from tools.registry import KNOWN_TOOLS


def _plan(*actions: str) -> Plan:
    steps = tuple(
        PlanStep(step_id="s" + str(index), objective=action, action=action, retry_policy={"arguments": {"query": "q" + str(index)}})
        for index, action in enumerate(actions)
    )
    return Plan(version=1, objective="battery objective", steps=steps)


def _mission(plan: Plan) -> SimpleNamespace:
    return SimpleNamespace(plan=plan, request_id="req-b3h3", mission_id="m-b3h3", max_iterations=5, progress={})


def _factory(scope_context: dict | None = None):
    return bridge.Handler._mission_snapshot_factory(None, "owner-password-session", scope_context)


def _budget_tools() -> frozenset:
    return frozenset(load_policy().owner_tool_budget)


def test_preconditions_registered_out_of_budget_tool_exists():
    budget = _budget_tools()
    assert "scoped_dns_lookup" in KNOWN_TOOLS
    assert "scoped_dns_lookup" not in budget
    assert "status" in KNOWN_TOOLS and "status" in budget
    assert "search" in KNOWN_TOOLS and "search" in budget


def test_allowlist_is_the_derived_canonical_plan_not_the_client_plan():
    plan = _plan("status", "search", "status")
    mission = _mission(plan)
    snapshot = _factory()(mission)
    assert set(snapshot.allowed_tools) == {"status", "search"}
    assert set(snapshot.allowed_actions) == {"status", "search"}
    assert set(snapshot.allowed_tools) <= _budget_tools()
    stored = mission.progress["execution_plan"]
    reconstructed = reconstruct_execution_plan(stored)
    assert reconstructed.plan_fingerprint == stored["plan_fingerprint"]
    mission.authorization_snapshot = snapshot.to_dict()
    ok, reason = validate_stored_execution_plan(mission)
    assert ok, reason


def test_bound_canonical_identity_is_not_the_legacy_plan_fingerprint():
    plan = _plan("status")
    mission = _mission(plan)
    _factory()(mission)
    stored = mission.progress["execution_plan"]
    assert stored["plan_fingerprint"] != plan.fingerprint
    assert str(stored.get("mission_fingerprint", "")).strip()


def test_out_of_budget_registered_tool_fails_closed_before_snapshot():
    plan = _plan("scoped_dns_lookup")
    mission = _mission(plan)
    with pytest.raises(PermissionError):
        _factory()(mission)
    assert "execution_plan" not in mission.progress
    assert "execution_plans" not in mission.progress


def test_unknown_tool_is_dropped_narrowing_only():
    plan = _plan("status", "not_a_real_tool")
    mission = _mission(plan)
    snapshot = _factory()(mission)
    assert set(snapshot.allowed_tools) == {"status"}


def test_plan_of_only_unknown_tools_fails_closed():
    plan = _plan("not_a_real_tool", "also_fake")
    mission = _mission(plan)
    with pytest.raises(PermissionError):
        _factory()(mission)
    assert "execution_plan" not in mission.progress


def test_owner_declaration_narrows_the_budget():
    plan = _plan("status", "search")
    mission = _mission(plan)
    snapshot = _factory({"owner_allowed_tools": ["status"]})(mission)
    assert set(snapshot.allowed_tools) == {"status"}


def test_owner_declaration_widening_is_rejected():
    plan = _plan("status")
    mission = _mission(plan)
    with pytest.raises(OwnerBudgetError):
        _factory({"owner_allowed_tools": ["scoped_dns_lookup"]})(mission)
    assert "execution_plan" not in mission.progress


def test_empty_budget_intersection_fails_closed():
    plan = _plan("status")
    mission = _mission(plan)
    with pytest.raises(PermissionError):
        _factory({"owner_allowed_tools": []})(mission)
    assert "execution_plan" not in mission.progress


def test_drift_guard_factory_routes_through_canonical_adapter():
    source = inspect.getsource(bridge.Handler._mission_snapshot_factory)
    for needle in ("legacy_plan_effective_tools", "from_owner_declaration", "bind_execution_plan", "plan_outside_owner_budget"):
        assert needle in source, needle
    assert "for step in mission.plan.steps" not in source
