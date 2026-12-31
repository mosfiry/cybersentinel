"""Session 90 (B3-H4 hardening): the snapshot tool-budget derivation is
registered-only everywhere.

The legacy direct reconstruction (frozenset(snapshot.allowed_tools) with
source="mission_snapshot") is a latent trust surface: it read the Owner
snapshot allowlist verbatim into a typed budget with no registered-tool
narrowing. Since Session 76 every live derivation path (per-turn model
path, legacy slice path, bridge creation path) uses the registered-only
view; this battery proves the legacy-named derivation now delegates to the
same registered-only authority view and can never mint or widen authority,
and that the verbatim construction site is gone from the runtime module.
"""
from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest

import security.execution_plan_runtime as epr
from security.execution_plan_runtime import (
    owner_budget_from_snapshot,
    registered_owner_budget_from_snapshot,
)
from security.mission_authorization import MissionAuthorizationError, MissionAuthorizationSnapshot
from tools.registry import KNOWN_TOOLS


def _registered_names(n: int = 2) -> list[str]:
    names = sorted(KNOWN_TOOLS)[:n]
    assert len(names) == n
    return names


def _snapshot(allowed_tools):
    return MissionAuthorizationSnapshot.create(
        owner_identity="owner-password-session",
        mission_id="m-1",
        target_identity="target-1",
        scope=("workspace",),
        allowed_actions=tuple(allowed_tools),
        forbidden_actions=(),
        allowed_tools=tuple(allowed_tools),
        time_window={"timezone": "UTC"},
        max_duration=300,
        rate_limits={name: 10 for name in allowed_tools},
        network_boundary={"allowed": ()},
        data_boundary={"allowed": ("target-1",)},
        credential_boundary={"allowed": ()},
        workspace_boundary={"root": "/tmp"},
        policy_version="api-owner-policy",
        owner_approval="owner-password-session",
    ).to_dict()


def _mission(snapshot_dict):
    return SimpleNamespace(authorization_snapshot=snapshot_dict)


def test_legacy_budget_name_delegates_to_registered_only_view():
    mission = _mission(_snapshot(_registered_names()))
    legacy = owner_budget_from_snapshot(mission)
    registered = registered_owner_budget_from_snapshot(mission)
    assert legacy.tools == registered.tools
    assert legacy.source == registered.source == "mission_snapshot+registered"
    assert legacy.policy_version == registered.policy_version
    assert legacy.owner_approval == registered.owner_approval


def test_unregistered_snapshot_names_are_dropped_narrowing_only():
    registered = _registered_names()
    mission = _mission(_snapshot(registered + ["legacy_write"]))
    budget = owner_budget_from_snapshot(mission)
    assert budget.tools == frozenset(registered)
    assert "legacy_write" not in budget.tools
    assert budget.tools <= frozenset(KNOWN_TOOLS)


def test_all_unregistered_allowlist_yields_empty_budget_no_fallback():
    mission = _mission(_snapshot(["legacy_write"]))
    budget = owner_budget_from_snapshot(mission)
    assert budget.tools == frozenset()
    assert budget.source == "mission_snapshot+registered"


def test_malformed_snapshot_fails_closed():
    from security.owner_budget import OwnerBudgetError

    mission = SimpleNamespace(authorization_snapshot={})
    with pytest.raises((TypeError, KeyError, ValueError, PermissionError, MissionAuthorizationError, OwnerBudgetError)):
        owner_budget_from_snapshot(mission)


@pytest.mark.parametrize("extra_unregistered", ["legacy_write", "write", "shell_legacy", "deleted_tool"])
def test_budget_is_always_subset_of_registered_inventory(extra_unregistered):
    registered = _registered_names()
    mission = _mission(_snapshot(registered + [extra_unregistered]))
    budget = owner_budget_from_snapshot(mission)
    assert budget.tools <= frozenset(KNOWN_TOOLS)
    assert budget.tools == frozenset(registered)


def test_drift_guard_delegation_body_and_no_verbatim_construction():
    module_source = inspect.getsource(epr)
    legacy_source = inspect.getsource(epr.owner_budget_from_snapshot)
    assert "registered_owner_budget_from_snapshot(mission)" in legacy_source
    assert 'source="mission_snapshot"' not in module_source
    # exactly one typed budget construction site remains in the runtime module
    assert module_source.count("OwnerAuthorizedToolBudget(") == 1


def test_drift_guard_live_derivation_uses_registered_view():
    derive_source = inspect.getsource(epr.derive_mission_execution_plan)
    assert "registered_owner_budget_from_snapshot(mission)" in derive_source
    assert "owner_budget_from_snapshot(" not in derive_source.replace("registered_owner_budget_from_snapshot(mission)", "")
