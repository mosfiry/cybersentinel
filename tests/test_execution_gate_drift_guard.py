"""Adversarial battery: structural drift guards for the B3 canonical-plan
execution gate (sessions 52+ hardening unit).

B3-C5 moved every live execution path behind the canonical typed
ExecutionPlan layer: model proposals execute only against a plan derived
through derive_mission_execution_plan (Owner budget intersect validated
ActionIntents), the legacy Plan/PlanStep slice path executes only through
legacy_step_execution_plan, and any action outside the derived canonical
plan is rejected BEFORE the executor/registry is reached (handler_calls
== 0). These tests are drift guards: they fail if a future edit reintroduces
a direct execution path that bypasses the canonical gate, lets any module
outside the trusted conversion layer construct or convert canonical plans,
or degrades the strict no-tool+args-fallback identity gate.
"""
from __future__ import annotations

import inspect
from pathlib import Path

import pytest

import agent.mission_runtime as mission_runtime
from security.execution_plan_runtime import (
    ExecutionPlanRuntimeError,
    gate_action_against_plan,
    legacy_step_execution_plan,
    reconstruct_execution_plan,
)
from security.execution_plan import ExecutionPlanError
from security.intent_ladder import ActionIntentError
from security.owner_budget import OwnerAuthorizedToolBudget
from tools.registry import KNOWN_TOOLS


REPO_ROOT = Path(__file__).resolve().parents[1]

# Production modules allowed to reference the canonical ExecutionPlan layer.
CANONICAL_LAYER_ALLOWLIST = {
    Path("security/execution_plan.py"),
    Path("security/execution_plan_runtime.py"),
    Path("agent/mission_runtime.py"),
    Path("agent/agent_core.py"),
    # Session 73 (B3-H2): verification-only reference. The canonical
    # mission-bound TOCTOU gate reconstructs the bound ExecutionPlan
    # (reconstruct_execution_plan) before accepting a proof whose plan
    # binding matches the stored fingerprint; it never constructs, converts,
    # or derives canonical plans and never widens authority.
    Path("security/execution_boundary.py"),
    # Session 75 (B3-H3): production routing entry. The bridge mission
    # snapshot factory converts the client-supplied legacy Plan/PlanStep
    # into the canonical ExecutionPlan exclusively through the trusted
    # adapter (OwnerAuthorizedToolBudget.from_owner_declaration ->
    # legacy_plan_effective_tools -> bind_execution_plan) at mission
    # creation, so every later proof binds the canonical plan, never the
    # legacy fingerprint. It never constructs, converts, gates, or stores
    # canonical-layer objects itself and never widens authority; the
    # companion factory routing guard lives in
    # tests/test_bridge_client_plan_canonical_containment_fail_closed.py.
    Path("bridge.py"),
}

# Call-ish symbols that must never appear outside the allowlist.
CANONICAL_CALL_SYMBOLS = (
    "from security.execution_plan import",
    "from security.execution_plan_runtime import",
    "derive_execution_plan(",
    "legacy_plan_effective_tools(",
    "legacy_step_execution_plan(",
    "gate_action_against_plan(",
    "ExecutionPlan.derive(",
)


def _iter_repo_python_files():
    for path in sorted(REPO_ROOT.rglob("*.py")):
        rel = path.relative_to(REPO_ROOT)
        parts = rel.parts
        if not parts or parts[0] in {".git", "tests", "docs", "diagnostics", "scripts", "venv", ".venv"}:
            continue
        yield rel, path.read_text(encoding="utf-8", errors="replace")


def _runtime_source() -> str:
    return inspect.getsource(mission_runtime)


def _between(source: str, start_needle: str, end_needle: str) -> str:
    start = source.index(start_needle)
    end = source.index(end_needle, start)
    return source[start:end]


# ---------------------------------------------------------------------------
# Repo-wide containment: legacy representations never reach authority
# ---------------------------------------------------------------------------


def test_canonical_plan_layer_is_referenced_only_by_the_trusted_modules():
    violations = []
    for rel, text in _iter_repo_python_files():
        if rel in CANONICAL_LAYER_ALLOWLIST:
            continue
        for symbol in CANONICAL_CALL_SYMBOLS:
            if symbol in text:
                violations.append(f"{rel}: {symbol}")
    assert violations == []


def test_legacy_plan_step_class_still_exists_but_is_import_only_in_the_slice_path():
    source = _runtime_source()
    # the slice path converts through the canonical layer; it never executes
    # step.action directly from the legacy representation
    assert "legacy_step_execution_plan(owner_budget, mission.plan, step" in source


def test_every_model_gate_call_site_is_guarded_by_a_snapshot_gate_and_rejects_closed():
    source = _runtime_source()
    call_sites = [i for i in range(len(source)) if source.startswith("gate_action_against_plan(plan,", i)]
    assert len(call_sites) == 2, "the model serial+parallel paths each keep exactly one canonical gate"
    for site in call_sites:
        before = source[max(0, site - 1200):site]
        after = source[site:site + 1200]
        assert "self._proposal_snapshot_gate(mission" in before, "snapshot gate must precede the canonical gate"
        assert "EXECUTION_REJECTED" in after, "a gate failure must be durably rejected"


def test_turn_plan_is_derived_only_through_the_trusted_boundary():
    source = _runtime_source()
    assert source.count("derive_mission_execution_plan(mission, survivors)") == 1
    assert source.count("plan = self._turn_execution_plan(mission, survivors)") == 1
    assert "plan = None" in source, "the turn plan starts unbound; it can only be created by derivation"
    assert "_reject_turn_plan_derivation(mission, survivors, exc, progress)" in source


def test_slice_path_rejects_outside_plan_actions_before_the_executor():
    source = _runtime_source()
    segment = _between(source, "legacy_step_execution_plan(owner_budget, mission.plan, step", "self.executor(mission, step, action_id)")
    assert "if canonical_plan is None:" in segment
    assert "gate_action_against_plan(canonical_plan" in segment
    assert "_reject_action_outside_canonical_plan(mission, step, action_id" in segment


def test_outside_canonical_plan_rejection_never_executes():
    func = mission_runtime.MissionRuntime._reject_action_outside_canonical_plan
    source = inspect.getsource(func)
    assert "self.executor(" not in source
    assert "execute_tool(" not in source
    assert "registry.execute(" not in source


def test_owner_direct_registry_gate_still_requires_a_typed_decision():
    import tools.registry as registry

    source = inspect.getsource(registry)
    assert "OWNER_DIRECT execution requires the typed AuthorizationDecision" in source
    assert "PROOF_INCOMPLETE" in source


# ---------------------------------------------------------------------------
# Behavioral adversarial checks on the canonical gate itself
# ---------------------------------------------------------------------------


def _derive_canonical_plan(tool_name: str):
    class _Plan:
        objective = "drift-guard objective"

    class _Step:
        step_id = "step-1"
        action = tool_name
        retry_policy = {"arguments": {"query": "example"}}

    budget = OwnerAuthorizedToolBudget(frozenset({tool_name}))
    plan = legacy_step_execution_plan(budget, _Plan(), _Step(), request_id="req-drift-guard")
    assert plan is not None
    return plan


def test_gate_accepts_the_exact_planned_action():
    tool_name = sorted(KNOWN_TOOLS)[0]
    plan = _derive_canonical_plan(tool_name)
    ok, code, reason = gate_action_against_plan(plan, action_id="step-1", tool_name=tool_name, arguments={"query": "example"})
    assert ok and code == "" and reason == "authorized"


def test_gate_rejects_a_fresh_identity_repeating_tool_and_arguments():
    tool_name = sorted(KNOWN_TOOLS)[0]
    plan = _derive_canonical_plan(tool_name)
    ok, code, _reason = gate_action_against_plan(plan, action_id="step-1-copy", tool_name=tool_name, arguments={"query": "example"})
    assert not ok
    assert code == "PLAN_MISMATCH"


def test_gate_rejects_tool_swap_and_argument_tamper():
    tool_name = sorted(KNOWN_TOOLS)[0]
    plan = _derive_canonical_plan(tool_name)
    other_tool = sorted(KNOWN_TOOLS - {tool_name})[0]
    ok_tool, code_tool, _ = gate_action_against_plan(plan, action_id="step-1", tool_name=other_tool, arguments={"query": "example"})
    assert not ok_tool and code_tool == "PLAN_MISMATCH"
    ok_args, code_args, _ = gate_action_against_plan(plan, action_id="step-1", tool_name=tool_name, arguments={"query": "tampered"})
    assert not ok_args and code_args == "PLAN_MISMATCH"


def test_gate_rejects_an_unplanned_action():
    tool_name = sorted(KNOWN_TOOLS)[0]
    plan = _derive_canonical_plan(tool_name)
    ok, code, _ = gate_action_against_plan(plan, action_id="never-planned", tool_name=tool_name, arguments={"query": "example"})
    assert not ok and code == "PLAN_MISMATCH"


def test_gate_rejects_a_forged_plan_fingerprint():
    tool_name = sorted(KNOWN_TOOLS)[0]
    plan = _derive_canonical_plan(tool_name)
    from security.execution_plan import validate_execution_plan

    ok, reason = validate_execution_plan(plan)
    assert ok, reason
    # an attacker who tampers the frozen plan identity in memory gets no
    # execution: the gate re-validates the full plan before any match
    object.__setattr__(plan, "plan_fingerprint", "f" * 64)
    ok_forged, code_forged, _ = gate_action_against_plan(plan, action_id="step-1", tool_name=tool_name, arguments={"query": "example"})
    assert not ok_forged
    assert code_forged == "PLAN_MISMATCH"


def test_reconstruct_execution_plan_fails_closed_on_tampered_arguments():
    tool_name = sorted(KNOWN_TOOLS)[0]
    plan = _derive_canonical_plan(tool_name)
    stored = plan.to_dict()
    stored["actions"][0]["arguments"] = {"query": "tampered"}
    with pytest.raises((ExecutionPlanError, ExecutionPlanRuntimeError, ActionIntentError, ValueError, PermissionError)):
        reconstruct_execution_plan(stored)


def test_reconstruct_execution_plan_fails_closed_on_tampered_fingerprint():
    tool_name = sorted(KNOWN_TOOLS)[0]
    plan = _derive_canonical_plan(tool_name)
    stored = plan.to_dict()
    stored["plan_fingerprint"] = "0" * 64
    with pytest.raises((ExecutionPlanError, ExecutionPlanRuntimeError, ActionIntentError, ValueError, PermissionError)):
        reconstruct_execution_plan(stored)


def test_reconstruct_execution_plan_round_trips_the_honest_plan():
    tool_name = sorted(KNOWN_TOOLS)[0]
    plan = _derive_canonical_plan(tool_name)
    rebuilt = reconstruct_execution_plan(plan.to_dict())
    assert rebuilt.plan_fingerprint == plan.plan_fingerprint
    ok, _code, reason = gate_action_against_plan(rebuilt, action_id="step-1", tool_name=tool_name, arguments={"query": "example"})
    assert ok, reason
