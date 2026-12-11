"""B3-C5 second-pass attacker review (Session 62): owner-direct scope binding.

Closes a minted-but-never-verified binding in the same vacuity family as the
Session 60 plan-binding closure. ``ExecutionAuthorizationProof.derive`` binds
``scope_hash = _fingerprint(scope or {})`` for every proof, but for the
OWNER_DIRECT class that binding was verified nowhere:

- ``verify()`` returns early after the decision/policy fingerprint checks and
  never receives a live scope context;
- ``validate_against_mission`` is mission-bound-only;
- ``tools.registry.execute`` (the last line of defense) never compared the
  proof's ``scope_hash`` to the live ``scope_context`` (zero occurrences of
  ``scope_hash`` in the registry source before this session).

A resigned owner-direct proof bound to scope A (the in-process threat model of
the Session 58/59/60/61 batteries) could therefore be replayed at the registry
with a substituted scope context B, or executed with no scope context at all,
and the substitution was invisible to every gate. ``AuthorizationDecision``
binds tool + arguments + request but not the scope context, so the decision
check could not catch it either.

The registry now fails closed on both sides for OWNER_DIRECT executions: the
live scope context must hash to exactly the binding carried in the proof, and
a proof minted with a scope context can never execute without it. Every
rejection case asserts ``handler_calls == 0``.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import inspect
import json
from pathlib import Path

import pytest

import tools.registry
import security.execution_proof as ep_module
from security.authorization_context import _DECISION_SECRET, _fingerprint
from security.execution_boundary import OwnerDirectBoundary
from security.execution_proof import RejectionCode
from tools.registry import ToolSpec, execute as registry_execute

SCOPE_A = {"program_id": "prog-1", "target_id": "tgt-1", "scope_snapshot_id": "snap-1", "url": "https://a.example"}
SCOPE_B = {"program_id": "prog-2", "target_id": "tgt-2", "scope_snapshot_id": "snap-2", "url": "https://b.example"}


def _owner_decision(tmp_path, monkeypatch, *, tool="status", argument=None, request_id="req-owner"):
    import security.owner_policy as owner_policy
    from security.authorization import authorize_tool
    from security.authorization_context import AuthorizationContext

    monkeypatch.setattr(owner_policy, "STATE_PATH", tmp_path / "owner-policy.json")
    evidence = owner_policy._issue_evidence("username_password", request_id, "proof")
    context = AuthorizationContext(request_id=request_id, owner_evidence=evidence, policy_snapshot=owner_policy.capture_policy_snapshot(request_id, evidence))
    return authorize_tool([tool, argument], context=context)


def _resign(proof):
    """Recompute binding hash + signature for a mutated proof (in-process threat model)."""
    mutated = dataclasses.replace(proof)
    binding = hashlib.sha256(
        json.dumps(mutated._binding_payload(), ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    object.__setattr__(mutated, "execution_binding_hash", binding)
    object.__setattr__(mutated, "proof_signature", hmac.new(_DECISION_SECRET, binding.encode("utf-8"), hashlib.sha256).hexdigest())
    return mutated


def _register_status(monkeypatch, calls):
    def fake_handler(argument):
        calls.append(argument)
        return {"ok": True, "seen": argument}

    monkeypatch.setitem(tools.registry.REGISTRY, "status", ToolSpec("status", "test probe", "read", True, None, fake_handler))


def test_owner_direct_scope_bound_proof_executes_with_its_own_scope(tmp_path, monkeypatch):
    """Happy path: the proof minted with scope A executes with scope A."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-owner", scope_context=SCOPE_A, tool_call_id="test:owner-call")
    assert proof.scope_hash == _fingerprint(SCOPE_A)
    result = registry_execute(
        "status",
        authorization_decision=decision.decision,
        request_id="req-owner",
        execution_proof=proof,
        execution_class="OWNER_DIRECT",
        scope_context=dict(SCOPE_A),
    )
    assert result == {"ok": True, "seen": None}
    assert len(calls) == 1


def test_owner_direct_scope_replay_with_substituted_scope_is_rejected(tmp_path, monkeypatch):
    """The core finding: a scope-A proof replayed with scope context B is rejected."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-owner", scope_context=SCOPE_A, tool_call_id="test:owner-call")
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            authorization_decision=decision.decision,
            request_id="req-owner",
            execution_proof=proof,
            execution_class="OWNER_DIRECT",
            scope_context=dict(SCOPE_B),
        )
    assert str(excinfo.value).startswith(RejectionCode.SCOPE_MISMATCH.value + ":")
    assert calls == [], "a scope-substituted replay must never reach the handler"


def test_owner_direct_proof_with_scope_cannot_execute_without_scope(tmp_path, monkeypatch):
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-owner", scope_context=SCOPE_A, tool_call_id="test:owner-call")
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            authorization_decision=decision.decision,
            request_id="req-owner",
            execution_proof=proof,
            execution_class="OWNER_DIRECT",
            scope_context=None,
        )
    assert str(excinfo.value).startswith(RejectionCode.SCOPE_MISMATCH.value + ":")
    assert calls == []


def test_owner_direct_proof_without_scope_cannot_acquire_scope_at_execution(tmp_path, monkeypatch):
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-owner", scope_context=None, tool_call_id="test:owner-call")
    assert proof.scope_hash == _fingerprint({})
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            authorization_decision=decision.decision,
            request_id="req-owner",
            execution_proof=proof,
            execution_class="OWNER_DIRECT",
            scope_context=dict(SCOPE_A),
        )
    assert str(excinfo.value).startswith(RejectionCode.SCOPE_MISMATCH.value + ":")
    assert calls == []


def test_resigned_proof_with_forged_empty_scope_binding_is_rejected(tmp_path, monkeypatch):
    """Even a properly resigned proof whose scope binding was stripped is rejected."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-owner", scope_context=SCOPE_A, tool_call_id="test:owner-call")
    forged = _resign(dataclasses.replace(proof, scope_hash=""))
    assert forged._computed_binding_hash() == forged.execution_binding_hash
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            authorization_decision=decision.decision,
            request_id="req-owner",
            execution_proof=forged,
            execution_class="OWNER_DIRECT",
            scope_context=None,
        )
    assert str(excinfo.value).startswith(RejectionCode.SCOPE_MISMATCH.value + ":")
    assert calls == []


def test_owner_direct_unscoped_execution_path_still_works(tmp_path, monkeypatch):
    """Regression: the production no-scope chat/task path is unaffected."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-owner", scope_context=None, tool_call_id="test:owner-call")
    result = registry_execute(
        "status",
        authorization_decision=decision.decision,
        request_id="req-owner",
        execution_proof=proof,
        execution_class="OWNER_DIRECT",
        scope_context=None,
    )
    assert result == {"ok": True, "seen": None}
    assert len(calls) == 1


def test_scope_rejection_precedes_handler_and_decision_binding_still_enforced(tmp_path, monkeypatch):
    """The decision binding keeps its precedence; both gates fail closed."""
    calls = []
    _register_status(monkeypatch, calls)
    decision_a = _owner_decision(tmp_path, monkeypatch, request_id="req-a")
    decision_b = _owner_decision(tmp_path, monkeypatch, request_id="req-b")
    proof_a = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision_a.decision, request_id="req-a", scope_context=SCOPE_A, tool_call_id="test:owner-call")
    # Substituted decision: rejected before any handler (existing contract).
    with pytest.raises(PermissionError):
        registry_execute(
            "status",
            authorization_decision=decision_b.decision,
            request_id="req-b",
            execution_proof=proof_a,
            execution_class="OWNER_DIRECT",
            scope_context=dict(SCOPE_A),
        )
    assert calls == []
    # Substituted scope with the honest decision: rejected by the new gate.
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            authorization_decision=decision_a.decision,
            request_id="req-a",
            execution_proof=proof_a,
            execution_class="OWNER_DIRECT",
            scope_context=dict(SCOPE_B),
        )
    assert str(excinfo.value).startswith(RejectionCode.SCOPE_MISMATCH.value + ":")
    assert calls == []


def test_mission_bound_scope_binding_gate_unchanged(tmp_path, monkeypatch):
    """The mission-bound class keeps its runtime scope gate (validate_against_mission)."""
    from runtime_authorization import make_test_snapshot

    from agent.mission import MissionStore
    from agent.mission_runtime import MissionRuntime
    from agent.planning import Plan, PlanStep
    from security.execution_boundary import MissionExecutionBoundary

    runtime = MissionRuntime(MissionStore(Path(tmp_path) / "missions.sqlite3"), executor=lambda *_: {}, authorization_snapshot_factory=make_test_snapshot)
    plan = Plan.initial("objective").replan(steps=(PlanStep("s1", "objective", action="status"),), reason="test")
    mission = runtime.create("request", "objective", plan, request_id="req-plan", completion_criteria=[{"criterion_id": "goal"}])
    mission.progress["model_run_id"] = "run-live"
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
    assert proof.scope_hash == _fingerprint(mission.scope_snapshot or {})
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert ok, (reason, code)
    # A tampered live scope snapshot still fails the mission gate (SCOPE_MISMATCH).
    object.__setattr__(mission, "scope_snapshot", {"program_id": "prog-2"})
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert not ok
    assert code == RejectionCode.SCOPE_MISMATCH.value


def test_owner_direct_scope_binding_drift_guard():
    """Structural drift guard: the registry scope-binding gate must stay in the production source."""
    src = inspect.getsource(tools.registry)
    assert "execution proof scope binding does not match the live scope context" in src
    # The gate must compare the proof's scope_hash to the live scope context.
    assert "scope_hash" in src.split("def execute(")[-1]
    assert RejectionCode.SCOPE_MISMATCH.value in src.split("def execute(")[-1]
