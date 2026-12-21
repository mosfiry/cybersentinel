"""B3-C5 second-pass attacker review (Session 67): scope-binding completeness.

Session 62 closed the owner-direct scope binding by equality at the registry
boundary, but the MISSION_BOUND class still carried a minted-but-never-
completeness-checked binding: derive() always mints the canonical fingerprint
of the scope snapshot into scope_hash, yet verify() never checked that the
field is present. The registry boundary runs verify() only for the
mission-bound class and passes no live scope, so a captured or resigned proof
with a stripped scope_hash passed the final gate (the same vacuity class
Sessions 59/64 closed for run/tool-call identity;
validate_against_mission compares the scope, but only for callers that walk
the runtime TOCTOU gate). verify() now fails closed on a stripped scope
binding, after the other completeness guards so the established rejection
taxonomy keeps precedence. The owner-direct class is structurally untouched
(it binds its scope by equality at the registry, Session 62).

Every rejection case is derivation/validation-side: no tool handler is ever
reached (handler_calls == 0 where a registry is involved).
"""

from __future__ import annotations
from security.execution_plan_runtime import verified_mission_plan_identity  # Session 80 (B3-H2) migration: direct gate calls must pass the verified plan identity

import dataclasses
import hashlib
import hmac
import inspect
import json
from pathlib import Path

import pytest

import security.execution_proof as ep_module
import tools.registry
from runtime_authorization import make_test_snapshot

from agent.mission import MissionStore
from agent.mission_runtime import MissionRuntime
from agent.planning import Plan, PlanStep
from security.authorization_context import _DECISION_SECRET
from security.execution_boundary import MissionExecutionBoundary
from security.execution_proof import (
    ExecutionAuthorizationProof,
    RejectionCode,
)
from security.mission_authorization import MissionAuthorizationSnapshot
from tools.registry import ToolSpec, execute as registry_execute


def _runtime(tmp_path):
    return MissionRuntime(
        MissionStore(Path(tmp_path) / "missions.sqlite3"),
        executor=lambda *_: {},
        authorization_snapshot_factory=make_test_snapshot,
    )


def _mission(runtime, action="status"):
    plan = Plan.initial("objective").replan(
        steps=(PlanStep("s1", "objective", action=action),), reason="test"
    )
    return runtime.create("request", "objective", plan, completion_criteria=[{"criterion_id": "goal"}], request_id="req-67")


def _snapshot_of(mission):
    return MissionAuthorizationSnapshot.from_dict(dict(mission.authorization_snapshot or {}))


def _derive_kwargs(mission):
    mission.progress["model_run_id"] = "run-live"
    return dict(
        execution_class="MISSION_BOUND",
        mission_id=mission.mission_id,
        request_id=mission.request_id,
        tool="status",
        argument=None,
        snapshot=_snapshot_of(mission),
        tool_call_id="call_x",
        run_id="run-live",
        plan_hash=mission.plan.fingerprint,
        scope=mission.scope_snapshot,
        mission_status=mission.status.value,
        lifecycle_revision=len(mission.transitions),
    )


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


def test_derive_mints_live_nonempty_scope_binding(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission))
    assert proof.scope_hash
    assert proof.scope_hash  # canonical fingerprint of the live scope snapshot
    assert proof.execution_class == "MISSION_BOUND"


def test_verify_rejects_resigned_proof_with_stripped_scope_hash(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission))
    forged = _resign(dataclasses.replace(proof, scope_hash=""))
    assert forged._computed_binding_hash() == forged.execution_binding_hash
    ok, reason, code = ExecutionAuthorizationProof.verify(forged, name="status", argument=None)
    assert ok is False
    assert code == RejectionCode.PROOF_INCOMPLETE.value
    assert "scope binding" in reason


def test_verify_rejects_whitespace_scope_hash(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission))
    for bogus in ("   ", "\t"):
        forged = _resign(dataclasses.replace(proof, scope_hash=bogus))
        ok, reason, code = ExecutionAuthorizationProof.verify(forged, name="status", argument=None)
        assert ok is False
        assert code == RejectionCode.PROOF_INCOMPLETE.value
        assert "scope binding" in reason


def test_registry_rejects_stripped_scope_proof_handler_never_runs(tmp_path, monkeypatch):
    """The core finding: a resigned mission-bound proof with a stripped scope
    binding can never execute at the final registry gate (handler_calls == 0)."""
    calls = []
    _register_status(monkeypatch, calls)
    mission = _mission(_runtime(tmp_path))
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission))
    forged = _resign(dataclasses.replace(proof, scope_hash=""))
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            mission_id=mission.mission_id,
            request_id=mission.request_id,
            mission_authorization=_snapshot_of(mission),
            execution_run_id="run-live",
            execution_proof=forged,
            execution_class="MISSION_BOUND",
        )
    assert str(excinfo.value).startswith(RejectionCode.PROOF_INCOMPLETE.value + ":")
    assert calls == [], "a stripped-scope proof must never reach the handler"


def test_tool_call_completeness_precedence_over_scope_completeness(tmp_path):
    """Established taxonomy: a proof missing both bindings is classified on
    the tool-call guard first (Session 64 order preserved)."""
    mission = _mission(_runtime(tmp_path))
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission))
    forged = _resign(dataclasses.replace(proof, tool_call_id="", scope_hash=""))
    ok, reason, code = ExecutionAuthorizationProof.verify(forged, name="status", argument=None)
    assert ok is False
    assert code == RejectionCode.PROOF_INCOMPLETE.value
    assert "tool-call identity" in reason
    assert "scope binding" not in reason


def test_run_completeness_precedence_over_scope_completeness(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission))
    forged = _resign(dataclasses.replace(proof, run_id="", scope_hash=""))
    ok, reason, code = ExecutionAuthorizationProof.verify(forged, name="status", argument=None)
    assert ok is False
    assert code == RejectionCode.PROOF_INCOMPLETE.value
    assert "execution run identity" in reason


def test_expiry_precedence_over_scope_completeness(tmp_path):
    """An expired proof stays PROOF_EXPIRED even when its scope binding is
    also stripped (expiry guard precedes the completeness guards)."""
    from datetime import datetime, timedelta, timezone

    mission = _mission(_runtime(tmp_path))
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission))
    now = datetime.now(timezone.utc)
    forged = _resign(
        dataclasses.replace(
            proof,
            created_at=(now - timedelta(seconds=600)).isoformat(),
            expires_at=(now - timedelta(seconds=500)).isoformat(),
            scope_hash="",
        )
    )
    ok, reason, code = ExecutionAuthorizationProof.verify(forged, name="status", argument=None)
    assert ok is False
    assert code == RejectionCode.PROOF_EXPIRED.value


def test_validate_against_mission_still_rejects_scope_substitution(tmp_path):
    """Regression: the TOCTOU gate keeps its strict scope equality (a live
    scope change after derivation is a SCOPE_MISMATCH, not a completeness)."""
    mission = _mission(_runtime(tmp_path))
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission))
    mission.scope_snapshot = dict(mission.scope_snapshot or {})
    mission.scope_snapshot["workspace_root"] = str(mission.scope_snapshot.get("workspace_root", "/tmp")) + "-changed"
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, mission, plan_identity=verified_mission_plan_identity(mission))
    assert ok is False
    assert code == RejectionCode.SCOPE_MISMATCH.value


def test_boundary_end_to_end_green_with_live_scope(tmp_path):
    """Regression: the production mission-bound path (live scope snapshot) is
    unaffected by the tightening."""
    mission = _mission(_runtime(tmp_path))
    mission.progress["model_run_id"] = "run-live"
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
    ok, reason, code = ExecutionAuthorizationProof.verify(proof, name="status", argument=None, mission_id=mission.mission_id, request_id=mission.request_id, run_id="run-live")
    assert ok, reason
    assert code == ""
    ok2, reason2, code2 = ExecutionAuthorizationProof.validate_against_mission(proof, mission, plan_identity=verified_mission_plan_identity(mission))
    assert ok2, reason2
    assert code2 == ""


def test_owner_direct_class_structurally_untouched(tmp_path, monkeypatch):
    """The owner-direct class keeps its Session 62 contract: verify() has no
    scope guard, and the registry enforces scope by equality, so a resigned
    owner-direct proof with a stripped scope_hash is still rejected at the
    registry with SCOPE_MISMATCH (never by a verify() completeness guard)."""
    import security.owner_policy as owner_policy
    from security.authorization import authorize_tool
    from security.authorization_context import AuthorizationContext

    monkeypatch.setattr(owner_policy, "STATE_PATH", tmp_path / "owner-policy.json")
    evidence = owner_policy._issue_evidence("username_password", "req-owner", "proof")
    context = AuthorizationContext(request_id="req-owner", owner_evidence=evidence, policy_snapshot=owner_policy.capture_policy_snapshot("req-owner", evidence))
    authorized = authorize_tool(["status", None], context=context)

    from security.execution_boundary import OwnerDirectBoundary

    calls = []
    _register_status(monkeypatch, calls)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=authorized.decision, request_id="req-owner", tool_call_id="req-owner:status")
    forged = _resign(dataclasses.replace(proof, scope_hash=""))
    ok, reason, code = ExecutionAuthorizationProof.verify(forged, name="status", argument=None)
    assert ok is True, "the owner-direct class must keep verify() scope-free"
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            authorization_decision=authorized.decision,
            request_id="req-owner",
            execution_proof=forged,
            execution_class="OWNER_DIRECT",
        )
    assert str(excinfo.value).startswith(RejectionCode.SCOPE_MISMATCH.value + ":")
    assert calls == []


def test_scope_binding_completeness_drift_guard():
    """Structural drift guard: the Session 67 verify() gate must stay in the
    production source of the proof layer, class-restricted to MISSION_BOUND
    and placed after the tool-call completeness guard."""
    src = inspect.getsource(ep_module)
    verify_src = src.split("def verify(")[1].split("def validate_against_mission(")[0]
    assert "mission-bound proof is missing its scope binding" in verify_src
    # the guard is class-restricted (the owner-direct class binds scope at the registry)
    assert 'and not str(getattr(proof, "scope_hash"' in verify_src
    # and it must follow the tool-call completeness guard (precedence order)
    assert verify_src.index("tool-call identity") < verify_src.index("scope binding")
