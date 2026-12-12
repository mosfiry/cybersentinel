"""B3-C5 Session 68 adversarial verification: live tool-call identity at the registry gate.

Session 66 proved the tool-call identity is non-empty and signed. Session 68
proves the other half of the contract: the identity inside an
ExecutionAuthorizationProof is COMPARED at the registry execution boundary
against a live identity minted OUTSIDE the proof object.

Finding verified from source before the repair (commit d9d17d94d01f):
tools/registry.py called ExecutionAuthorizationProof.verify without
tool_call_id, and verify() compares only when the caller supplies one
(established kwarg semantics, shared with mission_id/run_id). A signed
owner-direct proof minted for tool call A could therefore execute at tool
call B (same tool, argument, decision, scope context and request identity)
with the comparison skipped entirely.

The repair passes the live identity from every production owner-direct call
site (core/engine.py, agent/task_runtime.py x2,
security/execution_boundary.py) into registry.execute -> verify(). Every
rejection case below asserts handler_calls == 0.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import inspect
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import security.execution_proof
import tools.registry
from security.authorization_context import _DECISION_SECRET
from security.execution_proof import ExecutionAuthorizationProof, RejectionCode
from security.execution_boundary import OwnerDirectBoundary
from tools.registry import ToolSpec, execute as registry_execute


def _owner_decision(tmp_path, monkeypatch, *, tool="status", argument=None, request_id="req-live"):
    import security.owner_policy as owner_policy
    from security.authorization import authorize_tool
    from security.authorization_context import AuthorizationContext

    monkeypatch.setattr(owner_policy, "STATE_PATH", tmp_path / "owner-policy.json")
    evidence = owner_policy._issue_evidence("username_password", request_id, "proof")
    context = AuthorizationContext(request_id=request_id, owner_evidence=evidence, policy_snapshot=owner_policy.capture_policy_snapshot(request_id, evidence))
    return authorize_tool([tool, argument], context=context)


def _register_status(monkeypatch, calls):
    def fake_handler(argument):
        calls.append(argument)
        return {"ok": True, "seen": argument}

    monkeypatch.setitem(tools.registry.REGISTRY, "status", ToolSpec("status", "test probe", "read", True, None, fake_handler))


def _code(exc) -> str:
    """Registry rejections are PermissionError with the classified code as the
    message prefix; derive() rejections carry a typed .code attribute."""
    code = getattr(exc, "code", None)
    if code:
        return str(code)
    return str(exc).split(":", 1)[0]


def _derive(decision, *, tool_call_id, request_id="req-live"):
    return OwnerDirectBoundary.derive(
        tool="status",
        argument=None,
        decision=decision.decision,
        request_id=request_id,
        tool_call_id=tool_call_id,
    )


def test_proof_for_call_a_rejected_at_live_call_b(tmp_path, monkeypatch):
    """The core adversarial case: a correctly signed owner-direct proof minted
    for tool call A cannot execute at live tool call B (handler_calls == 0)."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=proof,
            tool_call_id="req-live:call-B",
        )
    assert _code(excinfo.value) == RejectionCode.PROOF_BINDING_MISMATCH.value
    assert "another tool call" in str(excinfo.value)
    assert calls == []


def test_matching_live_identity_executes(tmp_path, monkeypatch):
    """The live identity minted independently of the proof object matches the
    proof binding: the execution proceeds exactly once."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    result = registry_execute(
        "status",
        None,
        authorization_decision=decision.decision,
        request_id="req-live",
        execution_proof=proof,
        tool_call_id="req-live:call-A",
    )
    assert result == {"ok": True, "seen": None}
    assert calls == [None]


def test_empty_live_identity_cannot_match_a_bound_proof(tmp_path, monkeypatch):
    """An empty or whitespace live identity never satisfies a proof bound to a
    real tool call: the comparison runs and rejects (handler_calls == 0)."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    for live in ("", "   "):
        with pytest.raises(PermissionError) as excinfo:
            registry_execute(
                "status",
                None,
                authorization_decision=decision.decision,
                request_id="req-live",
                execution_proof=proof,
                tool_call_id=live,
            )
        assert _code(excinfo.value) == RejectionCode.PROOF_BINDING_MISMATCH.value
    assert calls == []


def test_stripped_proof_identity_rejected_even_without_live_identity(tmp_path, monkeypatch):
    """Session 66 completeness is preserved at the gate: a resigned proof whose
    tool-call identity was stripped is rejected (PROOF_INCOMPLETE) even when
    the caller supplies no live identity (the comparison would be skipped)."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    stripped = dataclasses.replace(proof, tool_call_id="")
    binding = hashlib.sha256(
        json.dumps(stripped._binding_payload(), ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    object.__setattr__(stripped, "execution_binding_hash", binding)
    object.__setattr__(stripped, "proof_signature", hmac.new(_DECISION_SECRET, binding.encode("utf-8"), hashlib.sha256).hexdigest())
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=stripped,
        )
    assert _code(excinfo.value) == RejectionCode.PROOF_INCOMPLETE.value
    assert calls == []


def test_cross_call_replay_with_stolen_decision_rejected(tmp_path, monkeypatch):
    """A second owner authenticated for the SAME tool under a DIFFERENT request
    cannot replay call A's proof: request binding classifies before the live
    tool-call comparison (handler_calls == 0)."""
    calls = []
    _register_status(monkeypatch, calls)
    decision_a = _owner_decision(tmp_path, monkeypatch, request_id="req-A")
    proof = _derive(decision_a, tool_call_id="req-A:call-A", request_id="req-A")
    decision_b = _owner_decision(tmp_path, monkeypatch, request_id="req-B")
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            None,
            authorization_decision=decision_b.decision,
            request_id="req-B",
            execution_proof=proof,
            tool_call_id="req-B:call-A",
        )
    assert _code(excinfo.value) == RejectionCode.PROOF_BINDING_MISMATCH.value
    assert "another request" in str(excinfo.value)
    assert calls == []


def test_expired_proof_precedence_over_live_identity_mismatch(tmp_path, monkeypatch):
    """The established taxonomy keeps precedence: expiry classifies before the
    live tool-call comparison (handler_calls == 0)."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    expired = dataclasses.replace(
        proof,
        created_at=(datetime.now(timezone.utc) - timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
        expires_at=(datetime.now(timezone.utc) - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
    )
    binding = hashlib.sha256(
        json.dumps(expired._binding_payload(), ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    object.__setattr__(expired, "execution_binding_hash", binding)
    object.__setattr__(expired, "proof_signature", hmac.new(_DECISION_SECRET, binding.encode("utf-8"), hashlib.sha256).hexdigest())
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=expired,
            tool_call_id="req-live:call-B",
        )
    assert _code(excinfo.value) == RejectionCode.PROOF_EXPIRED.value
    assert calls == []


def test_proof_reuse_within_same_live_identity_documented(tmp_path, monkeypatch):
    """Honest scope note: a proof reused for a SECOND execution carrying the
    SAME live identity still executes -- single-use proof nonces are exactly
    the Case 15 PLANNED item awaiting the owner decision. This test pins the
    current behavior so the Case 15 closure flips it deliberately."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    for _ in range(2):
        result = registry_execute(
            "status",
            None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=proof,
            tool_call_id="req-live:call-A",
        )
        assert result == {"ok": True, "seen": None}
    assert calls == [None, None]


def test_owner_direct_boundary_execute_passes_live_identity(tmp_path, monkeypatch):
    """End-to-end through the canonical boundary: the identity argument handed
    to OwnerDirectBoundary.execute reaches the registry verification gate."""
    captured = {}

    def spy_execute(tool, argument, **kwargs):
        captured.update(kwargs)
        return {"ok": True}

    decision = _owner_decision(tmp_path, monkeypatch)
    OwnerDirectBoundary.execute(
        tool="status",
        argument=None,
        decision=decision.decision,
        request_id="req-live",
        tool_call_id="req-live:call-A",
        execute=spy_execute,
    )
    assert captured.get("tool_call_id") == "req-live:call-A"
    proof = captured.get("execution_proof")
    assert proof is not None and proof.tool_call_id == "req-live:call-A"


def test_drift_guard_live_identity_reaches_verify_and_production_sites():
    """Source-level drift guard: the registry signature accepts a live
    tool_call_id, hands it to verify(), and every production owner-direct call
    site supplies a live identity minted outside the proof object."""
    root = Path(__file__).resolve().parents[1]
    reg_src = (root / "tools" / "registry.py").read_text(encoding="utf-8")
    assert "tool_call_id: str | None = None" in reg_src
    assert "run_id=execution_run_id, tool_call_id=tool_call_id)" in reg_src
    eng_src = (root / "core" / "engine.py").read_text(encoding="utf-8")
    assert 'tool_call_identity = f"{request_id}:{final_plan_hash}:{name}"' in eng_src
    assert "tool_call_id=tool_call_identity if proof is not None else None)" in eng_src
    trt_src = (root / "agent" / "task_runtime.py").read_text(encoding="utf-8")
    assert 'tool_call_identity = f"{request_id}:{name}"' in trt_src
    assert "execution_proof=proof, tool_call_id=tool_call_identity)" in trt_src
    assert "execution_proof=proof, tool_call_id=call.call_id)" in trt_src
    eb_src = (root / "security" / "execution_boundary.py").read_text(encoding="utf-8")
    assert "execution_class=ExecutionClass.OWNER_DIRECT.value, tool_call_id=tool_call_id," in eb_src
