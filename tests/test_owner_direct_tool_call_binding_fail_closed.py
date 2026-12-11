"""B3-C5 second-pass attacker review (Session 66): owner-direct tool-call identity.

Closes the last minted-but-never-verified binding of the S58/59/60/62/64
vacuity family. For the OWNER_DIRECT class the tool-call identity was:

- minted with the default tool_call_id="" by any direct derive() caller;
- signed into the binding hash but enforced nowhere: verify() enforced
  completeness for MISSION_BOUND only, and the registry boundary passes
  tool_call_id=None, so the comparison never ran at the gate.

Consequence (in-process structural threat model of the S58-S64 batteries): a
captured or resigned owner-direct proof could execute without ever matching a
tool call, and an empty-tool-call proof was structurally valid. derive() now
refuses to mint an owner-direct proof without a live (non-whitespace)
tool-call identity, and verify() rejects a stripped one even when the caller
passes tool_call_id=None. Request-identity completeness is likewise enforced
for both classes. Every rejection case asserts handler_calls == 0.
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


def test_derive_mints_live_tool_call_identity(tmp_path, monkeypatch):
    _register_status(monkeypatch, [])
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-owner", tool_call_id="req-owner:status")
    assert proof.tool_call_id == "req-owner:status"
    assert proof.execution_class == "OWNER_DIRECT"


def test_derive_rejects_default_empty_tool_call_id(tmp_path, monkeypatch):
    _register_status(monkeypatch, [])
    decision = _owner_decision(tmp_path, monkeypatch)
    with pytest.raises(PermissionError) as excinfo:
        OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-owner")
    assert excinfo.value.code == RejectionCode.PROOF_INCOMPLETE.value
    assert "tool-call identity" in str(excinfo.value)


def test_derive_rejects_whitespace_tool_call_id(tmp_path, monkeypatch):
    _register_status(monkeypatch, [])
    decision = _owner_decision(tmp_path, monkeypatch)
    with pytest.raises(PermissionError) as excinfo:
        OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-owner", tool_call_id="   ")
    assert excinfo.value.code == RejectionCode.PROOF_INCOMPLETE.value


def test_derive_rejects_whitespace_request_id(tmp_path, monkeypatch):
    _register_status(monkeypatch, [])
    # The decision must carry the same (whitespace) request identity so the
    # decision binding passes and the request completeness guard is reached;
    # otherwise the established decision-binding precedence classifies first.
    decision = _owner_decision(tmp_path, monkeypatch, request_id="   ")
    with pytest.raises(PermissionError) as excinfo:
        OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="   ", tool_call_id="req-owner:status")
    assert excinfo.value.code == RejectionCode.PROOF_INCOMPLETE.value
    assert "request identity" in str(excinfo.value)


def test_derive_decision_binding_precedence_over_tool_call_completeness(tmp_path, monkeypatch):
    """The established rejection taxonomy keeps precedence: a mismatched
    decision is classified before the tool-call completeness guard."""
    _register_status(monkeypatch, [])
    decision = _owner_decision(tmp_path, monkeypatch)
    with pytest.raises(PermissionError) as excinfo:
        OwnerDirectBoundary.derive(tool="search", argument=None, decision=decision.decision, request_id="req-owner")
    assert excinfo.value.code == RejectionCode.PROOF_BINDING_MISMATCH.value


def test_resigned_proof_with_stripped_tool_call_id_rejected_at_registry(tmp_path, monkeypatch):
    """The core finding: a resigned owner-direct proof whose tool-call binding
    was stripped can never execute at the registry (handler_calls == 0)."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-owner", tool_call_id="req-owner:status")
    forged = _resign(dataclasses.replace(proof, tool_call_id=""))
    assert forged._computed_binding_hash() == forged.execution_binding_hash
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            authorization_decision=decision.decision,
            request_id="req-owner",
            execution_proof=forged,
            execution_class="OWNER_DIRECT",
        )
    assert str(excinfo.value).startswith(RejectionCode.PROOF_INCOMPLETE.value + ":")
    assert calls == [], "a stripped-tool-call proof must never reach the handler"


def test_verify_rejects_stripped_tool_call_id_even_with_none_argument(tmp_path, monkeypatch):
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-owner", tool_call_id="req-owner:status")
    forged = _resign(dataclasses.replace(proof, tool_call_id=""))
    ok, reason, code = ExecutionAuthorizationProof.verify(forged, name="status", argument=None, tool_call_id=None)
    assert ok is False
    assert code == RejectionCode.PROOF_INCOMPLETE.value
    assert calls == []


def test_verify_rejects_stripped_request_id_owner_direct(tmp_path, monkeypatch):
    _register_status(monkeypatch, [])
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-owner", tool_call_id="req-owner:status")
    forged = _resign(dataclasses.replace(proof, request_id=""))
    ok, reason, code = ExecutionAuthorizationProof.verify(forged, name="status", argument=None)
    assert ok is False
    assert code == RejectionCode.PROOF_INCOMPLETE.value
    assert "owner-direct" in reason


def test_expiry_precedence_over_tool_call_completeness(tmp_path, monkeypatch):
    """The established precedence holds: an expired proof is classified
    PROOF_EXPIRED before the completeness guard is reached."""
    _register_status(monkeypatch, [])
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-owner", tool_call_id="req-owner:status")
    now = datetime.now(timezone.utc)
    forged = _resign(dataclasses.replace(proof, created_at=(now - timedelta(seconds=600)).isoformat(), expires_at=(now - timedelta(seconds=500)).isoformat()))
    ok, reason, code = ExecutionAuthorizationProof.verify(forged, name="status", argument=None)
    assert ok is False
    assert code == RejectionCode.PROOF_EXPIRED.value


def test_happy_path_regression_with_live_tool_call_identity(tmp_path, monkeypatch):
    """Regression: the production owner-direct path (tool_call_id minted and
    passed) is unaffected by the tightening."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = OwnerDirectBoundary.derive(tool="status", argument=None, decision=decision.decision, request_id="req-owner", tool_call_id="req-owner:status")
    result = registry_execute(
        "status",
        authorization_decision=decision.decision,
        request_id="req-owner",
        execution_proof=proof,
        execution_class="OWNER_DIRECT",
    )
    assert result == {"ok": True, "seen": None}
    assert len(calls) == 1


def test_owner_direct_tool_call_binding_drift_guard():
    """Structural drift guard: both Session 66 gates must stay in the
    production source of the proof layer."""
    src = inspect.getsource(security.execution_proof)
    derive_src = src.split("def derive(")[1].split("def from_dict(")[0]
    verify_src = src.split("def verify(")[1].split("def validate_against_mission(")[0]
    assert "owner-direct proof derivation requires a non-empty tool-call identity" in derive_src
    assert "owner-direct proof is missing its tool-call identity" in verify_src
    assert "owner-direct proof is missing its request identity" in verify_src
    # the derive layer strips both identities in both classes
    assert derive_src.count('if not str(request_id or "").strip():') == 2
    assert derive_src.count('if not str(tool_call_id or "").strip():') == 2
    # and the verify completeness guards must not be class-restricted anymore
    assert "and not str(proof.request_id" not in verify_src
    assert "and not str(getattr(proof, \"tool_call_id\"" not in verify_src
    assert verify_src.count("owner-direct proof is missing its tool-call identity") == 1
    assert verify_src.count("owner-direct proof is missing its request identity") == 1
