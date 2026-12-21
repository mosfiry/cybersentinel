"""B3-C5 second-pass attacker review (Session 64): tool-call binding fail-closed.

Session 58 closed request identity and Session 59 closed run identity at the
proof layer, but tool_call_id remained the last vacuous mandatory binding
field of the same family: derive() minted a MISSION_BOUND proof with
tool_call_id="" for any direct caller, and verify() only compared the
tool-call identity when the caller supplied one (the registry boundary passes
tool_call_id=None), so the binding was carried in the signed payload but
enforced nowhere. This battery pins the deepest-layer contract: no
MISSION_BOUND proof may ever be minted or re-validated without a live,
non-empty tool-call identity. (Session 66 extends the same completeness
contract to the OWNER_DIRECT class; the branch-specific test below was updated
to the new contract.)

Every rejection case is derivation/validation-side: no tool handler is ever
reached.
"""

from __future__ import annotations
from security.execution_plan_runtime import verified_mission_plan_identity  # Session 80 (B3-H2) migration: direct gate calls must pass the verified plan identity

import hashlib
import hmac
import inspect

import pytest

import security.execution_proof as ep_module
from runtime_authorization import make_test_snapshot

from agent.mission import MissionStore
from agent.mission_runtime import MissionRuntime
from agent.planning import Plan, PlanStep
from security.authorization_context import _DECISION_SECRET
from security.execution_boundary import MissionExecutionBoundary
from security.execution_proof import (
    ExecutionAuthorizationProof,
    ExecutionProofError,
    RejectionCode,
)
from security.mission_authorization import MissionAuthorizationSnapshot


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
    return runtime.create("request", "objective", plan, completion_criteria=[{"criterion_id": "goal"}], request_id="req-64")


def _snapshot_of(mission):
    return MissionAuthorizationSnapshot.from_dict(dict(mission.authorization_snapshot or {}))


def _derive_kwargs(mission, tool_call_id="call_64"):
    return dict(
        execution_class="MISSION_BOUND",
        mission_id=mission.mission_id,
        request_id=mission.request_id,
        tool="status",
        argument=None,
        snapshot=_snapshot_of(mission),
        tool_call_id=tool_call_id,
        run_id="run-64",
        plan_hash=mission.plan.fingerprint,
        scope=mission.scope_snapshot,
        mission_status=mission.status.value,
        lifecycle_revision=len(mission.transitions),
    )


def _resign(proof, **overrides):
    """Re-sign a mutated proof under the in-process threat model (S58/59/60)."""
    data = proof.to_dict()
    data.update(overrides)
    forged = ExecutionAuthorizationProof.from_dict(data)
    object.__setattr__(forged, "execution_binding_hash", forged._computed_binding_hash())
    object.__setattr__(
        forged,
        "proof_signature",
        hmac.new(_DECISION_SECRET, forged.execution_binding_hash.encode("utf-8"), hashlib.sha256).hexdigest(),
    )
    return forged


from pathlib import Path  # noqa: E402  (kept close to fixture use)


def test_derive_rejects_empty_tool_call_identity(tmp_path):
    mission = _mission(_runtime(tmp_path))
    with pytest.raises(ExecutionProofError, match=RejectionCode.PROOF_INCOMPLETE.value) as exc:
        ExecutionAuthorizationProof.derive(**_derive_kwargs(mission, tool_call_id=""))
    assert "tool-call identity" in exc.value.reason


def test_derive_rejects_whitespace_tool_call_identity(tmp_path):
    mission = _mission(_runtime(tmp_path))
    for bogus in ("   ", "\t", " \t "):
        with pytest.raises(ExecutionProofError, match=RejectionCode.PROOF_INCOMPLETE.value):
            ExecutionAuthorizationProof.derive(**_derive_kwargs(mission, tool_call_id=bogus))


def test_derive_accepts_live_tool_call_identity_and_binds_it(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission))
    assert proof.tool_call_id == "call_64"
    assert proof.execution_class == "MISSION_BOUND"


def test_snapshot_classification_precedes_tool_call_guard(tmp_path):
    mission = _mission(_runtime(tmp_path))
    # Established rejection taxonomy keeps precedence: an out-of-allowlist
    # tool is TOOL_NOT_ALLOWED, not the new completeness code, even when the
    # tool-call identity is also missing.
    with pytest.raises(ExecutionProofError, match=RejectionCode.TOOL_NOT_ALLOWED.value) as exc:
        ExecutionAuthorizationProof.derive(**{**_derive_kwargs(mission, tool_call_id=""), "tool": "net.http_request"})
    assert "tool-call identity" not in exc.value.reason


def _owner_decision(tmp_path, monkeypatch, *, tool="status", argument=None, request_id="req-direct"):
    import security.owner_policy as owner_policy
    from security.authorization import authorize_tool
    from security.authorization_context import AuthorizationContext

    monkeypatch.setattr(owner_policy, "STATE_PATH", tmp_path / "owner-policy.json")
    evidence = owner_policy._issue_evidence("username_password", request_id, "proof")
    context = AuthorizationContext(request_id=request_id, owner_evidence=evidence, policy_snapshot=owner_policy.capture_policy_snapshot(request_id, evidence))
    return authorize_tool([tool, argument], context=context)


def test_owner_direct_branch_requires_tool_call_identity(tmp_path, monkeypatch):
    # Session 66 contract: the OWNER_DIRECT branch enforces the same
    # completeness contract. A derive with no tool_call_id kwarg fails closed;
    # a derive with a live tool-call identity mints and binds it.
    decision = _owner_decision(tmp_path, monkeypatch)
    assert decision.allowed and decision.decision is not None
    with pytest.raises(ExecutionProofError, match=RejectionCode.PROOF_INCOMPLETE.value) as exc:
        ExecutionAuthorizationProof.derive(
            execution_class="OWNER_DIRECT", mission_id="", tool="status", argument=None,
            decision=decision.decision, request_id="req-direct",
        )
    assert "tool-call identity" in exc.value.reason
    proof = ExecutionAuthorizationProof.derive(
        execution_class="OWNER_DIRECT", mission_id="", tool="status", argument=None,
        decision=decision.decision, request_id="req-direct", tool_call_id="req-direct:status",
    )
    assert proof.execution_class == "OWNER_DIRECT"
    assert proof.tool_call_id == "req-direct:status"


def test_verify_accepts_live_proof_with_and_without_caller_tool_call(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission))
    ok, reason, _ = ExecutionAuthorizationProof.verify(proof, name="status", argument=None, tool_call_id="call_64")
    assert ok, reason
    ok2, reason2, _ = ExecutionAuthorizationProof.verify(proof, name="status", argument=None, tool_call_id=None)
    assert ok2, reason2


def test_verify_rejects_resigned_empty_tool_call_proof(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission))
    forged = _resign(proof, tool_call_id="")
    ok, reason, code = ExecutionAuthorizationProof.verify(forged, name="status", argument=None, tool_call_id=None)
    assert not ok
    assert code == RejectionCode.PROOF_INCOMPLETE.value
    assert "tool-call identity" in reason


def test_verify_rejects_tool_call_mismatch(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission))
    ok, reason, code = ExecutionAuthorizationProof.verify(proof, name="status", argument=None, tool_call_id="call_other")
    assert not ok
    assert code == RejectionCode.PROOF_BINDING_MISMATCH.value
    assert "another tool call" in reason


def test_expiry_precedence_over_tool_call_completeness(tmp_path):
    mission = _mission(_runtime(tmp_path))
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission))
    forged = _resign(proof, tool_call_id="")
    # Established precedence preserved: an expired proof is PROOF_EXPIRED
    # before the new completeness guard fires.
    ok, reason, code = ExecutionAuthorizationProof.verify(
        forged, name="status", argument=None, tool_call_id=None,
        at="2999-01-01T00:00:00+00:00",
    )
    assert not ok
    assert code == RejectionCode.PROOF_EXPIRED.value


def test_validate_against_mission_untouched_for_live_tool_call(tmp_path):
    mission = _mission(_runtime(tmp_path))
    mission.progress["model_run_id"] = "run-64"
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission))
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, mission, plan_identity=verified_mission_plan_identity(mission))
    assert ok, (reason, code)


def test_boundary_derive_end_to_end_green(tmp_path):
    mission = _mission(_runtime(tmp_path))
    mission.progress["model_run_id"] = "run-64"
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_64")
    assert proof.tool_call_id == "call_64"
    ok, reason, code = ExecutionAuthorizationProof.verify(proof, name="status", argument=None, tool_call_id="call_64")
    assert ok, (reason, code)


def test_tool_call_binding_proof_layer_drift_guard():
    src = inspect.getsource(ep_module)
    # Both anchors exist exactly once.
    assert src.count("mission-bound proof derivation requires a non-empty tool-call identity") == 1
    assert src.count("mission-bound proof is missing its tool-call identity") == 1
    # The S58/S59 anchors are still present exactly once (no regressions).
    assert src.count("requires a non-empty execution run identity") == 1
    # The run-completeness anchor legitimately appears twice in the module
    # (derive/verify guard + validate_against_mission gate, both Session 59).
    assert src.count("is missing its execution run identity") == 2
    assert src.count("requires a non-empty request identity") == 1
    # Session 66: the owner-direct class carries the same completeness
    # contract at derive and verify (one anchor each).
    assert src.count("owner-direct proof derivation requires a non-empty tool-call identity") == 1
    assert src.count("owner-direct proof is missing its tool-call identity") == 1
    assert src.count("owner-direct proof is missing its request identity") == 1
