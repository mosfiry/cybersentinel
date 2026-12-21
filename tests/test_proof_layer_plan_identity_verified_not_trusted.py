"""B3-C5 Session 80 (B3-H2) adversarial battery: the proof-layer plan gate is
verified, not trusted.

Session 73 made the boundary's VALIDATION side verified-not-trusted and
Session 79 made the DERIVATION side verified-not-trusted, but the proof
layer's own TOCTOU gate (ExecutionAuthorizationProof.validate_against_mission)
still compared the proof's plan binding against the STORED
progress["execution_plan"]["plan_fingerprint"] string verbatim
(canonical_mission_plan_identity) with its silent legacy fallback while a
canonical binding existed. A caller that trusts the stored string could pass
a fingerprint-only forged binding through the proof gate itself; only the
boundary's post-check reconstruction stood behind it.

Session 80 closes the proof layer: validate_against_mission takes the
canonical-verified plan identity from its caller (the canonical boundary,
which recomputes it from the bound plan's verified content) and FAILS CLOSED
with PLAN_MISMATCH when no verified identity is supplied. A forged
fingerprint-only binding can therefore pass no gate by matching the stored
string, at any layer. canonical_plan_identity (the last trusted-string
identity helper) now delegates to verified_mission_plan_identity.

Honest missions are unchanged: the verified identity of a self-consistent
binding equals the stored fingerprint, so every honest derivation and
validation is byte-for-byte the same outcome.

No handler seam is involved: identity comparison happens before any
executor, so handler_calls == 0 by construction on every rejection path.
"""

from __future__ import annotations

import inspect
from pathlib import Path

import pytest

import security.execution_boundary as eb_module
import security.execution_plan_runtime as epr_module
import security.execution_proof as ep_module
from runtime_authorization import make_test_snapshot

from agent.mission import MissionStore
from agent.mission_runtime import MissionRuntime
from agent.model_protocol import ToolCallProposal
from agent.planning import Plan, PlanStep
from security.execution_boundary import MissionExecutionBoundary
from security.execution_plan_runtime import (
    bind_execution_plan,
    derive_mission_execution_plan,
    verified_mission_plan_identity,
)
from security.execution_proof import (
    ExecutionAuthorizationProof,
    RejectionCode,
)


def _runtime(tmp_path):
    return MissionRuntime(
        MissionStore(Path(tmp_path) / "missions.sqlite3"),
        executor=lambda *_: {},
        authorization_snapshot_factory=make_test_snapshot,
    )


def _mission(runtime, *, request_id="req-proof-layer-identity"):
    plan = Plan.initial("objective").replan(
        steps=(PlanStep("s1", "objective", action="status"),), reason="test"
    )
    return runtime.create(
        "request",
        "objective",
        plan,
        request_id=request_id,
        completion_criteria=[{"criterion_id": "goal"}],
    )


def _with_live_run(mission, run_id="run-live"):
    mission.progress["model_run_id"] = run_id
    return mission


def _bind_plan(mission, *, arguments=None):
    proposal = ToolCallProposal.create(
        "status",
        {} if arguments is None else dict(arguments),
        mission_id=mission.mission_id,
        tool_call_id="call_1",
    )
    plan = derive_mission_execution_plan(mission, [proposal])
    bind_execution_plan(mission, plan)
    return plan


def _proof(mission, tool_call_id="call_x"):
    return MissionExecutionBoundary.derive(
        mission, tool="status", argument=None, tool_call_id=tool_call_id
    )


def _bound_mission_with_proof(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path)))
    _bind_plan(mission)
    proof = _proof(mission)
    return mission, proof


def test_honest_bound_mission_validates_with_verified_identity(tmp_path):
    """Happy path: no over-tightening. The verified identity of a
    self-consistent binding equals the stored fingerprint and the honest
    proof validates at the proof layer itself."""
    mission, proof = _bound_mission_with_proof(tmp_path)
    verified = verified_mission_plan_identity(mission)
    assert verified == mission.progress["execution_plan"]["plan_fingerprint"]
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(
        proof, mission, plan_identity=verified
    )
    assert ok, (reason, code)


def test_legacy_mission_without_binding_still_validates(tmp_path):
    """Legacy compatibility: no canonical binding keeps the legacy Plan
    fingerprint and the honest legacy proof still validates."""
    mission = _with_live_run(_mission(_runtime(tmp_path)))
    mission.progress.pop("execution_plan", None)
    proof = _proof(mission)
    assert proof.plan_hash == mission.plan.fingerprint
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(
        proof, mission, plan_identity=verified_mission_plan_identity(mission)
    )
    assert ok, (reason, code)


def test_unverified_caller_fails_closed(tmp_path):
    """The core Session 80 contract: a caller that does not verify the
    binding (plan_identity omitted) is rejected PLAN_MISMATCH even for an
    honest mission. No caller can opt back into trusting the stored string."""
    mission, proof = _bound_mission_with_proof(tmp_path)
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, mission)
    assert not ok
    assert code == RejectionCode.PLAN_MISMATCH.value
    assert "not verified by the canonical boundary" in reason


def test_forged_fingerprint_only_stub_never_passes_by_matching_the_string(tmp_path):
    """A fingerprint-only forged binding whose stored fingerprint equals the
    proof binding: the old gate compared against exactly that string and
    passed. The verified identity is recomputed from content, diverges, and
    the gate rejects; the boundary rejects too."""
    mission, proof = _bound_mission_with_proof(tmp_path)
    stored_fingerprint = mission.progress["execution_plan"]["plan_fingerprint"]
    mission.progress["execution_plan"] = {
        "plan_fingerprint": stored_fingerprint,
        "actions": [],
        "mission_fingerprint": stored_fingerprint,
    }
    verified = verified_mission_plan_identity(mission)
    assert verified == ""
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(
        proof, mission, plan_identity=verified
    )
    assert not ok
    assert code == RejectionCode.PLAN_MISMATCH.value
    ok2, reason2, code2 = MissionExecutionBoundary.validate(proof, mission)
    assert not ok2
    assert code2 == RejectionCode.PLAN_MISMATCH.value


def test_tampered_stored_content_never_mints_a_matching_identity(tmp_path):
    """Tampered stored actions: the verified identity is the deterministic
    never-matching "", so even the honest proof's binding cannot match."""
    mission, proof = _bound_mission_with_proof(tmp_path)
    stored = dict(mission.progress["execution_plan"])
    stored["actions"] = [dict(stored["actions"][0], arguments={"query": "evil"})]
    mission.progress["execution_plan"] = stored
    assert verified_mission_plan_identity(mission) == ""
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(
        proof, mission, plan_identity=verified_mission_plan_identity(mission)
    )
    assert not ok
    assert code == RejectionCode.PLAN_MISMATCH.value


@pytest.mark.parametrize("garbage", [{}, "garbage", 17, None, []])
def test_unreadable_bindings_fail_closed_at_the_proof_layer(tmp_path, garbage):
    mission, proof = _bound_mission_with_proof(tmp_path)
    mission.progress["execution_plan"] = garbage
    verified = verified_mission_plan_identity(mission)
    assert verified == ""
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(
        proof, mission, plan_identity=verified
    )
    assert not ok
    assert code == RejectionCode.PLAN_MISMATCH.value


def test_empty_plan_identity_is_never_an_accepted_identity(tmp_path):
    """A caller passing the never-matching "" identity cannot smuggle an
    acceptance: the proof always carries a non-empty plan binding, so the
    comparison rejects deterministically."""
    mission, proof = _bound_mission_with_proof(tmp_path)
    assert str(proof.plan_hash).strip()
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(
        proof, mission, plan_identity=""
    )
    assert not ok
    assert code == RejectionCode.PLAN_MISMATCH.value


def test_rejection_precedence_is_preserved(tmp_path):
    """Established precedence survives: a proof bound to another mission is
    PROOF_BINDING_MISMATCH before the plan gate is even reached, with or
    without a verified identity."""
    mission, proof = _bound_mission_with_proof(tmp_path)
    other = _with_live_run(
        _mission(_runtime(tmp_path), request_id="req-other"), run_id="run-other"
    )
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, other)
    assert not ok
    assert code == RejectionCode.PROOF_BINDING_MISMATCH.value
    ok2, _, code2 = ExecutionAuthorizationProof.validate_against_mission(
        proof, other, plan_identity=verified_mission_plan_identity(other)
    )
    assert not ok2
    assert code2 == RejectionCode.PROOF_BINDING_MISMATCH.value


def test_owner_direct_proof_still_rejected_regardless_of_plan_identity(tmp_path):
    """The class gate stays first: an OWNER_DIRECT proof can never execute
    mission-bound tools, with or without a verified plan identity."""
    from security.execution_boundary import OwnerDirectBoundary
    from security.authorization import AuthorizationDecision

    mission, _ = _bound_mission_with_proof(tmp_path)
    decision = AuthorizationDecision.deny(
        request_id="req-od", tool="status", reason="battery"
    ) if hasattr(AuthorizationDecision, "deny") else None
    if decision is None:
        pytest.skip("AuthorizationDecision factory unavailable")
    proof = OwnerDirectBoundary.derive(
        tool="status", argument=None, decision=decision,
        request_id="req-od", tool_call_id="call_od",
    )
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(
        proof, mission, plan_identity=verified_mission_plan_identity(mission)
    )
    assert not ok
    assert code == RejectionCode.EXECUTION_CLASS_MISMATCH.value


def test_canonical_plan_identity_delegates_to_the_verified_identity(tmp_path):
    """The last trusted-string identity helper is gone: canonical_plan_identity
    recomputes from verified content and never falls back to legacy while a
    binding exists."""
    mission, _ = _bound_mission_with_proof(tmp_path)
    assert epr_module.canonical_plan_identity(mission) == verified_mission_plan_identity(mission)
    stored = dict(mission.progress["execution_plan"])
    stored["actions"] = [dict(stored["actions"][0], arguments={"query": "evil"})]
    mission.progress["execution_plan"] = stored
    assert epr_module.canonical_plan_identity(mission) == ""
    legacy = _with_live_run(_mission(_runtime(tmp_path), request_id="req-legacy-2"))
    legacy.progress.pop("execution_plan", None)
    assert epr_module.canonical_plan_identity(legacy) == legacy.plan.fingerprint


def test_proof_layer_plan_gate_drift_guard():
    """Drift guard: the fail-closed contract lives in the proof layer, the
    boundary supplies the verified identity, and the proof layer never
    imports the canonical layer (module level)."""
    src = inspect.getsource(ep_module)
    assert "if plan_identity is None:" in src
    assert "not verified by the canonical boundary" in src
    assert "Session 80 (B3-H2)" in src
    assert "from security.execution_plan_runtime" not in src
    ebsrc = inspect.getsource(eb_module)
    assert "plan_identity=verified_plan_identity" in ebsrc
    assert "Session 80 (B3-H2)" in ebsrc
    eprsrc = inspect.getsource(epr_module)
    assert "def verified_mission_plan_identity" in eprsrc
    assert "Session 80 (B3-H2): delegates" in eprsrc
    assert eprsrc.count("return verified_mission_plan_identity(mission)") == 1
