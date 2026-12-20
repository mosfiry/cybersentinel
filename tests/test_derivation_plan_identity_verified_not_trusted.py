"""B3-C5 Session 79 (B3-H2) adversarial battery: derivation-side canonical
plan identity verified, not trusted.

Session 73 made the VALIDATION side verified-not-trusted: the canonical
boundary reconstructs every bound plan before accepting a proof verdict.
The DERIVATION side still read the stored plan_fingerprint string verbatim
(execution_proof.canonical_mission_plan_identity) and, when a canonical
binding existed but was unreadable (empty fingerprint, non-dict value,
tampered content), silently fell back to the legacy Plan fingerprint: a
proof could be minted bound to the legacy identity while a canonical
binding existed, silently mixing the two identities the layer contract
keeps apart (INV-C4-7/8/9).

MissionExecutionBoundary.derive now routes the default plan identity
through security.execution_plan_runtime.verified_mission_plan_identity:
while a binding exists the legacy fallback is forbidden, the stored
binding is reconstructed (content, registered containment, mission and
plan fingerprints all verified) and the RECOMPUTED fingerprint is the
canonical identity; any reconstruction failure yields the Session 61
deterministic never-matching identity "" instead of minting any identity
from an unreadable binding. Missions with no binding at all keep the
legacy identity (unchanged compatibility) and missions without a plan
object keep the Session 61 "" identity.

No handler seam is involved: identity computation happens before any
executor, so handler_calls == 0 by construction on every rejection path.

Honest CI log: the first battery push (6ebf265d60e7) failed 5 cases because
it expected a minted empty-bound proof; the production code refuses to mint
any proof without a plan fingerprint (ExecutionProofError PROOF_INCOMPLETE),
a strictly stronger fail-closed outcome. Expectations aligned here without
any production change.
"""

from __future__ import annotations

import inspect
from pathlib import Path

import pytest

import security.execution_boundary as eb_module
import security.execution_plan_runtime as epr_module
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
from security.execution_proof import RejectionCode


def _runtime(tmp_path):
    return MissionRuntime(
        MissionStore(Path(tmp_path) / "missions.sqlite3"),
        executor=lambda *_: {},
        authorization_snapshot_factory=make_test_snapshot,
    )


def _mission(runtime, *, request_id="req-derivation-identity"):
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

def _derive_rejected(mission):
    """Classification B (CI 6ebf265d60e7 = 5 failed / 1903 passed): an
    unreadable or tampered binding yields the deterministic never-matching
    identity "" at the identity layer, and ExecutionAuthorizationProof.derive
    refuses to mint a mission-bound proof without a plan fingerprint. The
    production outcome is therefore STRONGER than minting an empty-bound
    proof: no proof exists at all (ExecutionProofError, PROOF_INCOMPLETE),
    so nothing can reach any executor. The battery asserts the real
    production contract."""
    from security.execution_proof import ExecutionProofError

    with pytest.raises(ExecutionProofError) as excinfo:
        _proof(mission)
    assert excinfo.value.code == RejectionCode.PROOF_INCOMPLETE.value
    assert "plan fingerprint" in str(excinfo.value)
    return excinfo.value


def _bound_mission_with_proof(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path)))
    _bind_plan(mission)
    proof = _proof(mission)
    return mission, proof


def test_honest_bound_identity_is_the_recomputed_fingerprint(tmp_path):
    """Happy path: no over-tightening. The recomputed fingerprint equals the
    stored one, the proof binds it, and the boundary validates the proof."""
    mission, proof = _bound_mission_with_proof(tmp_path)
    stored = mission.progress["execution_plan"]
    assert verified_mission_plan_identity(mission) == stored["plan_fingerprint"]
    assert proof.plan_hash == stored["plan_fingerprint"]
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert ok, (reason, code)


def test_forged_fingerprint_string_is_never_bound(tmp_path):
    """A stored binding whose fingerprint string lies is reconstructed from
    content: the recomputed fingerprint diverges, the identity is the
    deterministic never-matching "", and no proof binds the forged string
    (or the legacy fingerprint)."""
    mission, _proof_unused = _bound_mission_with_proof(tmp_path)
    stored = dict(mission.progress["execution_plan"])
    stored["plan_fingerprint"] = "forged-plan-fingerprint"
    mission.progress["execution_plan"] = stored
    assert verified_mission_plan_identity(mission) == ""
    _derive_rejected(mission)


def test_tampered_stored_content_yields_never_matching_identity(tmp_path):
    mission, _ = _bound_mission_with_proof(tmp_path)
    stored = dict(mission.progress["execution_plan"])
    stored["actions"] = [dict(stored["actions"][0], arguments={"query": "evil"})]
    mission.progress["execution_plan"] = stored
    assert verified_mission_plan_identity(mission) == ""
    _derive_rejected(mission)


def test_unreadable_binding_never_falls_back_to_legacy_identity(tmp_path):
    """An empty stored binding must not mint a legacy-bound proof: the
    legacy fallback is forbidden while a binding exists."""
    mission, _ = _bound_mission_with_proof(tmp_path)
    mission.progress["execution_plan"] = {}
    assert verified_mission_plan_identity(mission) == ""
    assert verified_mission_plan_identity(mission) != mission.plan.fingerprint
    _derive_rejected(mission)


def test_non_dict_binding_fails_closed(tmp_path):
    mission, _ = _bound_mission_with_proof(tmp_path)
    mission.progress["execution_plan"] = "garbage"
    assert verified_mission_plan_identity(mission) == ""
    _derive_rejected(mission)


def test_none_binding_fails_closed(tmp_path):
    mission, _ = _bound_mission_with_proof(tmp_path)
    mission.progress["execution_plan"] = None
    assert verified_mission_plan_identity(mission) == ""
    _derive_rejected(mission)


def test_mission_without_binding_keeps_legacy_identity(tmp_path):
    """Legacy compatibility: no binding at all keeps the legacy Plan
    fingerprint and the honest legacy proof still validates."""
    mission = _with_live_run(_mission(_runtime(tmp_path)))
    mission.progress.pop("execution_plan", None)
    assert verified_mission_plan_identity(mission) == mission.plan.fingerprint
    proof = _proof(mission)
    assert proof.plan_hash == mission.plan.fingerprint
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert ok, (reason, code)


def test_mission_without_plan_object_keeps_empty_identity(tmp_path):
    """Session 61 semantics preserved: no binding and no plan object yields
    the deterministic never-matching "" identity."""
    mission = _with_live_run(_mission(_runtime(tmp_path)))
    mission.progress.pop("execution_plan", None)
    plan = mission.plan
    mission.plan = None
    try:
        assert verified_mission_plan_identity(mission) == ""
    finally:
        mission.plan = plan


def test_self_consistent_binding_binds_content_identity(tmp_path):
    """A self-consistent stored binding is reconstructed from CONTENT: the
    identity is the recomputed fingerprint of what is bound, and a proof
    derived against it validates (provenance remains the store integrity
    hash's job; the identity layer only guarantees content agreement)."""
    mission = _with_live_run(_mission(_runtime(tmp_path)))
    _bind_plan(mission)
    other = _bind_plan(mission, arguments={"query": "second-binding"})
    mission.progress["execution_plan"] = dict(other.to_dict())
    assert verified_mission_plan_identity(mission) == other.plan_fingerprint
    proof = _proof(mission)
    assert proof.plan_hash == other.plan_fingerprint
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert ok, (reason, code)


def test_derivation_routes_through_verified_identity():
    """Drift guard: the boundary's derive path uses the verified runtime
    identity, never the trusted stored-string reader."""
    src = inspect.getsource(eb_module)
    assert "verified_mission_plan_identity" in src
    assert "canonical_mission_plan_identity(mission)" not in src
    assert "Session 79 (B3-H2)" in src
    runtime_src = inspect.getsource(epr_module)
    assert "def verified_mission_plan_identity" in runtime_src
    assert "verified_mission_plan_identity" in epr_module.__all__
