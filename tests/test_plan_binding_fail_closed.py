"""B3-C5 second-pass attacker review (Session 60): plan-binding fail-closed.

Closes the last vacuous binding comparison on the validate side, in the
same family as the Session 58 request-identity and Session 59 run-identity
closures. In ``validate_against_mission`` the plan comparison was

    if proof.plan_hash and proof.plan_hash != canonical_mission_plan_identity(mission):

so a MISSION_BOUND proof carrying an EMPTY plan_hash skipped the plan
comparison entirely. Derivation refuses to mint such a proof (derive
requires the mission plan fingerprint) and verify() rejects it, but the
TOCTOU re-validation gate alone accepted a resigned empty-plan proof
without any plan check. The comparison is now strict on both sides:
PROOF_INCOMPLETE when the proof lacks a plan identity, PLAN_MISMATCH on
any mismatch against the live canonical plan identity.

Every rejection case asserts the deterministic rejection code; no
handler seam is involved (validation happens before any executor).
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import inspect
import json
from pathlib import Path

import pytest

import security.execution_proof as ep_module
from runtime_authorization import make_test_snapshot

from agent.mission import MissionStore
from agent.mission_runtime import MissionRuntime
from agent.planning import Plan, PlanStep
from security.execution_boundary import MissionExecutionBoundary
from security.execution_proof import RejectionCode


def _runtime(tmp_path):
    return MissionRuntime(
        MissionStore(Path(tmp_path) / "missions.sqlite3"),
        executor=lambda *_: {},
        authorization_snapshot_factory=make_test_snapshot,
    )


def _mission(runtime, *, request_id="req-plan"):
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


def _resign(proof):
    """Recompute binding hash + signature for a mutated proof.

    Simulates a hypothetical derivation regression that mints a
    syntactically valid (signed) proof with an empty plan binding: the
    validate gate must still reject it as incomplete.
    """
    mutated = dataclasses.replace(proof)
    binding = hashlib.sha256(
        json.dumps(mutated._binding_payload(), ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    from security.authorization_context import _DECISION_SECRET

    object.__setattr__(mutated, "execution_binding_hash", binding)
    object.__setattr__(mutated, "proof_signature", hmac.new(_DECISION_SECRET, binding.encode("utf-8"), hashlib.sha256).hexdigest())
    return mutated


def test_derive_binds_live_canonical_plan_identity(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path)))
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
    assert proof.plan_hash == ep_module.canonical_mission_plan_identity(mission)
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert ok, (reason, code)


def test_derive_fails_closed_when_no_plan_identity_available(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path)))
    # A mission whose canonical plan identity cannot be resolved must not
    # yield a proof at all: derive either raises or fails closed; it never
    # mints a proof with an empty plan binding.
    mission.progress.pop("execution_plan", None)
    object.__setattr__(mission, "plan", None)
    minted = []
    try:
        proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
        minted.append(proof)
    except (AttributeError, PermissionError):
        pass
    assert minted == [] or bool(minted[0].plan_hash)


def test_validate_fails_closed_on_proof_without_plan_binding(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path)))
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
    tampered = dataclasses.replace(proof, plan_hash="")
    ok, reason, code = MissionExecutionBoundary.validate(tampered, mission)
    assert not ok
    assert code == RejectionCode.PROOF_INCOMPLETE.value
    assert "plan binding" in reason


def test_validate_rejects_proof_of_another_plan(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path)))
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
    # The canonical plan identity is the bound ExecutionPlan fingerprint when
    # one is bound in progress; bind a different one to simulate a replan.
    mission.progress["execution_plan"] = {"plan_fingerprint": "plan-after-replan"}
    ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
    assert not ok
    assert code == RejectionCode.PLAN_MISMATCH.value


def test_verify_rejects_signed_planless_mission_bound_proof(tmp_path):
    """Even a properly signed proof with an empty plan binding is rejected."""
    mission = _with_live_run(_mission(_runtime(tmp_path)))
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
    forged = _resign(dataclasses.replace(proof, plan_hash=""))
    ok, reason, code = ep_module.ExecutionAuthorizationProof.verify(
        forged, name="status", argument=None, mission_id=mission.mission_id
    )
    assert not ok
    assert code == RejectionCode.PROOF_INCOMPLETE.value
    ok, reason, code = MissionExecutionBoundary.validate(forged, mission)
    assert not ok
    assert code == RejectionCode.PROOF_INCOMPLETE.value


def test_verify_still_accepts_fully_plan_bound_proof(tmp_path):
    mission = _with_live_run(_mission(_runtime(tmp_path)))
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
    ok, reason, code = ep_module.ExecutionAuthorizationProof.verify(
        proof, name="status", argument=None, mission_id=mission.mission_id, request_id="req-plan"
    )
    assert ok, (reason, code)


def test_plan_binding_fail_closed_drift_guard():
    """Structural drift guard: the guards must stay in the production source."""
    src = inspect.getsource(ep_module)
    assert "execution proof is missing its plan binding" in src
    # The old vacuous skip pattern must never return.
    assert "if proof.plan_hash and proof.plan_hash !=" not in src
