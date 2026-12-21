"""B3-C5 second-pass attacker review (Session 59): run-binding fail-closed at the proof layer.

Session 57 closed the boundary call sites and Session 58 closed request
identity at ExecutionAuthorizationProof.derive, but the derive method itself
still minted a MISSION_BOUND proof with run_id="" for any direct caller, and
both run comparisons (verify() when the caller passes run_id=None, and
validate_against_mission when both sides are empty) were vacuous. This
battery pins the deepest-layer contract: no MISSION_BOUND proof may ever be
minted or re-validated without a live, non-empty execution run identity.
OWNER_DIRECT is structurally untouched (its branch never checks run
identity, by design).

Every rejection case is derivation/validation-side: no tool handler is ever
reached.
"""

from __future__ import annotations
from security.execution_plan_runtime import verified_mission_plan_identity  # Session 80 (B3-H2) migration: direct gate calls must pass the verified plan identity

import inspect
from pathlib import Path

import pytest

import security.execution_proof as ep_module
from runtime_authorization import make_test_snapshot

from agent.mission import MissionStore
from agent.mission_runtime import MissionRuntime
from agent.planning import Plan, PlanStep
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
    return runtime.create("request", "objective", plan, completion_criteria=[{"criterion_id": "goal"}], request_id="req-59")


def _snapshot_of(mission):
    return MissionAuthorizationSnapshot.from_dict(dict(mission.authorization_snapshot or {}))


def _derive_kwargs(mission, run_id="run-live"):
    return dict(
        execution_class="MISSION_BOUND",
        mission_id=mission.mission_id,
        request_id=mission.request_id,
        tool="status",
        argument=None,
        snapshot=_snapshot_of(mission),
        tool_call_id="call_x",
        run_id=run_id,
        plan_hash=mission.plan.fingerprint,
        scope=mission.scope_snapshot,
        mission_status=mission.status.value,
        lifecycle_revision=len(mission.transitions),
    )


def test_derive_rejects_empty_run_identity(tmp_path):
    mission = _mission(_runtime(tmp_path))
    with pytest.raises(ExecutionProofError, match=RejectionCode.PROOF_INCOMPLETE.value) as exc:
        ExecutionAuthorizationProof.derive(**_derive_kwargs(mission, run_id=""))
    assert "execution run identity" in exc.value.reason


def test_derive_rejects_whitespace_run_identity(tmp_path):
    mission = _mission(_runtime(tmp_path))
    for bogus in ("   ", "\t", " \t "):
        with pytest.raises(ExecutionProofError, match=RejectionCode.PROOF_INCOMPLETE.value):
            ExecutionAuthorizationProof.derive(**_derive_kwargs(mission, run_id=bogus))


def test_derive_accepts_live_run_identity_and_binds_it(tmp_path):
    mission = _mission(_runtime(tmp_path))
    mission.progress["model_run_id"] = "run-live"
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission, run_id="run-live"))
    assert proof.run_id == "run-live"
    assert proof.execution_class == "MISSION_BOUND"


def test_boundary_derive_still_end_to_end_green(tmp_path):
    mission = _mission(_runtime(tmp_path))
    mission.progress["model_run_id"] = "run-live"
    proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
    assert proof.run_id == "run-live"
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, mission, plan_identity=verified_mission_plan_identity(mission))
    assert ok, reason


def test_validate_rejects_proof_when_live_run_changes(tmp_path):
    mission = _mission(_runtime(tmp_path))
    mission.progress["model_run_id"] = "run-A"
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission, run_id="run-A"))
    mission.progress["model_run_id"] = "run-B"
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, mission, plan_identity=verified_mission_plan_identity(mission))
    assert not ok
    assert code == RejectionCode.RUN_MISMATCH.value
    assert "another execution run" in reason


def test_validate_no_longer_vacuous_when_live_run_empty(tmp_path):
    mission = _mission(_runtime(tmp_path))
    mission.progress["model_run_id"] = "run-A"
    proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission, run_id="run-A"))
    progress = dict(mission.progress or {})
    progress.pop("model_run_id", None)
    progress.pop("execution_run_id", None)
    mission.progress = progress
    ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, mission, plan_identity=verified_mission_plan_identity(mission))
    assert not ok
    assert code == RejectionCode.RUN_MISMATCH.value


def test_branch_separation_request_then_run(tmp_path):
    mission = _mission(_runtime(tmp_path))
    kwargs = _derive_kwargs(mission)
    # The run check lives only in the MISSION_BOUND branch and runs after
    # the request check: a proof missing BOTH identities fails on the
    # request identity first (Session 58 precedence preserved).
    stripped = {**kwargs, "request_id": "", "run_id": ""}
    with pytest.raises(ExecutionProofError, match="request identity") as exc:
        ExecutionAuthorizationProof.derive(**stripped)
    assert "execution run identity" not in exc.value.reason
    # And with a live request but no run, the new run guard fires.
    with pytest.raises(ExecutionProofError, match="execution run identity") as exc2:
        ExecutionAuthorizationProof.derive(**{**kwargs, "run_id": ""})
    assert "request identity" not in exc2.value.reason


def test_run_binding_proof_layer_drift_guard():
    src = inspect.getsource(ep_module)
    assert "requires a non-empty execution run identity" in src
    assert "execution proof is missing its execution run identity" in src
    # The vacuous both-sides-empty comparison must stay gone.
    assert "if proof_run != live_run and (proof_run or live_run):" not in src
    # The strict run comparison is present in validate_against_mission.
    assert "if proof_run != live_run:" in src
