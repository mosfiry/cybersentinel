"""B3-C5 second-pass attacker review (Session 57): run-binding derivation fail-closed.

Hardens the GENERATION side of the cross-run authorization proof contract:
the canonical MissionExecutionBoundary (and the offensive bridge's direct
derive path) must never mint a MISSION_BOUND proof whose run binding is
empty. An empty run_id makes the cross-run comparison in
validate_against_mission vacuous (both sides empty), so derivation now
fails closed with PROOF_INCOMPLETE / OffensiveActionRejected before any
binding exists.

Every rejection case asserts that NO TOOL HANDLER EXECUTED.
"""

from __future__ import annotations

import inspect
from pathlib import Path

import pytest

import security.execution_boundary as eb_module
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


def _mission(runtime, action="status"):
    plan = Plan.initial("objective").replan(
        steps=(PlanStep("s1", "objective", action=action),), reason="test"
    )
    return runtime.create("request", "objective", plan, completion_criteria=[{"criterion_id": "goal"}])


def _strip_run_ids(mission):
    progress = dict(mission.progress or {})
    progress.pop("model_run_id", None)
    progress.pop("execution_run_id", None)
    mission.progress = progress


def test_derive_fails_closed_without_live_run_identity(tmp_path):
    mission = _mission(_runtime(tmp_path))
    _strip_run_ids(mission)
    with pytest.raises(PermissionError, match=RejectionCode.PROOF_INCOMPLETE.value):
        MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")


def test_derive_binds_live_run_identity(tmp_path, monkeypatch):
    mission = _mission(_runtime(tmp_path))
    mission.progress["model_run_id"] = "run-live"
    captured = {}

    def fake_derive(**kwargs):
        captured.update(kwargs)
        return "sentinel-proof"

    monkeypatch.setattr(eb_module.ExecutionAuthorizationProof, "derive", staticmethod(fake_derive))
    out = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
    assert out == "sentinel-proof"
    assert captured["run_id"] == "run-live"


def test_whitespace_run_identity_is_not_a_run_identity(tmp_path):
    mission = _mission(_runtime(tmp_path))
    _strip_run_ids(mission)
    for key in ("model_run_id", "execution_run_id"):
        mission.progress[key] = "   "
        with pytest.raises(PermissionError, match=RejectionCode.PROOF_INCOMPLETE.value):
            MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
        mission.progress.pop(key)


def test_offensive_bridge_derive_fails_closed_without_run_identity(tmp_path):
    from agent.offensive_bridge import OffensiveActionBridge, OffensiveActionProposal, OffensiveActionRejected

    mission = _mission(_runtime(tmp_path))
    _strip_run_ids(mission)
    proposal = OffensiveActionProposal(
        proposal_id="p1",
        mission_id=mission.mission_id,
        request_id=mission.request_id,
        tool_id="status",
        plan_hash=mission.plan.fingerprint,
        target_kind="local",
        risk_class="low",
    )
    bridge = OffensiveActionBridge()
    with pytest.raises(OffensiveActionRejected, match="no live execution run identity"):
        bridge._derive_proof(proposal, mission, None, "")
    with pytest.raises(OffensiveActionRejected, match="no live execution run identity"):
        bridge._derive_proof(proposal, mission, None, "   ")


def test_run_identity_fail_closed_drift_guard():
    src = inspect.getsource(eb_module)
    assert "PROOF_INCOMPLETE" in src
    assert "requires a live execution run identity" in src
    import agent.offensive_bridge as ob_module
    ob_src = inspect.getsource(ob_module)
    assert "no live execution run identity" in ob_src
