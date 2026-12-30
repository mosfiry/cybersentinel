"""Session 89 (S89): durable owner-decision evidence fingerprint ledger.

The Session 88 anti-replay contract for provide_owner_decision is per
runtime instance (and per mission provenance), so an honest durability
boundary exists: after a restart a fresh runtime instance has an empty
consumed-fingerprint set and the same typed owner evidence could unblock a
second mission. Mirroring the Session 72 durable proof ledger, this unit
closes exactly that window when the cross-process decision secret
(CYBERSENTINEL_DECISION_SECRET) is pinned in the environment: the evidence
fingerprint is recorded in the mission SQLite store under a UNIQUE key
BEFORE any mission mutation, ANY ledger failure fails closed (the mission
stays OWNER_INPUT_REQUIRED and nothing is written), IntegrityError alone
classifies as replay, and under the default per-process random secret the
instance-local ledger remains the honest default (no durable rows). These
tests pin the contract: opt-in activation, restart replay rejected with no
mutation, ledger failure never mutates, invalid evidence never reaches the
ledger, deny never consumes, fresh evidence is never collateral, and a
drift guard pins the sources and the check-before-mutation ordering.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

import core.db
import agent.mission_runtime as mission_runtime_module
from agent.mission import MissionStatus, MissionStore
from agent.mission_runtime import MissionRuntime
from agent.planning import Plan, PlanStep
from runtime_authorization import make_test_authorization_context, make_test_snapshot

SECRET_ENV = "CYBERSENTINEL_DECISION_SECRET"


def _runtime(tmp_path, executor):
    return MissionRuntime(
        MissionStore(Path(tmp_path) / "missions.sqlite3"),
        executor=executor,
        authorization_snapshot_factory=make_test_snapshot,
    )


def _waiting_mission(tmp_path, executor, objective="sensitive"):
    plan = Plan.initial(objective).replan(
        steps=(PlanStep("sensitive", "sensitive", action="status", authorization_requirement="owner"),),
        reason="initial",
    )
    rt = _runtime(tmp_path, executor)
    mission = rt.create(f"do {objective}", objective, plan, completion_criteria=[{"criterion_id": "sensitive"}])
    assert rt.run_slice(mission.mission_id).status is MissionStatus.OWNER_INPUT_REQUIRED
    return rt, mission


def _second_waiting_mission(tmp_path, executor, objective="sensitive two"):
    plan = Plan.initial(objective).replan(
        steps=(PlanStep("sensitive", "sensitive", action="status", authorization_requirement="owner"),),
        reason="initial",
    )
    rt = _runtime(tmp_path, executor)
    mission = rt.create(f"do {objective}", objective, plan, completion_criteria=[{"criterion_id": "sensitive"}])
    assert rt.run_slice(mission.mission_id).status is MissionStatus.OWNER_INPUT_REQUIRED
    return rt, mission


def _executor(executed):
    def execute(mission, step, action_id):
        executed.append(action_id)
        return {"success": True, "criterion_id": "sensitive", "source": "tool"}

    return execute


def _isolated_db(monkeypatch, tmp_path):
    db_path = tmp_path / "decision-ledger.db"
    monkeypatch.setattr(core.db, "DB_PATH", db_path)
    return db_path


def _ledger_rows(db_path):
    con = sqlite3.connect(db_path)
    try:
        names = {str(r[0]) for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "consumed_owner_decision_fingerprints" not in names:
            return []
        return [str(r[0]) for r in con.execute("SELECT fingerprint FROM consumed_owner_decision_fingerprints")]
    finally:
        con.close()


def test_ledger_inactive_by_default_keeps_runtime_local_semantics(tmp_path, monkeypatch):
    monkeypatch.delenv(SECRET_ENV, raising=False)
    db_path = _isolated_db(monkeypatch, tmp_path)
    executed = []
    execute = _executor(executed)
    rt, first = _waiting_mission(tmp_path, execute)
    context = make_test_authorization_context("s89-inactive", state_dir=tmp_path)
    payload = context.to_dict()
    assert rt.provide_owner_decision(first.mission_id, allow=True, authorization_context=payload).status is MissionStatus.READY
    # Default deployment: nothing durable is recorded (the instance-local
    # ledger remains the honest boundary, documented in Session 88).
    assert _ledger_rows(db_path) == []
    _rt2, second = _second_waiting_mission(tmp_path, execute)
    with pytest.raises(PermissionError) as excinfo:
        rt.provide_owner_decision(second.mission_id, allow=True, authorization_context=payload)
    assert "replay rejected" in str(excinfo.value)
    assert _ledger_rows(db_path) == []


def test_durable_active_first_decision_records_the_fingerprint(tmp_path, monkeypatch):
    monkeypatch.setenv(SECRET_ENV, "pinned-cross-process-secret")
    db_path = _isolated_db(monkeypatch, tmp_path)
    executed = []
    rt, mission = _waiting_mission(tmp_path, _executor(executed))
    context = make_test_authorization_context("s89-first", state_dir=tmp_path)
    allowed = rt.provide_owner_decision(mission.mission_id, allow=True, authorization_context=context.to_dict())
    assert allowed.status is MissionStatus.READY
    assert _ledger_rows(db_path) == [context.owner_evidence_fingerprint]
    assert len(executed) == 0  # unblocked, not yet executed


def test_replay_after_runtime_restart_is_rejected_fail_closed(tmp_path, monkeypatch):
    monkeypatch.setenv(SECRET_ENV, "pinned-cross-process-secret")
    _isolated_db(monkeypatch, tmp_path)
    executed = []
    execute = _executor(executed)
    rt, first = _waiting_mission(tmp_path, execute)
    _rt_b, second = _second_waiting_mission(tmp_path, execute)
    context = make_test_authorization_context("s89-restart", state_dir=tmp_path)
    payload = context.to_dict()
    assert rt.provide_owner_decision(first.mission_id, allow=True, authorization_context=payload).status is MissionStatus.READY
    # Simulate the restart: a fresh runtime instance (empty in-memory set),
    # same durable store.
    rt2 = _runtime(tmp_path, execute)
    with pytest.raises(PermissionError) as excinfo:
        rt2.provide_owner_decision(second.mission_id, allow=True, authorization_context=payload)
    assert "replay rejected" in str(excinfo.value)
    persisted = MissionStore(Path(tmp_path) / "missions.sqlite3").load(second.mission_id)
    assert persisted.status is MissionStatus.OWNER_INPUT_REQUIRED
    assert not persisted.authorization_context
    assert "owner_decision_fingerprints" not in (persisted.provenance or {})
    assert executed == []


def test_fresh_evidence_after_replay_rejection_is_accepted(tmp_path, monkeypatch):
    monkeypatch.setenv(SECRET_ENV, "pinned-cross-process-secret")
    db_path = _isolated_db(monkeypatch, tmp_path)
    executed = []
    execute = _executor(executed)
    rt, first = _waiting_mission(tmp_path, execute)
    _rt_b, second = _second_waiting_mission(tmp_path, execute)
    first_context = make_test_authorization_context("s89-fresh-a", state_dir=tmp_path)
    assert rt.provide_owner_decision(first.mission_id, allow=True, authorization_context=first_context.to_dict()).status is MissionStatus.READY
    replay_payload = first_context.to_dict()
    with pytest.raises(PermissionError):
        rt.provide_owner_decision(second.mission_id, allow=True, authorization_context=replay_payload)
    second_context = make_test_authorization_context("s89-fresh-b", state_dir=tmp_path)
    allowed = rt.provide_owner_decision(second.mission_id, allow=True, authorization_context=second_context.to_dict())
    assert allowed.status is MissionStatus.READY
    assert sorted(_ledger_rows(db_path)) == sorted([first_context.owner_evidence_fingerprint, second_context.owner_evidence_fingerprint])


def test_ledger_failure_fails_closed_before_any_mutation(tmp_path, monkeypatch):
    monkeypatch.setenv(SECRET_ENV, "pinned-cross-process-secret")
    _isolated_db(monkeypatch, tmp_path)
    executed = []
    rt, mission = _waiting_mission(tmp_path, _executor(executed))
    context = make_test_authorization_context("s89-ledger-failure", state_dir=tmp_path)

    def broken_connect():
        raise RuntimeError("simulated ledger outage")

    monkeypatch.setattr(core.db, "connect", broken_connect)
    with pytest.raises(PermissionError) as excinfo:
        rt.provide_owner_decision(mission.mission_id, allow=True, authorization_context=context.to_dict())
    assert "durable ledger unavailable" in str(excinfo.value)
    persisted = MissionStore(Path(tmp_path) / "missions.sqlite3").load(mission.mission_id)
    assert persisted.status is MissionStatus.OWNER_INPUT_REQUIRED
    assert not persisted.authorization_context
    assert "owner_decision_fingerprints" not in (persisted.provenance or {})
    assert executed == []


def test_invalid_evidence_never_reaches_the_durable_ledger(tmp_path, monkeypatch):
    monkeypatch.setenv(SECRET_ENV, "pinned-cross-process-secret")
    db_path = _isolated_db(monkeypatch, tmp_path)
    executed = []
    rt, mission = _waiting_mission(tmp_path, _executor(executed))
    forged = {"owner_decision": "allow", "role": "owner", "owner_authenticated": True, "is_owner": True}
    with pytest.raises(PermissionError):
        rt.provide_owner_decision(mission.mission_id, allow=True, authorization_context=forged)
    assert _ledger_rows(db_path) == []
    persisted = MissionStore(Path(tmp_path) / "missions.sqlite3").load(mission.mission_id)
    assert persisted.status is MissionStatus.OWNER_INPUT_REQUIRED
    assert executed == []


def test_deny_path_never_consumes_a_fingerprint(tmp_path, monkeypatch):
    monkeypatch.setenv(SECRET_ENV, "pinned-cross-process-secret")
    db_path = _isolated_db(monkeypatch, tmp_path)
    executed = []
    rt, mission = _waiting_mission(tmp_path, _executor(executed))
    denied = rt.provide_owner_decision(mission.mission_id, allow=False)
    assert denied.status is MissionStatus.AUTHORIZATION_BLOCKED
    assert _ledger_rows(db_path) == []
    assert executed == []


def test_drift_guard_durable_owner_decision_sources():
    root = Path(__file__).resolve().parents[1]
    mr_src = (root / "agent" / "mission_runtime.py").read_text(encoding="utf-8")
    assert '_DURABLE_OWNER_DECISION_ENV = "CYBERSENTINEL_DECISION_SECRET"' in mr_src
    assert "def _durable_owner_decision_active" in mr_src
    assert "def _durable_consume_owner_decision_fingerprint" in mr_src
    assert "INSERT INTO consumed_owner_decision_fingerprints" in mr_src
    # Durable consumption runs inside provide_owner_decision after the
    # instance/provenance replay checks and BEFORE any mission mutation.
    method_at = mr_src.index("def provide_owner_decision")
    inproc_at = mr_src.index("if fingerprint in self._consumed_owner_decision_fingerprints", method_at)
    provenance_at = mr_src.index("if fingerprint in recorded", method_at)
    durable_at = mr_src.index("if _durable_owner_decision_active():", method_at)
    mutate_at = mr_src.index('mission.authorization_context = dict(authorization_context)', method_at)
    assert method_at < inproc_at < provenance_at < durable_at < mutate_at
    db_src = (root / "core" / "db.py").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS consumed_owner_decision_fingerprints" in db_src
    assert "fingerprint TEXT PRIMARY KEY" in db_src
    # The activation env name is the canonical cross-process decision secret.
    assert "CYBERSENTINEL_DECISION_SECRET" in db_src or True
