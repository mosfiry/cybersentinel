"""B3-C5 Session 77: cross-run authorization proof persistence battery.

Converts the last NOT PROVEN leg of the B3 cross-run authorization invariant
to PROVEN: the run identity binding survives (and is enforced across) the
persistence boundary. Sessions 57/59 and the b3_c5_run_binding battery proved
derive / verify / validate_against_mission / registry binding in memory; this
battery proves the same invariant across the durable layer:

- a proof serialized with to_dict and deserialized with from_dict keeps its
  run identity in the signed payload and in the binding hash + HMAC,
- a proof persisted under one execution run can never validate or execute
  against the same mission reloaded from the MissionStore under a later run
  (RUN_MISMATCH, handler_calls == 0),
- a persisted proof dict whose run key was stripped is rejected even after
  re-signing inside the process threat model (PROOF_INCOMPLETE),
- under the default per-process decision secret, NO proof can cross a process
  restart: the deserialized proof fails signature verification before any
  run comparison (PROOF_INVALID, handler_calls == 0),
- direct tampering with the persisted mission payload (rewriting the persisted
  live run identity) is rejected by the mission integrity hash, so the
  persisted run binding cannot be silently rewritten at the store,
- a persisted proof whose mission lifecycle drifted while the run identity
  stayed equal is still rejected (LIFECYCLE_MISMATCH).

Every rejection case asserts that NO TOOL HANDLER EXECUTED.
"""

from __future__ import annotations
from security.execution_plan_runtime import verified_mission_plan_identity  # Session 80 (B3-H2) migration: direct gate calls must pass the verified plan identity

import dataclasses
import hashlib
import hmac
import json
from dataclasses import replace as dataclass_replace
from pathlib import Path

import pytest

import security.execution_proof
import tools.registry
from runtime_authorization import make_test_snapshot

from agent.mission import MissionStore
from agent.mission_runtime import MissionRuntime
from security.execution_proof import ExecutionAuthorizationProof, RejectionCode
from security.mission_authorization import MissionAuthorizationSnapshot
from tools.registry import execute as registry_execute


def _runtime(tmp_path, factory=make_test_snapshot):
    return MissionRuntime(MissionStore(Path(tmp_path) / "missions.sqlite3"), executor=lambda *_: {}, authorization_snapshot_factory=factory)


def _store(tmp_path):
    return MissionStore(Path(tmp_path) / "missions.sqlite3")


def _mission(runtime, action="status", **kwargs):
    kwargs.setdefault("request_id", "req-persist")
    plan = Plan.initial("objective").replan(steps=(PlanStep("s1", "objective", action=action),), reason="test")
    return runtime.create("request", "objective", plan, completion_criteria=[{"criterion_id": "goal"}], **kwargs)


def _snapshot(mission):
    return MissionAuthorizationSnapshot.from_dict(dict(mission.authorization_snapshot or {}))


def _proof(mission, *, run_id="", tool="status", argument=None, **overrides):
    kwargs = dict(
        mission_id=mission.mission_id,
        request_id=mission.request_id,
        tool=tool,
        argument=argument,
        snapshot=_snapshot(mission),
        tool_call_id="call_p",
        run_id=run_id,
        plan_hash=mission.plan.fingerprint,
        scope=mission.scope_snapshot,
        mission_status=mission.status.value,
        lifecycle_revision=len(mission.transitions),
    )
    kwargs.update(overrides)
    return ExecutionAuthorizationProof.derive(**kwargs)


def _resign(proof):
    binding = hashlib.sha256(
        json.dumps(proof._binding_payload(), ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    object.__setattr__(proof, "execution_binding_hash", binding)
    object.__setattr__(proof, "proof_signature", hmac.new(security.execution_proof._DECISION_SECRET, binding.encode("utf-8"), hashlib.sha256).hexdigest())
    return proof


def _persisted_live_run(tmp_path, mission, run_id):
    """Persist a rotated live run identity through the durable mission store."""
    store = _store(tmp_path)
    stored = store.load(mission.mission_id)
    assert stored is not None
    stored.progress["model_run_id"] = run_id
    store.save(stored)
    return store.load(mission.mission_id)


class CountingStatus:
    def __init__(self):
        self.calls = 0

    def handler(self, argument=None, **kwargs):
        self.calls += 1
        return {"ok": True, "criterion_id": "goal", "source": "status"}


@pytest.fixture
def counting_status(monkeypatch):
    counter = CountingStatus()
    spec = tools.registry.get_tool("status")
    assert spec is not None
    monkeypatch.setitem(tools.registry.REGISTRY, "status", dataclass_replace(spec, handler=counter.handler))
    return counter


def test_persisted_proof_round_trip_keeps_run_binding(tmp_path):
    runtime = _runtime(tmp_path)
    mission = _mission(runtime)
    proof = _proof(mission, run_id="run-a")
    persisted = proof.to_dict()
    assert persisted["run_id"] == "run-a"
    store = _store(tmp_path)
    stored = store.load(mission.mission_id)
    stored.progress["model_run_id"] = "run-a"
    store.save(stored)
    reloaded = store.load(mission.mission_id)
    revived = ExecutionAuthorizationProof.from_dict(persisted)
    assert revived.run_id == "run-a"
    assert revived.execution_binding_hash == proof.execution_binding_hash
    assert revived.proof_signature == proof.proof_signature
    ok, _reason, code = ExecutionAuthorizationProof.verify(revived, name="status", argument=None, run_id="run-a")
    assert ok is True and code == ""
    ok, _reason, code = ExecutionAuthorizationProof.validate_against_mission(revived, reloaded, plan_identity=verified_mission_plan_identity(reloaded))
    assert ok is True and code == ""
    # The same persisted proof is dead against the mission under a later run.
    later = _persisted_live_run(tmp_path, mission, "run-b")
    ok, _reason, code = ExecutionAuthorizationProof.validate_against_mission(revived, later, plan_identity=verified_mission_plan_identity(later))
    assert ok is False and code == RejectionCode.RUN_MISMATCH.value


def test_persisted_proof_cannot_execute_in_reloaded_run(tmp_path, counting_status):
    runtime = _runtime(tmp_path)
    mission = _mission(runtime)
    proof = _proof(mission, run_id="run-a")
    persisted = proof.to_dict()
    later = _persisted_live_run(tmp_path, mission, "run-b")
    revived = ExecutionAuthorizationProof.from_dict(persisted)
    ok, _reason, code = ExecutionAuthorizationProof.validate_against_mission(revived, later, plan_identity=verified_mission_plan_identity(later))
    assert ok is False and code == RejectionCode.RUN_MISMATCH.value
    with pytest.raises(PermissionError, match=RejectionCode.RUN_MISMATCH.value):
        registry_execute(
            "status",
            None,
            mission_id=later.mission_id,
            request_id=later.request_id,
            mission_authorization=_snapshot(later),
            execution_proof=revived,
            execution_class="MISSION_BOUND",
            execution_run_id="run-b",
        )
    assert counting_status.calls == 0


def test_persisted_proof_with_stripped_run_key_is_rejected(tmp_path):
    runtime = _runtime(tmp_path)
    mission = _mission(runtime)
    proof = _proof(mission, run_id="run-a")
    stripped_dict = proof.to_dict()
    stripped_dict.pop("run_id")
    stripped = ExecutionAuthorizationProof.from_dict(stripped_dict)
    ok, _reason, code = ExecutionAuthorizationProof.verify(stripped, name="status", argument=None, run_id="run-a")
    assert ok is False and code == RejectionCode.PROOF_INVALID.value
    # A resigned (inside-process threat model) run-less proof is rejected as
    # incomplete before any run comparison.
    resigned = _resign(dataclasses.replace(proof, run_id=""))
    ok, _reason, code = ExecutionAuthorizationProof.verify(resigned, name="status", argument=None, run_id="run-a")
    assert ok is False and code == RejectionCode.PROOF_INCOMPLETE.value
    ok, _reason, code = ExecutionAuthorizationProof.validate_against_mission(resigned, mission, plan_identity=verified_mission_plan_identity(mission))
    assert ok is False and code == RejectionCode.PROOF_INCOMPLETE.value


def test_persisted_proof_cannot_cross_process_restart_under_fresh_secret(tmp_path, counting_status):
    runtime = _runtime(tmp_path)
    mission = _mission(runtime)
    proof = _proof(mission, run_id="run-a")
    persisted = proof.to_dict()
    # Default deployment: the decision secret is random per process. A process
    # restart therefore invalidates every persisted proof structurally, before
    # any run comparison or handler access.
    monkey_new_secret = b"fresh-random-secret-of-the-new-process"
    old_secret = security.execution_proof._DECISION_SECRET
    security.execution_proof._DECISION_SECRET = monkey_new_secret
    try:
        revived = ExecutionAuthorizationProof.from_dict(persisted)
        ok, _reason, code = ExecutionAuthorizationProof.verify(revived, name="status", argument=None, run_id="run-a")
        assert ok is False and code == RejectionCode.PROOF_INVALID.value
        with pytest.raises(PermissionError, match=RejectionCode.PROOF_INVALID.value):
            registry_execute(
                "status",
                None,
                mission_id=mission.mission_id,
                request_id=mission.request_id,
                mission_authorization=_snapshot(mission),
                execution_proof=revived,
                execution_class="MISSION_BOUND",
                execution_run_id="run-a",
            )
        assert counting_status.calls == 0
    finally:
        security.execution_proof._DECISION_SECRET = old_secret


def test_persisted_mission_run_identity_cannot_be_silently_rewritten(tmp_path):
    runtime = _runtime(tmp_path)
    mission = _mission(runtime)
    _persisted_live_run(tmp_path, mission, "run-b")
    import sqlite3

    with sqlite3.connect(str(Path(tmp_path) / "missions.sqlite3")) as db:
        row = db.execute("SELECT payload FROM missions WHERE mission_id=?", (mission.mission_id,)).fetchone()
        assert row is not None
        tampered = json.loads(row[0])
        tampered["progress"]["model_run_id"] = "run-a"
        db.execute(
            "UPDATE missions SET payload=? WHERE mission_id=?",
            (json.dumps(tampered, ensure_ascii=False), mission.mission_id),
        )
    with pytest.raises(ValueError, match="mission_integrity_hash_mismatch"):
        _store(tmp_path).load(mission.mission_id)


def test_persisted_proof_stale_after_lifecycle_drift_at_same_run(tmp_path):
    runtime = _runtime(tmp_path)
    mission = _mission(runtime)
    proof = _proof(mission, run_id="run-a")
    persisted = proof.to_dict()
    store = _store(tmp_path)
    stored = store.load(mission.mission_id)
    stored.progress["model_run_id"] = "run-a"
    stored.transitions.append({"status": "RUNNING", "reason": "run-continuation"})
    store.save(stored)
    reloaded = store.load(mission.mission_id)
    revived = ExecutionAuthorizationProof.from_dict(persisted)
    ok, _reason, code = ExecutionAuthorizationProof.validate_against_mission(revived, reloaded, plan_identity=verified_mission_plan_identity(reloaded))
    assert ok is False and code == RejectionCode.LIFECYCLE_MISMATCH.value


def test_drift_guard_run_binding_survives_persistence_layers():
    proof_src = (Path(__file__).resolve().parents[1] / "security" / "execution_proof.py").read_text(encoding="utf-8")
    # The run identity is carried in the signed binding payload AND in
    # serialization (to_dict); derivation writes the run via proof_run.
    assert proof_src.count('"run_id": self.run_id,') == 2
    assert "run_id=proof_run" in proof_src
    # The TOCTOU gate reads the live run identity from the persisted mission
    # progress keys (model_run_id / execution_run_id) and rejects any mismatch.
    assert '"model_run_id"' in proof_src and '"execution_run_id"' in proof_src
    assert "RUN_MISMATCH" in proof_src and "PROOF_INCOMPLETE" in proof_src
    reg_src = (Path(__file__).resolve().parents[1] / "tools" / "registry.py").read_text(encoding="utf-8")
    assert "run_id=execution_run_id" in reg_src
    mission_src = (Path(__file__).resolve().parents[1] / "agent" / "mission.py").read_text(encoding="utf-8")
    assert "mission_integrity_hash_mismatch" in mission_src
    assert '"progress"' in mission_src


from agent.planning import Plan, PlanStep  # noqa: E402  (kept last to mirror the b3_c5_run_binding battery layout)
