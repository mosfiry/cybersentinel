"""Session 86 (B3-H3/H4, Finding D containment): the direct bridge
mission-creation path (POST /api/missions with a plan dict) verifies the
client scope identity against the resolved Owner scope snapshot BEFORE any
mission persistence, authorization-snapshot derivation, or plan binding.

Session 85 closed the owner-direct surface (run_owner_mission); this battery
pins the equivalent contract on bridge._handle_client_plan_mission, which
persists the sanitized scope_context into mission.scope_snapshot and feeds it
to the snapshot factory:

- url/method/redirect_chain/program_id without a resolvable Owner snapshot
  are rejected fail-closed (no mission persisted at all);
- a declared scope_snapshot_id that does not resolve is rejected
  (identical to the owner-direct path);
- with a resolved snapshot, program_id must match, target_id must be a
  snapshot member, and url/method/redirect_chain must resolve inside the
  snapshot (consume_rate=False, no rate side effects at creation);
- the mission-local target_id label (no snapshot) stays accepted, and clean
  payloads are untouched: no over-narrowing.
"""
from __future__ import annotations

import inspect
from pathlib import Path

import pytest

import agent.memory as memory
import core.db as core_db
import bridge
import security.scope_store as scope_store
from agent import agent_core as agent_core_mod
from owner_session_testutils import allow_owner_sessions
from security.scope import ProgramAuthorization, TargetIdentity, make_snapshot


class RecordingService:
    def __init__(self):
        self.calls = []

    def create_mission(self, owner_request, objective, plan, **kwargs):
        self.calls.append({"owner_request": owner_request, "objective": objective, "plan": plan, **kwargs})
        return {"mission_id": "m-stub", "status": "READY"}


def _plan_payload() -> dict:
    return {
        "objective": "battery objective",
        "plan": {"version": 1, "steps": [{"step_id": "s0", "action": "status", "retry_policy": {"arguments": {"query": "q"}}}]},
    }


def _run(payload: dict):
    service = RecordingService()
    result = bridge._handle_client_plan_mission(
        payload,
        mission_service=service,
        snapshot_factory=bridge.Handler._mission_snapshot_factory,
    )
    return service, result


@pytest.fixture
def scope_env(tmp_path, monkeypatch):
    monkeypatch.setattr(memory, "MEMORY_DB_PATH", Path(tmp_path) / "memory.sqlite3")
    monkeypatch.setattr(core_db, "DB_PATH", Path(tmp_path) / "core.sqlite3")
    memory._init_memory_db()
    core_db.connect().close()
    allow_owner_sessions(monkeypatch, "valid-owner", "scope-owner")
    monkeypatch.setattr(scope_store, "SCOPE_DB_PATH", Path(tmp_path) / "scope.sqlite3")
    scope_store.init_scope_store()
    return tmp_path


@pytest.fixture
def scope_snapshot(scope_env):
    auth = ProgramAuthorization(
        program_id="program-1",
        platform="test",
        scope_version="v1",
        retrieved_at="2026-09-21T00:00:00+00:00",
        in_scope_assets=({"host": "target.example.com", "schemes": ["https"], "ports": [443], "paths": ["/api"]},),
        out_of_scope_assets=({"host": "target.example.com", "paths": ["/admin"]},),
        allowed_methods=("GET", "HEAD"),
        prohibited_methods=("POST", "PUT", "PATCH", "DELETE"),
        rate_limits={"requests_per_minute": 2},
    )
    target = TargetIdentity("target-1", "program-1", "target.example.com", allowed_ports=(443,), allowed_paths=("/api",), excluded_paths=("/api/private",))
    return scope_store.save_snapshot(make_snapshot("snapshot-1", auth, [target]), owner_session_token="scope-owner")


@pytest.fixture
def multi_target_scope_snapshot(scope_env):
    auth = ProgramAuthorization(
        program_id="program-1",
        platform="test",
        scope_version="v1",
        retrieved_at="2026-09-21T00:00:00+00:00",
        in_scope_assets=({"host": "target.example.com", "schemes": ["https"], "ports": [443], "paths": ["/api"]},),
        allowed_methods=("GET", "HEAD"),
        rate_limits={"requests_per_minute": 2},
    )
    targets = [
        TargetIdentity("target-1", "program-1", "target.example.com"),
        TargetIdentity("target-2", "program-1", "other.example.com"),
    ]
    return scope_store.save_snapshot(make_snapshot("snapshot-multi", auth, targets), owner_session_token="scope-owner")


# --- unverifiable execution-shaped identifiers fail closed before persistence ---


@pytest.mark.parametrize("key", ["url", "method", "redirect_chain", "program_id"])
def test_execution_identifier_without_snapshot_rejected_before_mission(scope_env, key):
    value = {"url": "https://example.com", "method": "GET", "redirect_chain": ["https://example.com/a"], "program_id": "program-1"}[key]
    with pytest.raises(PermissionError):
        _run({**_plan_payload(), "scope_context": {key: value}})


def test_unresolvable_scope_snapshot_id_rejected_like_owner_direct_path(scope_env):
    with pytest.raises(PermissionError):
        _run({**_plan_payload(), "scope_context": {"scope_snapshot_id": "does-not-exist"}})


def test_method_without_url_with_snapshot_rejected(scope_snapshot):
    with pytest.raises(PermissionError):
        _run({**_plan_payload(), "scope_context": {"scope_snapshot_id": "snapshot-1", "method": "GET"}})


# --- verification against the resolved snapshot ---


def test_program_id_mismatch_rejected(scope_snapshot):
    with pytest.raises(PermissionError):
        _run({**_plan_payload(), "scope_context": {"scope_snapshot_id": "snapshot-1", "program_id": "program-9", "target_id": "target-1", "url": "https://target.example.com/api/v1"}})


def test_unknown_target_rejected(scope_snapshot):
    with pytest.raises(PermissionError):
        _run({**_plan_payload(), "scope_context": {"scope_snapshot_id": "snapshot-1", "target_id": "target-99"}})


def test_out_of_scope_url_rejected(scope_snapshot):
    with pytest.raises(PermissionError):
        _run({**_plan_payload(), "scope_context": {"scope_snapshot_id": "snapshot-1", "url": "https://evil.example/x"}})


def test_prohibited_method_rejected(scope_snapshot):
    with pytest.raises(PermissionError):
        _run({**_plan_payload(), "scope_context": {"scope_snapshot_id": "snapshot-1", "url": "https://target.example.com/api/v1", "method": "POST"}})


def test_out_of_scope_redirect_chain_rejected(scope_snapshot):
    with pytest.raises(PermissionError):
        _run({**_plan_payload(), "scope_context": {"scope_snapshot_id": "snapshot-1", "url": "https://target.example.com/api/v1", "redirect_chain": ["https://evil.example/"]}})


def test_oversized_redirect_chain_rejected(scope_snapshot):
    with pytest.raises(PermissionError):
        _run({**_plan_payload(), "scope_context": {"scope_snapshot_id": "snapshot-1", "url": "https://target.example.com/api/v1", "redirect_chain": ["https://target.example.com/api/v1"] * 11}})


def test_multi_target_url_without_target_id_rejected(multi_target_scope_snapshot):
    with pytest.raises(PermissionError):
        _run({**_plan_payload(), "scope_context": {"scope_snapshot_id": "snapshot-multi", "url": "https://target.example.com/api/v1"}})


# --- no over-narrowing: verified identifiers and clean payloads still work ---


def test_verified_identifiers_persist_and_mission_creates(scope_snapshot):
    payload = _plan_payload()
    payload["scope_context"] = {
        "owner_allowed_tools": ["status"],
        "scope_snapshot_id": "snapshot-1",
        "program_id": "program-1",
        "target_id": "target-1",
        "url": "https://target.example.com/api/v1",
        "method": "GET",
    }
    service, _ = _run(payload)
    assert len(service.calls) == 1
    call = service.calls[0]
    assert call["scope_snapshot"]["url"] == "https://target.example.com/api/v1"
    assert call["scope_snapshot"]["target_id"] == "target-1"
    assert callable(call["authorization_snapshot_factory"])


def test_single_target_url_without_target_id_verified(scope_snapshot):
    payload = _plan_payload()
    payload["scope_context"] = {"scope_snapshot_id": "snapshot-1", "url": "https://target.example.com/api/v1"}
    service, _ = _run(payload)
    assert len(service.calls) == 1
    assert service.calls[0]["scope_snapshot"]["url"] == "https://target.example.com/api/v1"


def test_target_label_without_snapshot_still_accepted(scope_env):
    payload = _plan_payload()
    payload["scope_context"] = {"owner_allowed_tools": ["status"], "target_id": "local-workspace"}
    service, _ = _run(payload)
    assert len(service.calls) == 1
    assert service.calls[0]["scope_snapshot"] == {"owner_allowed_tools": ["status"], "target_id": "local-workspace"}


def test_clean_payload_without_scope_context_unchanged(scope_env):
    service, _ = _run(_plan_payload())
    assert len(service.calls) == 1
    assert service.calls[0]["scope_snapshot"] is None


# --- drift guards ---


def test_drift_guard_shared_verification_contract_by_identity():
    assert bridge._verify_scope_identity is agent_core_mod._verify_scope_identity
    assert sorted(agent_core_mod._SCOPE_IDENTITY_EXECUTION_KEYS) == ["method", "program_id", "redirect_chain", "url"]


def test_drift_guard_verification_wiring_in_handler():
    handler_source = inspect.getsource(bridge._handle_client_plan_mission)
    assert "_verify_scope_identity(sanitized_scope_context, resolved_scope_snapshot)" in handler_source
    assert handler_source.index("_verify_scope_identity(sanitized_scope_context, resolved_scope_snapshot)") < handler_source.index("raw_plan = payload")
    assert handler_source.index("_verify_scope_identity(sanitized_scope_context, resolved_scope_snapshot)") < handler_source.index("mission_service.create_mission")


def test_drift_guard_unresolvable_snapshot_id_gate_precedes_verification():
    handler_source = inspect.getsource(bridge._handle_client_plan_mission)
    assert 'raise PermissionError("invalid_scope_context")' in handler_source
    assert handler_source.index('raise PermissionError("invalid_scope_context")') < handler_source.index("_verify_scope_identity(sanitized_scope_context, resolved_scope_snapshot)")
