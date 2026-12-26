"""Session 85 (B3-H3/H4, Finding D closure): the client scope_snapshot
persistence surface is verified, not trusted.

run_owner_mission persisted the client scope_context verbatim as
mission.scope_snapshot and used it as the execution scope context and the
target-identity source. The client identifiers are now verified against the
resolved Owner scope snapshot BEFORE the plan call, the mission, its
authorization snapshot, or any proof can exist:

- url/method/redirect_chain/program_id without a resolvable Owner snapshot
  are rejected fail-closed (provider.calls == 0, no mission persisted);
- with a resolved snapshot, program_id must match, target_id must be a
  snapshot member, and url/method/redirect_chain must resolve inside the
  snapshot (consume_rate=False, no rate side effects at creation);
- the mission-local target_id label (no snapshot) stays accepted, and clean
  missions are untouched: no over-narrowing.
"""

from pathlib import Path

import inspect
import pytest

import agent.memory as memory
import core.db as core_db
from agent.agent_core import AgentCore
from agent.mission import MissionStore
from agent.model_router import ModelRouter
from agent.provider_api import ProviderCapabilities, ProviderResponse, ToolCall
import security.scope_store as scope_store
from owner_session_testutils import allow_owner_sessions
from security.scope import ProgramAuthorization, TargetIdentity, make_snapshot


class _MissionProvider:
    name = "scope-identity-provider"
    model = "scope-identity-1"
    capabilities = ProviderCapabilities(generate=True, tool_calling=True)

    def __init__(self, responses=None):
        self.responses = list(responses or [])
        self.calls = 0

    def tool_calling(self, messages, tools, **kwargs):
        self.calls += 1
        if self.responses:
            return self.responses.pop(0)
        return ProviderResponse(text='{"type": "final", "content": "done"}')

    def generate(self, messages, **kwargs):
        self.calls += 1
        return {"content": "done"}


@pytest.fixture
def mission_env(tmp_path, monkeypatch):
    monkeypatch.setattr(memory, "MEMORY_DB_PATH", Path(tmp_path) / "memory.sqlite3")
    monkeypatch.setattr(core_db, "DB_PATH", Path(tmp_path) / "core.sqlite3")
    memory._init_memory_db()
    core_db.connect().close()
    allow_owner_sessions(monkeypatch, "valid-owner", "scope-owner")
    return tmp_path


@pytest.fixture
def scope_snapshot(tmp_path, monkeypatch):
    monkeypatch.setattr(scope_store, "SCOPE_DB_PATH", Path(tmp_path) / "scope.sqlite3")
    scope_store.init_scope_store()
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
def multi_target_scope_snapshot(tmp_path, monkeypatch):
    monkeypatch.setattr(scope_store, "SCOPE_DB_PATH", Path(tmp_path) / "scope-multi.sqlite3")
    scope_store.init_scope_store()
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


def _core(tmp_path, provider):
    return AgentCore(ModelRouter([provider]), store=MissionStore(Path(tmp_path) / "missions.sqlite3"))


def _run(tmp_path, provider, instruction="Check and verify status", scope_context=None):
    core = _core(tmp_path, provider)
    return core.run_owner_mission(instruction, owner_session_token="valid-owner", scope_context=scope_context, run=False)


# --- unverifiable execution-shaped identifiers fail closed ---


@pytest.mark.parametrize("key", ["url", "method", "redirect_chain", "program_id"])
def test_execution_identifier_without_snapshot_rejected_before_plan(mission_env, key):
    provider = _MissionProvider()
    value = {"url": "https://example.com", "method": "GET", "redirect_chain": ["https://example.com/a"], "program_id": "program-1"}[key]
    with pytest.raises(PermissionError):
        _run(mission_env, provider, scope_context={key: value})
    assert provider.calls == 0


def test_method_without_url_with_snapshot_rejected(mission_env, scope_snapshot):
    provider = _MissionProvider()
    with pytest.raises(PermissionError):
        _run(mission_env, provider, scope_context={"scope_snapshot_id": "snapshot-1", "method": "GET"})
    assert provider.calls == 0


# --- verification against the resolved snapshot ---


def test_program_id_mismatch_rejected(mission_env, scope_snapshot):
    provider = _MissionProvider()
    with pytest.raises(PermissionError):
        _run(mission_env, provider, scope_context={"scope_snapshot_id": "snapshot-1", "program_id": "program-9", "target_id": "target-1", "url": "https://target.example.com/api/v1"})
    assert provider.calls == 0


def test_unknown_target_rejected(mission_env, scope_snapshot):
    provider = _MissionProvider()
    with pytest.raises(PermissionError):
        _run(mission_env, provider, scope_context={"scope_snapshot_id": "snapshot-1", "target_id": "target-99"})
    assert provider.calls == 0


def test_out_of_scope_url_rejected(mission_env, scope_snapshot):
    provider = _MissionProvider()
    with pytest.raises(PermissionError):
        _run(mission_env, provider, scope_context={"scope_snapshot_id": "snapshot-1", "url": "https://evil.example/x"})
    assert provider.calls == 0


def test_method_not_allowed_rejected(mission_env, scope_snapshot):
    provider = _MissionProvider()
    with pytest.raises(PermissionError):
        _run(mission_env, provider, scope_context={"scope_snapshot_id": "snapshot-1", "url": "https://target.example.com/api/v1", "method": "POST"})
    assert provider.calls == 0


def test_redirect_chain_out_of_scope_rejected(mission_env, scope_snapshot):
    provider = _MissionProvider()
    with pytest.raises(PermissionError):
        _run(mission_env, provider, scope_context={"scope_snapshot_id": "snapshot-1", "url": "https://target.example.com/api/v1", "redirect_chain": ["https://evil.example/"]})
    assert provider.calls == 0


def test_redirect_chain_too_long_rejected(mission_env, scope_snapshot):
    provider = _MissionProvider()
    with pytest.raises(PermissionError):
        _run(mission_env, provider, scope_context={"scope_snapshot_id": "snapshot-1", "url": "https://target.example.com/api/v1", "redirect_chain": ["https://target.example.com/api/v1"] * 11})
    assert provider.calls == 0


def test_multi_target_url_without_target_id_rejected(mission_env, multi_target_scope_snapshot):
    provider = _MissionProvider()
    with pytest.raises(PermissionError):
        _run(mission_env, provider, scope_context={"scope_snapshot_id": "snapshot-multi", "url": "https://target.example.com/api/v1"})
    assert provider.calls == 0


# --- no over-narrowing: verified identifiers and clean missions still work ---


def test_verified_identifiers_persist_and_mission_creates(mission_env, scope_snapshot):
    provider = _MissionProvider([ProviderResponse(tool_calls=[ToolCall("status", {}, "c1")])])
    mission = _run(mission_env, provider, scope_context={"owner_allowed_tools": ["status"], "scope_snapshot_id": "snapshot-1", "program_id": "program-1", "target_id": "target-1", "url": "https://target.example.com/api/v1", "method": "GET"})
    assert mission.mission_id
    assert provider.calls == 1
    assert mission.scope_snapshot["url"] == "https://target.example.com/api/v1"
    assert mission.provenance["scope_identity_verified"] is True


def test_single_target_url_without_target_id_verified(mission_env, scope_snapshot):
    provider = _MissionProvider([ProviderResponse(tool_calls=[ToolCall("status", {}, "c1")])])
    mission = _run(mission_env, provider, scope_context={"scope_snapshot_id": "snapshot-1", "url": "https://target.example.com/api/v1"})
    assert mission.mission_id
    assert mission.provenance["scope_identity_verified"] is True


def test_target_label_without_snapshot_still_accepted(mission_env):
    provider = _MissionProvider([ProviderResponse(tool_calls=[ToolCall("status", {}, "c1")])])
    mission = _run(mission_env, provider, scope_context={"target_id": "local-workspace"})
    assert mission.mission_id
    assert mission.provenance["scope_identity_verified"] is False


def test_clean_mission_without_scope_context_unchanged(mission_env):
    provider = _MissionProvider([ProviderResponse(tool_calls=[ToolCall("status", {}, "c1")])])
    mission = _run(mission_env, provider)
    assert mission.mission_id
    assert mission.scope_snapshot is None


# --- drift guards ---


def test_drift_guard_verification_wiring_in_run_owner_mission():
    from agent import agent_core as agent_core_mod
    source = inspect.getsource(agent_core_mod.AgentCore.run_owner_mission)
    call = "_verify_scope_identity(scope_context, resolved_scope_snapshot)"
    assert call in source
    assert source.index(call) < source.index("plan = self._plan(")
    assert sorted(agent_core_mod._SCOPE_IDENTITY_EXECUTION_KEYS) == ["method", "program_id", "redirect_chain", "url"]


def test_drift_guard_verification_runs_before_persistence_plan_call():
    from agent import agent_core as agent_core_mod
    source = inspect.getsource(agent_core_mod.AgentCore.run_owner_mission)
    call = "_verify_scope_identity(scope_context, resolved_scope_snapshot)"
    # the verification precedes the plan call, the snapshot factory, and create_from_owner_instruction
    assert source.index(call) < source.index("authorization_snapshot_factory=")
    assert "scope_identity_verified" in source
