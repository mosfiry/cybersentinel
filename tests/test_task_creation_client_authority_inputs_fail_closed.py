from __future__ import annotations

from pathlib import Path
import inspect
import json

import pytest

import agent.memory as memory
import agent.task_manager as task_db
import api.chat as chat_mod
import core.db as core_db
from agent.model_router import ModelRouter
from agent.provider_api import ProviderCapabilities, ProviderResponse
from agent.task import TaskStatus
from agent.task_manager import TaskManager
from agent.task_runtime import AgentTaskRuntime
from owner_session_testutils import allow_owner_sessions
import security.scope_store as scope_store
from security.scope import ProgramAuthorization, TargetIdentity, make_snapshot
from security.scope_store import init_scope_store, save_snapshot


class FinalProvider:
    name = "task-authority-firewall"
    model = "task-authority-firewall-1"
    capabilities = ProviderCapabilities(generate=True, tool_calling=True)

    def __init__(self, responses=None):
        self.responses = list(responses or [ProviderResponse(text=json.dumps({"type": "final", "content": "valid answer"}))])
        self.calls = 0

    def tool_calling(self, messages, tools, **kwargs):
        self.calls += 1
        return self.responses.pop(0)

    def generate(self, messages, **kwargs):
        self.calls += 1
        return {"content": "valid answer"}


@pytest.fixture
def isolated_auth_dbs(tmp_path, monkeypatch):
    monkeypatch.setattr(task_db, "DB_PATH", Path(tmp_path) / "tasks.sqlite3")
    monkeypatch.setattr(memory, "MEMORY_DB_PATH", Path(tmp_path) / "memory.sqlite3")
    monkeypatch.setattr(core_db, "DB_PATH", Path(tmp_path) / "core.sqlite3")
    task_db._init_db()
    memory._init_memory_db()
    core_db.connect().close()
    allow_owner_sessions(monkeypatch, "valid-owner")
    return tmp_path


@pytest.fixture
def isolated_task_dbs(tmp_path, monkeypatch):
    monkeypatch.setattr(task_db, "DB_PATH", Path(tmp_path) / "tasks.sqlite3")
    monkeypatch.setattr(memory, "MEMORY_DB_PATH", Path(tmp_path) / "memory.sqlite3")
    monkeypatch.setattr(core_db, "DB_PATH", Path(tmp_path) / "core.sqlite3")
    task_db._init_db()
    memory._init_memory_db()
    core_db.connect().close()
    return tmp_path


@pytest.fixture
def scope_snapshot(tmp_path, monkeypatch):
    monkeypatch.setattr(scope_store, "SCOPE_DB_PATH", Path(tmp_path) / "scope.sqlite3")
    allow_owner_sessions(monkeypatch, "scope-owner")
    init_scope_store()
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
    return save_snapshot(make_snapshot("snapshot-1", auth, [target]), owner_session_token="scope-owner")


def _task_payload(extra: dict) -> dict:
    payload = {"text": "probe task", "conversation_id": "task-authority-firewall"}
    payload.update(extra)
    return payload


def _identifiers() -> dict:
    return {
        "program_id": "program-1",
        "target_id": "target-1",
        "scope_snapshot_id": "snapshot-1",
        "url": "https://target.example.com/api/v1",
        "method": "GET",
    }


# --- API task-creation path (chat_mod.create_task -> MissionTaskAdapter -> run_owner_mission) ---


def test_task_creation_completion_criteria_rejected_before_persistence(isolated_auth_dbs):
    with pytest.raises(PermissionError):
        chat_mod.create_task(
            _task_payload({"completion_criteria": [{"criterion_id": "trivial", "description": "always pass", "check": "runtime", "required": True}]}),
            owner_session_token="valid-owner",
        )
    assert TaskManager.get_tasks_by_conversation("task-authority-firewall") == []
    assert core_db.conversation_messages("task-authority-firewall") == []


@pytest.mark.parametrize("key", ["workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope"])
def test_task_creation_boundary_keys_rejected_before_persistence(isolated_auth_dbs, key):
    with pytest.raises(PermissionError):
        chat_mod.create_task(_task_payload({"scope_context": {key: "/"}}), owner_session_token="valid-owner")
    assert TaskManager.get_tasks_by_conversation("task-authority-firewall") == []
    assert core_db.conversation_messages("task-authority-firewall") == []


def test_task_creation_non_dict_scope_context_rejected(isolated_auth_dbs):
    with pytest.raises(PermissionError):
        chat_mod.create_task(_task_payload({"scope_context": "https://evil.example"}), owner_session_token="valid-owner")
    assert TaskManager.get_tasks_by_conversation("task-authority-firewall") == []


def test_task_creation_narrowing_declaration_and_resolvable_identifiers_still_accepted(isolated_auth_dbs, monkeypatch):
    # Session 85 truthful migration: url/method/redirect_chain/program_id are
    # execution-shaped scope identifiers and are now verified against a
    # resolvable Owner scope snapshot BEFORE persistence (Finding D closure in
    # agent/agent_core.py, see test_owner_mission_scope_identity_verified_
    # before_persistence.py); a url without one is rejected fail-closed. The
    # narrowing declaration and the mission-local target label are unchanged
    # and still accepted.
    provider = FinalProvider()
    monkeypatch.setattr(chat_mod.RUNTIME, "router", ModelRouter([provider]))
    result = chat_mod.create_task(
        _task_payload({"scope_context": {"owner_allowed_tools": ["status"], "target_id": "local-workspace"}}),
        owner_session_token="valid-owner",
    )
    assert provider.calls >= 1
    tasks = TaskManager.get_tasks_by_conversation("task-authority-firewall")
    assert len(tasks) == 1


def test_task_creation_no_scope_context_happy_path_unchanged(isolated_auth_dbs, monkeypatch):
    provider = FinalProvider()
    monkeypatch.setattr(chat_mod.RUNTIME, "router", ModelRouter([provider]))
    result = chat_mod.create_task({"text": "clean task", "conversation_id": "task-authority-firewall-clean"}, owner_session_token="valid-owner")
    assert provider.calls >= 1
    assert len(TaskManager.get_tasks_by_conversation("task-authority-firewall-clean")) == 1


# --- Differential task path (AgentTaskRuntime.create_task) ---


@pytest.mark.parametrize("key", ["workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope", "completion_criteria"])
def test_differential_task_path_boundary_keys_rejected_fail_closed(isolated_task_dbs, scope_snapshot, key):
    runtime = AgentTaskRuntime(ModelRouter([]), executor=lambda command, **kwargs: {"ok": True})
    with pytest.raises(ValueError):
        runtime.create_task("task-scope-conv", "probe", scope_context={**_identifiers(), key: "/"})
    assert TaskManager.get_tasks_by_conversation("task-scope-conv") == []


def test_differential_task_path_non_dict_scope_context_rejected(isolated_task_dbs):
    runtime = AgentTaskRuntime(ModelRouter([]), executor=lambda command, **kwargs: {"ok": True})
    with pytest.raises(Exception):
        runtime.create_task("task-scope-conv-types", "probe", scope_context="https://evil.example")


def test_differential_task_path_identifiers_still_accepted(isolated_task_dbs, scope_snapshot):
    runtime = AgentTaskRuntime(ModelRouter([]), executor=lambda command, **kwargs: {"ok": True, "result": {}})
    task = runtime.create_task("task-scope-conv-clean", "probe", scope_context=_identifiers())
    assert task.task_id
    assert len(TaskManager.get_tasks_by_conversation("task-scope-conv-clean")) == 1


# --- Drift guards ---


def test_drift_guard_task_creation_firewall_wiring():
    source = inspect.getsource(chat_mod)
    # the shared firewall runs in exactly two live call sites: chat() and create_task()
    assert source.count("_sanitize_chat_mission_inputs(payload)") == 2
    create_source = inspect.getsource(chat_mod.create_task)
    assert "scope_context=sanitized_scope_context" in create_source
    assert 'payload.get("scope_context")' not in create_source


def test_drift_guard_differential_allowlist_excludes_authority_keys():
    from agent import task_runtime as task_runtime_mod
    authority_keys = ("completion_criteria", "workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope")
    for key in authority_keys:
        assert key not in task_runtime_mod._TASK_SCOPE_CONTEXT_ALLOWED_KEYS
    create_source = inspect.getsource(task_runtime_mod.AgentTaskRuntime.create_task)
    assert "_TASK_SCOPE_CONTEXT_ALLOWED_KEYS" in create_source
    assert "sorted(set(scope_context) - _TASK_SCOPE_CONTEXT_ALLOWED_KEYS)" in create_source
    # the rejection happens before the snapshot resolution and before any persistence
    assert create_source.index("sorted(set(scope_context) - _TASK_SCOPE_CONTEXT_ALLOWED_KEYS)") < create_source.index("get_snapshot(")
