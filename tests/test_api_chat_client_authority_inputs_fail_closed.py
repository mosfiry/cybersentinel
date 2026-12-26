from __future__ import annotations

from pathlib import Path
import inspect
import json

import pytest

import agent.memory as memory
import agent.task_manager as task_db
import api.chat as chat_mod
import core.db as core_db
from owner_session_testutils import allow_owner_sessions
from agent.model_router import ModelRouter
from agent.provider_api import ProviderCapabilities, ProviderResponse


class FinalProvider:
    name = "authority-firewall"
    model = "authority-firewall-1"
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


def _chat_payload(extra: dict) -> dict:
    payload = {"text": "hello", "conversation_id": "authority-firewall"}
    payload.update(extra)
    return payload


def test_client_completion_criteria_rejected_before_provider_and_persistence(isolated_auth_dbs, monkeypatch):
    provider = FinalProvider()
    monkeypatch.setattr(chat_mod.RUNTIME, "router", ModelRouter([provider]))
    with pytest.raises(PermissionError):
        chat_mod.chat(
            _chat_payload({"completion_criteria": [{"criterion_id": "trivial", "description": "always pass", "check": "runtime", "required": True}]}),
            owner_session_token="valid-owner",
        )
    assert provider.calls == 0
    assert core_db.conversation_messages("authority-firewall") == []


def test_client_completion_criteria_empty_list_also_rejected(isolated_auth_dbs, monkeypatch):
    provider = FinalProvider()
    monkeypatch.setattr(chat_mod.RUNTIME, "router", ModelRouter([provider]))
    with pytest.raises(PermissionError):
        chat_mod.chat(_chat_payload({"completion_criteria": []}), owner_session_token="valid-owner")
    assert provider.calls == 0


@pytest.mark.parametrize("key", ["workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope"])
def test_client_boundary_keys_rejected_before_provider_and_persistence(isolated_auth_dbs, monkeypatch, key):
    provider = FinalProvider()
    monkeypatch.setattr(chat_mod.RUNTIME, "router", ModelRouter([provider]))
    with pytest.raises(PermissionError):
        chat_mod.chat(_chat_payload({"scope_context": {key: "/"}}), owner_session_token="valid-owner")
    assert provider.calls == 0
    assert core_db.conversation_messages("authority-firewall") == []


def test_non_dict_scope_context_rejected(isolated_auth_dbs, monkeypatch):
    provider = FinalProvider()
    monkeypatch.setattr(chat_mod.RUNTIME, "router", ModelRouter([provider]))
    with pytest.raises(PermissionError):
        chat_mod.chat(_chat_payload({"scope_context": "http://evil"}), owner_session_token="valid-owner")
    assert provider.calls == 0


def test_narrowing_owner_declaration_still_accepted(isolated_auth_dbs, monkeypatch):
    provider = FinalProvider()
    monkeypatch.setattr(chat_mod.RUNTIME, "router", ModelRouter([provider]))
    result = chat_mod.chat(_chat_payload({"scope_context": {"owner_allowed_tools": ["status"]}}), owner_session_token="valid-owner")
    assert result["answer"] == "valid answer"
    assert provider.calls == 1
    snapshot = result["mission"].get("authorization_snapshot") or {}
    assert set(snapshot.get("allowed_tools", ())) <= {"status"}
    assert set(snapshot.get("allowed_actions", ())) <= {"status"}


def test_identifier_keys_still_accepted(isolated_auth_dbs, monkeypatch):
    # Session 85 truthful migration: url/method/redirect_chain/program_id are
    # execution-shaped scope identifiers and are now verified against a
    # resolvable Owner scope snapshot BEFORE persistence (Finding D closure in
    # agent/agent_core.py, see test_owner_mission_scope_identity_verified_
    # before_persistence.py); a url without one is rejected fail-closed. The
    # mission-local target label is unchanged and still accepted.
    provider = FinalProvider()
    monkeypatch.setattr(chat_mod.RUNTIME, "router", ModelRouter([provider]))
    result = chat_mod.chat(_chat_payload({"scope_context": {"target_id": "local-workspace"}}), owner_session_token="valid-owner")
    assert result["answer"] == "valid answer"
    assert provider.calls == 1


def test_no_scope_context_happy_path_unchanged(isolated_auth_dbs, monkeypatch):
    provider = FinalProvider()
    monkeypatch.setattr(chat_mod.RUNTIME, "router", ModelRouter([provider]))
    result = chat_mod.chat({"text": "hello", "conversation_id": "authority-firewall-clean"}, owner_session_token="valid-owner")
    assert result["answer"] == "valid answer"
    assert provider.calls == 1


def test_drift_guard_firewall_is_wired_into_chat_and_run_owner_mission_call():
    source = inspect.getsource(chat_mod)
    chat_source = inspect.getsource(chat_mod.chat)
    # the shared firewall runs at exactly two live call sites: chat() before
    # mission creation and create_task() before task/mission creation
    # (Session 83 extended the firewall to the task-creation endpoint)
    assert source.count("_sanitize_chat_mission_inputs(payload)") == 2
    # chat() and create_task() forward no raw client authority input into
    # mission creation: create_task forwards the sanitized scope_context into
    # the separately-validated differential task path.
    assert 'completion_criteria' not in chat_source
    assert 'scope_context=sanitized_scope_context' in chat_source
    assert 'completion_criteria=' not in chat_source
    # the identifier allowlist never contains an authority-shaped key
    for key in chat_mod._CHAT_REJECTED_AUTHORITY_KEYS:
        assert key not in chat_mod._CHAT_SCOPE_CONTEXT_ALLOWED_KEYS
    # the rejected-key tuple documents every boundary the allowlist excludes
    assert set(chat_mod._CHAT_REJECTED_AUTHORITY_KEYS) == {"completion_criteria", "workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope"}
