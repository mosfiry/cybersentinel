from __future__ import annotations

from pathlib import Path
import inspect
import json

import pytest

import agent.memory as memory
import agent.task_manager as task_db
import bridge as bridge_mod
import core.db as core_db
from agent.agent_core import AgentCore
from agent.mission_runtime import MissionRuntime
from agent.model_router import ModelRouter
from agent.provider_api import ProviderCapabilities, ProviderResponse
from api.missions import MissionService
from agent.mission_worker import MissionQueue, MissionScheduler
from owner_session_testutils import allow_owner_sessions


class FinalProvider:
    name = "criteria-not-caller-minted"
    model = "criteria-not-caller-minted-1"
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
def isolated_dbs(tmp_path, monkeypatch):
    monkeypatch.setattr(task_db, "DB_PATH", Path(tmp_path) / "tasks.sqlite3")
    monkeypatch.setattr(memory, "MEMORY_DB_PATH", Path(tmp_path) / "memory.sqlite3")
    monkeypatch.setattr(core_db, "DB_PATH", Path(tmp_path) / "core.sqlite3")
    task_db._init_db()
    memory._init_memory_db()
    core_db.connect().close()
    allow_owner_sessions(monkeypatch, "valid-owner")
    return tmp_path


def _core(tmp_path, provider=None):
    return AgentCore(ModelRouter([provider] if provider else []), db_path=Path(tmp_path) / "missions.sqlite3")


FORGED_CRITERIA = [{"criterion_id": "trivial", "description": "always pass", "check": "runtime", "required": True}]


# --- run_owner_mission: the owner-instruction facade never mints caller criteria ---


def test_run_owner_mission_rejects_completion_criteria_kwarg(isolated_dbs):
    core = _core(isolated_dbs)
    with pytest.raises(TypeError):
        core.run_owner_mission("probe", owner_session_token="valid-owner", completion_criteria=FORGED_CRITERIA)


def test_create_from_owner_instruction_rejects_completion_criteria_kwarg(isolated_dbs):
    core = _core(isolated_dbs)
    runtime = MissionRuntime(core.store, executor=core._executor, require_authorization_snapshot=True)
    with pytest.raises(TypeError):
        runtime.create_from_owner_instruction("probe", None, authorization_context=None, completion_criteria=FORGED_CRITERIA)


def test_run_owner_mission_mints_empty_canonical_criteria(isolated_dbs):
    provider = FinalProvider()
    core = _core(isolated_dbs, provider)
    mission = core.run_owner_mission("probe objective", owner_session_token="valid-owner", run=False)
    assert mission.completion_criteria == []
    assert mission.owner_instruction == "probe objective"


# --- bridge direct plan path: legacy plan criteria never become mission criteria ---


def _mission_service(tmp_path):
    core = _core(tmp_path)
    runtime = MissionRuntime(core.store, executor=core._executor, require_authorization_snapshot=True)
    queue = MissionQueue(Path(tmp_path) / "mission_queue.sqlite3")
    scheduler = MissionScheduler(Path(tmp_path) / "mission_scheduler.sqlite3", queue)
    return MissionService(runtime, queue, scheduler)


def test_bridge_plan_criteria_inert_never_mint_mission_criteria(isolated_dbs):
    service = _mission_service(isolated_dbs)
    factory = bridge_mod.Handler._mission_snapshot_factory(None, "owner-password-session", {"owner_allowed_tools": ["status"]})
    payload = {
        "objective": "plan criteria probe",
        "scope_context": {"owner_allowed_tools": ["status"]},
        "plan": {
            "version": 1,
            "steps": [{"step_id": "s1", "action": "status", "objective": "check status"}],
            "completion_criteria": FORGED_CRITERIA,
        },
    }
    mission = bridge_mod._handle_client_plan_mission(payload, mission_service=service, snapshot_factory=factory)
    # the legacy Plan carries the client tuple, but the canonical mission
    # criteria stay empty: the deterministic GoalVerification contract is
    # never caller-minted
    assert mission["completion_criteria"] == []


# --- drift guards ---


def test_drift_guard_run_owner_mission_signature_and_source():
    params = inspect.signature(AgentCore.run_owner_mission).parameters
    assert "completion_criteria" not in params
    source = inspect.getsource(AgentCore.run_owner_mission)
    assert "completion_criteria" not in source


def test_drift_guard_create_from_owner_instruction_signature_and_source():
    params = inspect.signature(MissionRuntime.create_from_owner_instruction).parameters
    assert "completion_criteria" not in params
    source = inspect.getsource(MissionRuntime.create_from_owner_instruction)
    assert "completion_criteria" not in source


def test_drift_guard_bridge_plan_path_forwards_no_criteria():
    source = inspect.getsource(bridge_mod._handle_client_plan_mission)
    call_idx = source.index("mission_service.create_mission(")
    assert "completion_criteria" not in source[call_idx:]


def test_drift_guard_mission_create_keeps_documented_empty_default():
    # the low-level factory keeps its None -> empty canonical default; no
    # production caller passes criteria (guarded by the tests above)
    from agent.mission import Mission

    params = inspect.signature(Mission.create).parameters
    assert "completion_criteria" in params
    assert params["completion_criteria"].default is None
