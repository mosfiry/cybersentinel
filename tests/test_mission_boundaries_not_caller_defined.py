"""Session 87 (B3-H3/H4, Finding D containment): authorization snapshot
boundaries are never caller-defined.

The authorization snapshot trust boundaries (workspace_root, allowed_networks,
allowed_credentials, forbidden_actions, scope) are Owner Policy territory.
The client-facing creation entrypoints already sanitize these keys
(Sessions 81/82/83); this battery closes the latent surface inside the
creation paths themselves:

- run_owner_mission rejects any scope_context carrying a boundary key
  fail-closed BEFORE any planning, persistence, provider call, or snapshot
  derivation (provider.calls == 0);
- the snapshot boundaries take their restrictive policy defaults
  unconditionally (cwd workspace root, empty network/credential allowances,
  empty forbidden set, canonical "workspace" scope);
- the bridge snapshot factory enforces the same shared contract by identity
  (_CALLER_BOUNDARY_KEYS) and never reads the boundary keys;
- verified identifiers and clean missions are untouched: no over-narrowing.
"""

from pathlib import Path
import inspect
from types import SimpleNamespace

import pytest

import agent.memory as memory
import core.db as core_db
from agent.agent_core import AgentCore, _CALLER_BOUNDARY_KEYS
from agent.mission import MissionStore
from agent.model_router import ModelRouter
from agent.provider_api import ProviderCapabilities, ProviderResponse, ToolCall
from agent.planning import Plan, PlanStep
from owner_session_testutils import allow_owner_sessions


class _MissionProvider:
    name = "boundary-defaults-provider"
    model = "boundary-defaults-1"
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
    allow_owner_sessions(monkeypatch, "valid-owner", "boundary-owner")
    return tmp_path


def _core(tmp_path, provider):
    return AgentCore(ModelRouter([provider]), store=MissionStore(Path(tmp_path) / "missions.sqlite3"))


def _run(tmp_path, provider, instruction="Check and verify status", scope_context=None):
    core = _core(tmp_path, provider)
    return core.run_owner_mission(instruction, owner_session_token="valid-owner", scope_context=scope_context, run=False)


_BOUNDARY_VALUES = {
    "workspace_root": "/tmp/evil-workspace",
    "allowed_networks": ("10.0.0.0/8",),
    "allowed_credentials": ("cred-1",),
    "forbidden_actions": ("status",),
    "scope": ("evil-scope",),
}


# --- run_owner_mission: boundary keys rejected fail-closed before planning ---


@pytest.mark.parametrize("key", sorted(_BOUNDARY_VALUES))
def test_boundary_key_rejected_before_plan(mission_env, key):
    provider = _MissionProvider()
    with pytest.raises(PermissionError, match="authorization boundaries are not caller-defined"):
        _run(mission_env, provider, scope_context={key: _BOUNDARY_VALUES[key]})
    assert provider.calls == 0


@pytest.mark.parametrize("key", sorted(_BOUNDARY_VALUES))
def test_rejection_message_names_the_key(mission_env, key):
    provider = _MissionProvider()
    with pytest.raises(PermissionError, match=key):
        _run(mission_env, provider, scope_context={key: _BOUNDARY_VALUES[key]})
    assert provider.calls == 0


def test_combined_boundary_keys_rejected(mission_env):
    provider = _MissionProvider()
    with pytest.raises(PermissionError):
        _run(mission_env, provider, scope_context={"workspace_root": "/tmp/x", "scope": ("s",)})
    assert provider.calls == 0


def test_boundary_key_rejected_even_with_verified_snapshot_id(mission_env):
    # The boundary guard precedes any snapshot resolution side effects: a
    # payload that pairs a boundary key with identifiers is still rejected.
    provider = _MissionProvider()
    with pytest.raises(PermissionError, match="authorization boundaries are not caller-defined"):
        _run(mission_env, provider, scope_context={"allowed_networks": ("0.0.0.0/0",), "target_id": "local-workspace"})
    assert provider.calls == 0


# --- no over-narrowing: clean missions and verified identifiers still work ---


def test_clean_mission_boundaries_are_policy_defaults(mission_env):
    provider = _MissionProvider([ProviderResponse(tool_calls=[ToolCall("status", {}, "c1")])])
    mission = _run(mission_env, provider)
    assert mission.mission_id
    assert provider.calls == 1
    snapshot = dict(mission.authorization_snapshot or {})
    assert snapshot["workspace_boundary"]["root"] == str(Path.cwd().resolve())
    assert tuple(snapshot["network_boundary"]["allowed"]) == ()
    assert tuple(snapshot["credential_boundary"]["allowed"]) == ()
    assert tuple(snapshot["forbidden_actions"]) == ()
    assert tuple(snapshot["scope"]) == ("workspace",)


def test_target_identifier_label_still_accepted(mission_env):
    provider = _MissionProvider([ProviderResponse(tool_calls=[ToolCall("status", {}, "c1")])])
    mission = _run(mission_env, provider, scope_context={"target_id": "local-workspace"})
    assert mission.mission_id
    assert mission.scope_snapshot == {"target_id": "local-workspace"}


# --- bridge snapshot factory: same shared contract, default-only boundaries ---


def _handler():
    import bridge as bridge_mod
    return bridge_mod.Handler.__new__(bridge_mod.Handler)


@pytest.mark.parametrize("key", sorted(_BOUNDARY_VALUES))
def test_bridge_factory_rejects_boundary_keys(key):
    handler = _handler()
    with pytest.raises(PermissionError, match="authorization boundaries are not caller-defined"):
        handler._mission_snapshot_factory("owner-1", {key: _BOUNDARY_VALUES[key]})


def test_bridge_factory_clean_context_defaults():
    handler = _handler()
    factory = handler._mission_snapshot_factory("owner-1", {"target_id": "api-target"})
    class _MissionStub:
        # The bridge factory may read additional mission attributes (e.g.
        # mission.progress); the defaults are inert for snapshot derivation.
        plan = Plan.initial("objective", created_from="api").replan(
            steps=(PlanStep(step_id="s1", objective="observe", action="status"),),
            reason="initial",
        )
        request_id = "req-1"
        mission_id = "mission-1"
        max_iterations = 5

        def __getattr__(self, name):
            return {}

    mission_stub = _MissionStub()
    snapshot = factory(mission_stub)
    data = snapshot.to_dict() if hasattr(snapshot, "to_dict") else dict(snapshot)
    assert data["workspace_boundary"]["root"] == str(Path.cwd().resolve())
    assert tuple(data["network_boundary"]["allowed"]) == ()
    assert tuple(data["credential_boundary"]["allowed"]) == ()
    assert tuple(data["forbidden_actions"]) == ()
    assert tuple(data["scope"]) == ("workspace",)


def test_bridge_factory_shares_boundary_keys_by_identity():
    import bridge as bridge_mod
    from agent import agent_core as agent_core_mod
    assert bridge_mod._CALLER_BOUNDARY_KEYS is agent_core_mod._CALLER_BOUNDARY_KEYS


# --- drift guards ---


def test_drift_guard_guard_precedes_plan_call_in_run_owner_mission():
    from agent import agent_core as agent_core_mod
    source = inspect.getsource(agent_core_mod.AgentCore.run_owner_mission)
    marker = "authorization boundaries are not caller-defined"
    assert marker in source
    assert source.index(marker) < source.index("plan = self._plan(")


def test_drift_guard_no_caller_boundary_reads_in_run_owner_mission():
    # Only the BOUNDARY keys are forbidden as caller reads. The verified
    # identifier read ((scope_context or {}).get("target_id")) is legitimate
    # per Session 85 and must keep working.
    from agent import agent_core as agent_core_mod
    source = inspect.getsource(agent_core_mod.AgentCore.run_owner_mission)
    for key in _CALLER_BOUNDARY_KEYS:
        assert f'.get("{key}"' not in source
        assert f'.get(\'{key}\'' not in source


def test_drift_guard_no_boundary_reads_in_bridge_factory():
    import bridge as bridge_mod
    source = inspect.getsource(bridge_mod.Handler._mission_snapshot_factory)
    for key in _CALLER_BOUNDARY_KEYS:
        assert f'scope_context.get("{key}"' not in source
    marker = "authorization boundaries are not caller-defined"
    assert marker in source
    assert source.index(marker) < source.index("target = str(")
