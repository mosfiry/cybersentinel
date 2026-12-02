# CI run ef02c08b7dc7
result: FAILURE

## pytest failed
........................................................................ [  4%]
........................................................................ [  8%]
........................................................................ [ 12%]
........................................................................ [ 16%]
........................................................................ [ 21%]
........................................................................ [ 25%]
........................................................................ [ 29%]
........................................................................ [ 33%]
........................................................................ [ 38%]
........................................................................ [ 42%]
........................................................................ [ 46%]
........................................................................ [ 50%]
....................F................................................... [ 54%]
........................................................................ [ 59%]
........................................................................ [ 63%]
........................................................................ [ 67%]
................................................................F....... [ 71%]
..............................s......................................... [ 76%]
........................................................................ [ 80%]
........................................................................ [ 84%]
........................................................................ [ 88%]
........................................................................ [ 93%]
........................................................................ [ 97%]
...............F...............................                          [100%]
=================================== FAILURES ===================================
____________ test_b1_8_resume_reuses_documented_authorization_state ____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_8_resume_reuses_docume0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x74e75f0d4130>

    def test_b1_8_resume_reuses_documented_authorization_state(tmp_path, monkeypatch):
        import agent.agent_core as agent_core_module
    
        core, mission = _core(tmp_path, monkeypatch, ("status",), scope_context={"owner_allowed_tools": ["status"]}, request_id="req-b1-8")
        store = core.store
        monkeypatch.setattr(agent_core_module, "authenticate_owner", lambda text, token, request_id: owner_policy._issue_evidence("username_password", request_id, "proof"))
        monkeypatch.setattr(agent_core_module, "get_snapshot", lambda snapshot_id: None)
    
        class _StubRuntime:
            def __init__(self, *args, **kwargs):
                pass
    
            def run_to_completion(self, mission_id, max_slices=None):
                return store.load(mission_id)
    
        monkeypatch.setattr(agent_core_module, "MissionRuntime", _StubRuntime)
>       resumed = core.resume_mission(mission.mission_id, owner_session_token="stubbed-auth", max_slices=0)
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_budget_authorization.py:195: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x74e75ed49760>
mission_id = 'ed8d284cc9c14a53a3e0ad3dd799bb7d'

    def resume_mission(self, mission_id: str, *, owner_session_token: str, max_slices: int | None = None) -> Mission:
        mission = self.store.load(mission_id)
        if mission is None:
            raise KeyError("unknown_mission")
        try:
>           evidence = authenticate_owner(owner_session_token, mission.request_id)
                       ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E           TypeError: test_b1_8_resume_reuses_documented_authorization_state.<locals>.<lambda>() missing 1 required positional argument: 'request_id'

agent/agent_core.py:385: TypeError
___________ test_b1_resume_cannot_mint_authorization_from_model_plan ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_resume_cannot_mint_aut0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x74e75f640600>

    def test_b1_resume_cannot_mint_authorization_from_model_plan(tmp_path, monkeypatch):
        """INV-SCOPE-2 enforced: resume_mission cannot renew a missing
        authorization snapshot from the model-planned steps. A mission without a
        valid snapshot fails closed instead of minting new authority."""
        import agent.agent_core as agent_core_module
        import security.owner_policy as owner_policy
        from agent.mission import Mission
    
        store = MissionStore(Path(tmp_path) / "missions.sqlite3")
        mission = Mission.create("request", "objective", _plan(("status", "search")), request_id="req-b1r")
        store.save(mission)
    
        monkeypatch.setattr(owner_policy, "STATE_PATH", tmp_path / "owner-policy.json")
        evidence = owner_policy._issue_evidence("username_password", "req-b1r", "proof")
        monkeypatch.setattr(agent_core_module, "authenticate_owner", lambda text, token, request_id: evidence)
        monkeypatch.setattr(agent_core_module, "get_snapshot", lambda snapshot_id: None)
    
        core = AgentCore(router=object(), store=store)
        with pytest.raises(PermissionError):
>           core.resume_mission(mission.mission_id, owner_session_token="stubbed-auth", max_slices=0)

tests/test_r1_closure_characterization.py:164: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x74e75ee69640>
mission_id = '5c0cb7906e8f46daace6ab4e16439266'

    def resume_mission(self, mission_id: str, *, owner_session_token: str, max_slices: int | None = None) -> Mission:
        mission = self.store.load(mission_id)
        if mission is None:
            raise KeyError("unknown_mission")
        try:
>           evidence = authenticate_owner(owner_session_token, mission.request_id)
                       ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E           TypeError: test_b1_resume_cannot_mint_authorization_from_model_plan.<locals>.<lambda>() missing 1 required positional argument: 'request_id'

agent/agent_core.py:385: TypeError
_____________ test_parallel_tool_exception_requires_reconciliation _____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_parallel_tool_exception_r0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x74e75efd7e00>

    def test_parallel_tool_exception_requires_reconciliation(tmp_path, monkeypatch):
        import tools.registry
    
        executions = []
    
        def fixture(name, argument, **kwargs):
            executions.append(name)
            if len(executions) == 2:
                raise RuntimeError("worker crashed after external side effect")
            return {"ok": True, "source": "parallel-fixture"}
    
        monkeypatch.setattr(tools.registry, "execute", fixture)
        runtime = _runtime(tmp_path)
        mission = _mission(runtime, request_id="req-test", authorization_context=make_test_authorization_context("req-test", tmp_path).to_dict())
    
        class FailingParallelModel:
            def complete(self, messages, tools, *, mission_id, run_id, turn_id, plan_version):
                return ModelTurn(
                    turn_id,
                    tool_calls=(
                        _call(mission_id, run_id, turn_id, plan_version, 1, "call_001"),
                        _call(mission_id, run_id, turn_id, plan_version, 2, "call_002"),
                    ),
                )
    
        result = runtime.run_model_loop(mission.mission_id, FailingParallelModel(), tools=[{"name": "status"}], max_turns=2)
>       assert len(executions) == 2
E       AssertionError: assert 1 == 2
E        +  where 1 = len(['status'])

tests/test_tool_continuity.py:196: AssertionError
=========================== short test summary info ============================
FAILED tests/test_owner_budget_authorization.py::test_b1_8_resume_reuses_documented_authorization_state - TypeError: test_b1_8_resume_reuses_documented_authorization_state.<locals>.<lambda>() missing 1 required positional argument: 'request_id'
FAILED tests/test_r1_closure_characterization.py::test_b1_resume_cannot_mint_authorization_from_model_plan - TypeError: test_b1_resume_cannot_mint_authorization_from_model_plan.<locals>.<lambda>() missing 1 required positional argument: 'request_id'
FAILED tests/test_tool_continuity.py::test_parallel_tool_exception_requires_reconciliation - AssertionError: assert 1 == 2
 +  where 1 = len(['status'])
3 failed, 1699 passed, 1 skipped in 33.06s

## compileall output (last 100 lines)

## pytest output (last 400 lines)
........................................................................ [  4%]
........................................................................ [  8%]
........................................................................ [ 12%]
........................................................................ [ 16%]
........................................................................ [ 21%]
........................................................................ [ 25%]
........................................................................ [ 29%]
........................................................................ [ 33%]
........................................................................ [ 38%]
........................................................................ [ 42%]
........................................................................ [ 46%]
........................................................................ [ 50%]
....................F................................................... [ 54%]
........................................................................ [ 59%]
........................................................................ [ 63%]
........................................................................ [ 67%]
................................................................F....... [ 71%]
..............................s......................................... [ 76%]
........................................................................ [ 80%]
........................................................................ [ 84%]
........................................................................ [ 88%]
........................................................................ [ 93%]
........................................................................ [ 97%]
...............F...............................                          [100%]
=================================== FAILURES ===================================
____________ test_b1_8_resume_reuses_documented_authorization_state ____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_8_resume_reuses_docume0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x74e75f0d4130>

    def test_b1_8_resume_reuses_documented_authorization_state(tmp_path, monkeypatch):
        import agent.agent_core as agent_core_module
    
        core, mission = _core(tmp_path, monkeypatch, ("status",), scope_context={"owner_allowed_tools": ["status"]}, request_id="req-b1-8")
        store = core.store
        monkeypatch.setattr(agent_core_module, "authenticate_owner", lambda text, token, request_id: owner_policy._issue_evidence("username_password", request_id, "proof"))
        monkeypatch.setattr(agent_core_module, "get_snapshot", lambda snapshot_id: None)
    
        class _StubRuntime:
            def __init__(self, *args, **kwargs):
                pass
    
            def run_to_completion(self, mission_id, max_slices=None):
                return store.load(mission_id)
    
        monkeypatch.setattr(agent_core_module, "MissionRuntime", _StubRuntime)
>       resumed = core.resume_mission(mission.mission_id, owner_session_token="stubbed-auth", max_slices=0)
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_budget_authorization.py:195: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x74e75ed49760>
mission_id = 'ed8d284cc9c14a53a3e0ad3dd799bb7d'

    def resume_mission(self, mission_id: str, *, owner_session_token: str, max_slices: int | None = None) -> Mission:
        mission = self.store.load(mission_id)
        if mission is None:
            raise KeyError("unknown_mission")
        try:
>           evidence = authenticate_owner(owner_session_token, mission.request_id)
                       ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E           TypeError: test_b1_8_resume_reuses_documented_authorization_state.<locals>.<lambda>() missing 1 required positional argument: 'request_id'

agent/agent_core.py:385: TypeError
___________ test_b1_resume_cannot_mint_authorization_from_model_plan ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_resume_cannot_mint_aut0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x74e75f640600>

    def test_b1_resume_cannot_mint_authorization_from_model_plan(tmp_path, monkeypatch):
        """INV-SCOPE-2 enforced: resume_mission cannot renew a missing
        authorization snapshot from the model-planned steps. A mission without a
        valid snapshot fails closed instead of minting new authority."""
        import agent.agent_core as agent_core_module
        import security.owner_policy as owner_policy
        from agent.mission import Mission
    
        store = MissionStore(Path(tmp_path) / "missions.sqlite3")
        mission = Mission.create("request", "objective", _plan(("status", "search")), request_id="req-b1r")
        store.save(mission)
    
        monkeypatch.setattr(owner_policy, "STATE_PATH", tmp_path / "owner-policy.json")
        evidence = owner_policy._issue_evidence("username_password", "req-b1r", "proof")
        monkeypatch.setattr(agent_core_module, "authenticate_owner", lambda text, token, request_id: evidence)
        monkeypatch.setattr(agent_core_module, "get_snapshot", lambda snapshot_id: None)
    
        core = AgentCore(router=object(), store=store)
        with pytest.raises(PermissionError):
>           core.resume_mission(mission.mission_id, owner_session_token="stubbed-auth", max_slices=0)

tests/test_r1_closure_characterization.py:164: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x74e75ee69640>
mission_id = '5c0cb7906e8f46daace6ab4e16439266'

    def resume_mission(self, mission_id: str, *, owner_session_token: str, max_slices: int | None = None) -> Mission:
        mission = self.store.load(mission_id)
        if mission is None:
            raise KeyError("unknown_mission")
        try:
>           evidence = authenticate_owner(owner_session_token, mission.request_id)
                       ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E           TypeError: test_b1_resume_cannot_mint_authorization_from_model_plan.<locals>.<lambda>() missing 1 required positional argument: 'request_id'

agent/agent_core.py:385: TypeError
_____________ test_parallel_tool_exception_requires_reconciliation _____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_parallel_tool_exception_r0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x74e75efd7e00>

    def test_parallel_tool_exception_requires_reconciliation(tmp_path, monkeypatch):
        import tools.registry
    
        executions = []
    
        def fixture(name, argument, **kwargs):
            executions.append(name)
            if len(executions) == 2:
                raise RuntimeError("worker crashed after external side effect")
            return {"ok": True, "source": "parallel-fixture"}
    
        monkeypatch.setattr(tools.registry, "execute", fixture)
        runtime = _runtime(tmp_path)
        mission = _mission(runtime, request_id="req-test", authorization_context=make_test_authorization_context("req-test", tmp_path).to_dict())
    
        class FailingParallelModel:
            def complete(self, messages, tools, *, mission_id, run_id, turn_id, plan_version):
                return ModelTurn(
                    turn_id,
                    tool_calls=(
                        _call(mission_id, run_id, turn_id, plan_version, 1, "call_001"),
                        _call(mission_id, run_id, turn_id, plan_version, 2, "call_002"),
                    ),
                )
    
        result = runtime.run_model_loop(mission.mission_id, FailingParallelModel(), tools=[{"name": "status"}], max_turns=2)
>       assert len(executions) == 2
E       AssertionError: assert 1 == 2
E        +  where 1 = len(['status'])

tests/test_tool_continuity.py:196: AssertionError
=========================== short test summary info ============================
FAILED tests/test_owner_budget_authorization.py::test_b1_8_resume_reuses_documented_authorization_state - TypeError: test_b1_8_resume_reuses_documented_authorization_state.<locals>.<lambda>() missing 1 required positional argument: 'request_id'
FAILED tests/test_r1_closure_characterization.py::test_b1_resume_cannot_mint_authorization_from_model_plan - TypeError: test_b1_resume_cannot_mint_authorization_from_model_plan.<locals>.<lambda>() missing 1 required positional argument: 'request_id'
FAILED tests/test_tool_continuity.py::test_parallel_tool_exception_requires_reconciliation - AssertionError: assert 1 == 2
 +  where 1 = len(['status'])
3 failed, 1699 passed, 1 skipped in 33.06s
