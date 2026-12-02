# CI run e70fd09cd1a8
result: FAILURE

## pytest failed (exit 1)
........................................................................ [  4%]
........................................................................ [  8%]
........................................................................ [ 12%]
................................................F.F..................... [ 16%]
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
...............................................................FF....... [ 71%]
..............................s......................................... [ 76%]
........................................................................ [ 80%]
............................F........................................... [ 84%]
........................................................................ [ 88%]
........................................................................ [ 93%]
........................................................................ [ 97%]
...............F...............................                          [100%]
=================================== FAILURES ===================================
___________ test_b3_h2_owner_mission_records_no_typed_execution_plan ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b3_h2_owner_mission_recor0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7e75f3fff0e0>

    def test_b3_h2_owner_mission_records_no_typed_execution_plan(tmp_path, monkeypatch):
>       core, mission = _core(tmp_path, monkeypatch, ("status", "search"), scope_context={"owner_allowed_tools": ["status"]})
                        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_b3_intent_ladder_characterization.py:68: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_b3_intent_ladder_characterization.py:51: in _core
    mission = core.run_owner_mission("objective", owner_session_token="stubbed-auth", run=False, scope_context=scope_context)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7e75f3084e60>
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
_______ test_b3_h4_model_steps_outside_owner_budget_still_reach_the_plan _______

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b3_h4_model_steps_outside0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7e75f42af380>

    def test_b3_h4_model_steps_outside_owner_budget_still_reach_the_plan(tmp_path, monkeypatch):
        """Pre-B-3: budget filtering happens only at the snapshot level; the
        legacy plan keeps out-of-budget steps (the runtime rejects them late).
        B3-B/B3-C must reject/remove them deterministically inside the typed ladder."""
>       core, mission = _core(tmp_path, monkeypatch, ("status", "definitely_not_a_tool"), scope_context={"owner_allowed_tools": ["status"]})
                        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_b3_intent_ladder_characterization.py:87: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_b3_intent_ladder_characterization.py:51: in _core
    mission = core.run_owner_mission("objective", owner_session_token="stubbed-auth", run=False, scope_context=scope_context)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7e75f5347310>
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
____________ test_b1_8_resume_reuses_documented_authorization_state ____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_8_resume_reuses_docume0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7e75f39d66d0>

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

self = <agent.agent_core.AgentCore object at 0x7e75f35f9c70>
mission_id = '5374c37c7389433ba58886be4f1ed372'

    def resume_mission(self, mission_id: str, *, owner_session_token: str, max_slices: int | None = None) -> Mission:
        mission = self.store.load(mission_id)
        if mission is None:
            raise KeyError("unknown_mission")
        try:
>           evidence = authenticate_owner(owner_session_token, mission.request_id)
                       ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E           TypeError: test_b1_8_resume_reuses_documented_authorization_state.<locals>.<lambda>() missing 1 required positional argument: 'request_id'

agent/agent_core.py:385: TypeError
________________ test_b1_owner_budget_intersection_is_enforced _________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_owner_budget_intersect0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7e75f3f75e10>

    def test_b1_owner_budget_intersection_is_enforced(tmp_path, monkeypatch):
        """INV-SCOPE-2 enforced: the Owner declares owner_allowed_tools=["status"]
        while the model plans status+search. Only the intersection enters the
        authorization snapshot; the model plan can never widen the scope."""
        plan = _plan(("status", "search"))
        core = AgentCore(router=object(), store=MissionStore(Path(tmp_path) / "missions-core.sqlite3"))
        context = _owner_context(tmp_path, monkeypatch)
        core._auth = lambda instruction, owner_token, request_id, owner_session_id, owner_challenge: (context, "policy-context")
        core._plan = lambda objective, observation=None, **kwargs: plan
>       mission = core.run_owner_mission(
            "check the workspace",
            owner_session_token="stubbed-auth",
            run=False,
            scope_context={"owner_allowed_tools": ["status"], "forbidden_actions": []},
        )

tests/test_r1_closure_characterization.py:134: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7e75f2e2a330>
instruction = 'check the workspace'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: test_b1_owner_budget_intersection_is_enforced.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
___________ test_b1_resume_cannot_mint_authorization_from_model_plan ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_resume_cannot_mint_aut0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7e75f3f6ac10>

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

self = <agent.agent_core.AgentCore object at 0x7e75f2e2bec0>
mission_id = 'a3d0463f65e843ae8c8d8df94f71c1d6'

    def resume_mission(self, mission_id: str, *, owner_session_token: str, max_slices: int | None = None) -> Mission:
        mission = self.store.load(mission_id)
        if mission is None:
            raise KeyError("unknown_mission")
        try:
>           evidence = authenticate_owner(owner_session_token, mission.request_id)
                       ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E           TypeError: test_b1_resume_cannot_mint_authorization_from_model_plan.<locals>.<lambda>() missing 1 required positional argument: 'request_id'

agent/agent_core.py:385: TypeError
________ test_d_agentcore_snapshot_factory_mirrors_client_scope_context ________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_agentcore_snapshot_fact0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7e75f352e4a0>

    def test_d_agentcore_snapshot_factory_mirrors_client_scope_context(tmp_path, monkeypatch):
        """CURRENT BEHAVIOR: ``AgentCore.run_owner_mission`` builds the mission
        authorization snapshot directly from the client ``scope_context``:
        workspace root, target identity, scope tuple, network and credential
        boundaries all mirror the client payload, and the client
        ``completion_criteria`` are installed unchanged.  (The tool allowlist
        itself comes from the model-planned steps - the Finding B overlap.)
    
        Invariant that the fix must enforce: the capability budget must
        originate from Owner Policy; client input may narrow it at most.
        """
        plan = _plan()
        core = AgentCore(router=object(), store=MissionStore(Path(tmp_path) / "missions-core.sqlite3"))
        context = _owner_context(tmp_path, monkeypatch)
        core._auth = lambda instruction, owner_token, request_id, owner_session_id, owner_challenge: (context, "policy-context")
        core._plan = lambda objective, observation=None, **kwargs: plan
    
        client_scope = {
            "workspace_root": "/client/chosen/root",
            "target_id": "client-target",
            "scope": ["workspace"],
            "allowed_networks": ["client.example"],
            "allowed_credentials": [],
        }
        client_criteria = [{"criterion_id": "client-criterion", "required": True}]
    
>       mission = core.run_owner_mission(
            "check the workspace",
            owner_session_token="stubbed-auth",
            scope_context=client_scope,
            completion_criteria=client_criteria,
            run=False,
        )

tests/test_security_characterization.py:447: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7e75f2e29eb0>
instruction = 'check the workspace'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: test_d_agentcore_snapshot_factory_mirrors_client_scope_context.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
_____________ test_parallel_tool_exception_requires_reconciliation _____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_parallel_tool_exception_r0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7e75f35b1320>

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
FAILED tests/test_b3_intent_ladder_characterization.py::test_b3_h2_owner_mission_records_no_typed_execution_plan - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_b3_intent_ladder_characterization.py::test_b3_h4_model_steps_outside_owner_budget_still_reach_the_plan - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_8_resume_reuses_documented_authorization_state - TypeError: test_b1_8_resume_reuses_documented_authorization_state.<locals>.<lambda>() missing 1 required positional argument: 'request_id'
FAILED tests/test_r1_closure_characterization.py::test_b1_owner_budget_intersection_is_enforced - TypeError: test_b1_owner_budget_intersection_is_enforced.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_r1_closure_characterization.py::test_b1_resume_cannot_mint_authorization_from_model_plan - TypeError: test_b1_resume_cannot_mint_authorization_from_model_plan.<locals>.<lambda>() missing 1 required positional argument: 'request_id'
FAILED tests/test_security_characterization.py::test_d_agentcore_snapshot_factory_mirrors_client_scope_context - TypeError: test_d_agentcore_snapshot_factory_mirrors_client_scope_context.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_tool_continuity.py::test_parallel_tool_exception_requires_reconciliation - AssertionError: assert 1 == 2
 +  where 1 = len(['status'])
7 failed, 1695 passed, 1 skipped in 33.85s
