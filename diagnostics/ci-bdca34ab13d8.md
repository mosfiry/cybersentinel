# CI run bdca34ab13d8
result: FAILURE

## pytest failed
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
___________ test_b1_6_forbidden_action_blocks_budget_authorized_tool ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_6_forbidden_action_blo0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d7114974830>

    def test_b1_6_forbidden_action_blocks_budget_authorized_tool(tmp_path, monkeypatch):
>       core, mission = _core(tmp_path, monkeypatch, ("watch",), scope_context={"owner_allowed_tools": ["watch"], "forbidden_actions": ["watch"]})
                        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_budget_authorization.py:134: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_owner_budget_authorization.py:47: in _core
    mission = core.run_owner_mission("objective", owner_session_token="stubbed-auth", run=False, scope_context=scope_context)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7d7113cafb60>
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
_________ test_b1_7_renamed_or_malformed_model_tools_never_enter_scope _________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_7_renamed_or_malformed0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d7114e1aa50>

    def test_b1_7_renamed_or_malformed_model_tools_never_enter_scope(tmp_path, monkeypatch):
>       core, mission = _core(tmp_path, monkeypatch, ("Status", "status", "status"), scope_context={"owner_allowed_tools": ["status"]})
                        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_budget_authorization.py:170: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_owner_budget_authorization.py:47: in _core
    mission = core.run_owner_mission("objective", owner_session_token="stubbed-auth", run=False, scope_context=scope_context)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7d711466dc70>
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
____________ test_b1_8_resume_reuses_documented_authorization_state ____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_8_resume_reuses_docume0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d7114c45e80>

    def test_b1_8_resume_reuses_documented_authorization_state(tmp_path, monkeypatch):
        import agent.agent_core as agent_core_module
    
>       core, mission = _core(tmp_path, monkeypatch, ("status",), scope_context={"owner_allowed_tools": ["status"]}, request_id="req-b1-8")
                        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_budget_authorization.py:182: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_owner_budget_authorization.py:47: in _core
    mission = core.run_owner_mission("objective", owner_session_token="stubbed-auth", run=False, scope_context=scope_context)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7d711466e2a0>
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
___________________ test_b1_9_cross_mission_replay_rejected ____________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_9_cross_mission_replay0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d7114c47000>

    def test_b1_9_cross_mission_replay_rejected(tmp_path, monkeypatch):
>       core_a, mission_a = _core(tmp_path, monkeypatch, ("status",), scope_context={"owner_allowed_tools": ["status"]}, request_id="req-a")
                            ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_budget_authorization.py:207: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_owner_budget_authorization.py:47: in _core
    mission = core.run_owner_mission("objective", owner_session_token="stubbed-auth", run=False, scope_context=scope_context)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7d711466e4e0>
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
_____________ test_b1_10_post_authorization_mutation_fails_closed ______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_10_post_authorization_0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d7114c46c80>

    def test_b1_10_post_authorization_mutation_fails_closed(tmp_path, monkeypatch):
>       core, mission = _core(tmp_path, monkeypatch, ("status",), scope_context={"owner_allowed_tools": ["status"]})
                        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_budget_authorization.py:226: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_owner_budget_authorization.py:47: in _core
    mission = core.run_owner_mission("objective", owner_session_token="stubbed-auth", run=False, scope_context=scope_context)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7d7113cafb60>
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
___________ test_empty_effective_scope_denies_at_snapshot_and_proof ____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_empty_effective_scope_den0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d7114c46660>

    def test_empty_effective_scope_denies_at_snapshot_and_proof(tmp_path, monkeypatch):
        from security.execution_proof import ExecutionAuthorizationProof, ExecutionClass, ExecutionProofError
    
>       core, mission = _core(tmp_path, monkeypatch, ("watch",), scope_context={"owner_allowed_tools": ["status"]})
                        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_budget_authorization.py:252: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_owner_budget_authorization.py:47: in _core
    mission = core.run_owner_mission("objective", owner_session_token="stubbed-auth", run=False, scope_context=scope_context)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7d7113cafad0>
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
________________ test_b1_owner_budget_intersection_is_enforced _________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_owner_budget_intersect0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d7114c44a60>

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

self = <agent.agent_core.AgentCore object at 0x7d7113cafec0>
instruction = 'check the workspace'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: test_b1_owner_budget_intersection_is_enforced.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
___________ test_b1_resume_cannot_mint_authorization_from_model_plan ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_resume_cannot_mint_aut0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d711451a580>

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

self = <agent.agent_core.AgentCore object at 0x7d711466ee70>
mission_id = 'eabe01ef9570402398fae9329b78014c'

    def resume_mission(self, mission_id: str, *, owner_session_token: str, max_slices: int | None = None) -> Mission:
        mission = self.store.load(mission_id)
        if mission is None:
            raise KeyError("unknown_mission")
        try:
>           evidence = authenticate_owner(owner_session_token, mission.request_id)
                       ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E           TypeError: test_b1_resume_cannot_mint_authorization_from_model_plan.<locals>.<lambda>() missing 1 required positional argument: 'request_id'

agent/agent_core.py:385: TypeError
___________ test_r1c10_model_plan_defines_entire_tool_budget_hazard ____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_r1c10_model_plan_defines_0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d711451a2e0>

    def test_r1c10_model_plan_defines_entire_tool_budget_hazard(tmp_path, monkeypatch):
        """CURRENT HAZARD: AgentCore.run_owner_mission derives the mission
        authorization snapshot's allowed_tools / allowed_actions ENTIRELY from
        the model-planned steps. There is no Owner Policy capability budget and
        no intersection: whatever the model plans becomes the authorized budget.
    
        Invariant the R1 fix must enforce (INV-SCOPE-2 / Phase B):
        MODEL_PLAN_TOOLS subset-of OWNER_AUTHORIZED_TOOL_BUDGET, with
        effective_tools = owner_budget INTERSECTION model_requested_tools,
        never union and never derivation.
        """
        plan = _plan(("status", "search"))
        core = AgentCore(router=object(), store=MissionStore(Path(tmp_path) / "missions-core.sqlite3"))
        context = _owner_context(tmp_path, monkeypatch)
        core._auth = lambda instruction, owner_token, request_id, owner_session_id, owner_challenge: (context, "policy-context")
        core._plan = lambda objective, observation=None, **kwargs: plan
    
>       mission = core.run_owner_mission(
            "check the workspace",
            owner_session_token="stubbed-auth",
            run=False,
        )

tests/test_r1_intent_characterization.py:624: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7d711466f380>
instruction = 'check the workspace'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: test_r1c10_model_plan_defines_entire_tool_budget_hazard.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
________ test_d_agentcore_snapshot_factory_mirrors_client_scope_context ________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_agentcore_snapshot_fact0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d711470e7b0>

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

self = <agent.agent_core.AgentCore object at 0x7d711466f2f0>
instruction = 'check the workspace'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: test_d_agentcore_snapshot_factory_mirrors_client_scope_context.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
_____________ test_parallel_tool_exception_requires_reconciliation _____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_parallel_tool_exception_r0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d7113f2c6e0>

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
FAILED tests/test_agent_core_integration.py::test_agent_028_model_tool_proposal_cannot_authorize - UnboundLocalError: cannot access local variable 'mission' where it is not associated with a value
FAILED tests/test_b3_intent_ladder_characterization.py::test_b3_h2_owner_mission_records_no_typed_execution_plan - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_b3_intent_ladder_characterization.py::test_b3_h4_model_steps_outside_owner_budget_still_reach_the_plan - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_effective_tools_are_owner_budget_intersection_model_request - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_owner_budget_defaults_to_owner_policy_grant - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_1_unknown_model_tool_never_enters_scope - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested0-granted0-expected0] - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested1-granted1-expected1] - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested2-granted2-expected2] - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested3-granted3-expected3] - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested4-granted4-expected4] - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_no_runtime_authority_minting_from_model_request - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_6_forbidden_action_blocks_budget_authorized_tool - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_7_renamed_or_malformed_model_tools_never_enter_scope - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_8_resume_reuses_documented_authorization_state - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_9_cross_mission_replay_rejected - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_10_post_authorization_mutation_fails_closed - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_empty_effective_scope_denies_at_snapshot_and_proof - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_r1_closure_characterization.py::test_b1_owner_budget_intersection_is_enforced - TypeError: test_b1_owner_budget_intersection_is_enforced.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_r1_closure_characterization.py::test_b1_resume_cannot_mint_authorization_from_model_plan - TypeError: test_b1_resume_cannot_mint_authorization_from_model_plan.<locals>.<lambda>() missing 1 required positional argument: 'request_id'
FAILED tests/test_r1_intent_characterization.py::test_r1c10_model_plan_defines_entire_tool_budget_hazard - TypeError: test_r1c10_model_plan_defines_entire_tool_budget_hazard.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_security_characterization.py::test_d_agentcore_snapshot_factory_mirrors_client_scope_context - TypeError: test_d_agentcore_snapshot_factory_mirrors_client_scope_context.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_tool_continuity.py::test_parallel_tool_exception_requires_reconciliation - AssertionError: assert 1 == 2
 +  where 1 = len(['status'])
23 failed, 1679 passed, 1 skipped in 31.91s

## compileall output (last 100 lines)

## pytest output (last 400 lines)
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
___________ test_b1_6_forbidden_action_blocks_budget_authorized_tool ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_6_forbidden_action_blo0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d7114974830>

    def test_b1_6_forbidden_action_blocks_budget_authorized_tool(tmp_path, monkeypatch):
>       core, mission = _core(tmp_path, monkeypatch, ("watch",), scope_context={"owner_allowed_tools": ["watch"], "forbidden_actions": ["watch"]})
                        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_budget_authorization.py:134: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_owner_budget_authorization.py:47: in _core
    mission = core.run_owner_mission("objective", owner_session_token="stubbed-auth", run=False, scope_context=scope_context)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7d7113cafb60>
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
_________ test_b1_7_renamed_or_malformed_model_tools_never_enter_scope _________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_7_renamed_or_malformed0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d7114e1aa50>

    def test_b1_7_renamed_or_malformed_model_tools_never_enter_scope(tmp_path, monkeypatch):
>       core, mission = _core(tmp_path, monkeypatch, ("Status", "status", "status"), scope_context={"owner_allowed_tools": ["status"]})
                        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_budget_authorization.py:170: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_owner_budget_authorization.py:47: in _core
    mission = core.run_owner_mission("objective", owner_session_token="stubbed-auth", run=False, scope_context=scope_context)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7d711466dc70>
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
____________ test_b1_8_resume_reuses_documented_authorization_state ____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_8_resume_reuses_docume0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d7114c45e80>

    def test_b1_8_resume_reuses_documented_authorization_state(tmp_path, monkeypatch):
        import agent.agent_core as agent_core_module
    
>       core, mission = _core(tmp_path, monkeypatch, ("status",), scope_context={"owner_allowed_tools": ["status"]}, request_id="req-b1-8")
                        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_budget_authorization.py:182: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_owner_budget_authorization.py:47: in _core
    mission = core.run_owner_mission("objective", owner_session_token="stubbed-auth", run=False, scope_context=scope_context)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7d711466e2a0>
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
___________________ test_b1_9_cross_mission_replay_rejected ____________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_9_cross_mission_replay0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d7114c47000>

    def test_b1_9_cross_mission_replay_rejected(tmp_path, monkeypatch):
>       core_a, mission_a = _core(tmp_path, monkeypatch, ("status",), scope_context={"owner_allowed_tools": ["status"]}, request_id="req-a")
                            ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_budget_authorization.py:207: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_owner_budget_authorization.py:47: in _core
    mission = core.run_owner_mission("objective", owner_session_token="stubbed-auth", run=False, scope_context=scope_context)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7d711466e4e0>
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
_____________ test_b1_10_post_authorization_mutation_fails_closed ______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_10_post_authorization_0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d7114c46c80>

    def test_b1_10_post_authorization_mutation_fails_closed(tmp_path, monkeypatch):
>       core, mission = _core(tmp_path, monkeypatch, ("status",), scope_context={"owner_allowed_tools": ["status"]})
                        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_budget_authorization.py:226: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_owner_budget_authorization.py:47: in _core
    mission = core.run_owner_mission("objective", owner_session_token="stubbed-auth", run=False, scope_context=scope_context)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7d7113cafb60>
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
___________ test_empty_effective_scope_denies_at_snapshot_and_proof ____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_empty_effective_scope_den0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d7114c46660>

    def test_empty_effective_scope_denies_at_snapshot_and_proof(tmp_path, monkeypatch):
        from security.execution_proof import ExecutionAuthorizationProof, ExecutionClass, ExecutionProofError
    
>       core, mission = _core(tmp_path, monkeypatch, ("watch",), scope_context={"owner_allowed_tools": ["status"]})
                        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_budget_authorization.py:252: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_owner_budget_authorization.py:47: in _core
    mission = core.run_owner_mission("objective", owner_session_token="stubbed-auth", run=False, scope_context=scope_context)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7d7113cafad0>
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
________________ test_b1_owner_budget_intersection_is_enforced _________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_owner_budget_intersect0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d7114c44a60>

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

self = <agent.agent_core.AgentCore object at 0x7d7113cafec0>
instruction = 'check the workspace'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: test_b1_owner_budget_intersection_is_enforced.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
___________ test_b1_resume_cannot_mint_authorization_from_model_plan ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_resume_cannot_mint_aut0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d711451a580>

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

self = <agent.agent_core.AgentCore object at 0x7d711466ee70>
mission_id = 'eabe01ef9570402398fae9329b78014c'

    def resume_mission(self, mission_id: str, *, owner_session_token: str, max_slices: int | None = None) -> Mission:
        mission = self.store.load(mission_id)
        if mission is None:
            raise KeyError("unknown_mission")
        try:
>           evidence = authenticate_owner(owner_session_token, mission.request_id)
                       ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E           TypeError: test_b1_resume_cannot_mint_authorization_from_model_plan.<locals>.<lambda>() missing 1 required positional argument: 'request_id'

agent/agent_core.py:385: TypeError
___________ test_r1c10_model_plan_defines_entire_tool_budget_hazard ____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_r1c10_model_plan_defines_0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d711451a2e0>

    def test_r1c10_model_plan_defines_entire_tool_budget_hazard(tmp_path, monkeypatch):
        """CURRENT HAZARD: AgentCore.run_owner_mission derives the mission
        authorization snapshot's allowed_tools / allowed_actions ENTIRELY from
        the model-planned steps. There is no Owner Policy capability budget and
        no intersection: whatever the model plans becomes the authorized budget.
    
        Invariant the R1 fix must enforce (INV-SCOPE-2 / Phase B):
        MODEL_PLAN_TOOLS subset-of OWNER_AUTHORIZED_TOOL_BUDGET, with
        effective_tools = owner_budget INTERSECTION model_requested_tools,
        never union and never derivation.
        """
        plan = _plan(("status", "search"))
        core = AgentCore(router=object(), store=MissionStore(Path(tmp_path) / "missions-core.sqlite3"))
        context = _owner_context(tmp_path, monkeypatch)
        core._auth = lambda instruction, owner_token, request_id, owner_session_id, owner_challenge: (context, "policy-context")
        core._plan = lambda objective, observation=None, **kwargs: plan
    
>       mission = core.run_owner_mission(
            "check the workspace",
            owner_session_token="stubbed-auth",
            run=False,
        )

tests/test_r1_intent_characterization.py:624: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7d711466f380>
instruction = 'check the workspace'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: test_r1c10_model_plan_defines_entire_tool_budget_hazard.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
________ test_d_agentcore_snapshot_factory_mirrors_client_scope_context ________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_agentcore_snapshot_fact0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d711470e7b0>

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

self = <agent.agent_core.AgentCore object at 0x7d711466f2f0>
instruction = 'check the workspace'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, completion_criteria: list[dict[str, Any]] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
>       authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
                                                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: test_d_agentcore_snapshot_factory_mirrors_client_scope_context.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'

agent/agent_core.py:246: TypeError
_____________ test_parallel_tool_exception_requires_reconciliation _____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_parallel_tool_exception_r0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d7113f2c6e0>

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
FAILED tests/test_agent_core_integration.py::test_agent_028_model_tool_proposal_cannot_authorize - UnboundLocalError: cannot access local variable 'mission' where it is not associated with a value
FAILED tests/test_b3_intent_ladder_characterization.py::test_b3_h2_owner_mission_records_no_typed_execution_plan - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_b3_intent_ladder_characterization.py::test_b3_h4_model_steps_outside_owner_budget_still_reach_the_plan - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_effective_tools_are_owner_budget_intersection_model_request - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_owner_budget_defaults_to_owner_policy_grant - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_1_unknown_model_tool_never_enters_scope - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested0-granted0-expected0] - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested1-granted1-expected1] - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested2-granted2-expected2] - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested3-granted3-expected3] - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested4-granted4-expected4] - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_no_runtime_authority_minting_from_model_request - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_6_forbidden_action_blocks_budget_authorized_tool - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_7_renamed_or_malformed_model_tools_never_enter_scope - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_8_resume_reuses_documented_authorization_state - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_9_cross_mission_replay_rejected - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_b1_10_post_authorization_mutation_fails_closed - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_owner_budget_authorization.py::test_empty_effective_scope_denies_at_snapshot_and_proof - TypeError: _core.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_r1_closure_characterization.py::test_b1_owner_budget_intersection_is_enforced - TypeError: test_b1_owner_budget_intersection_is_enforced.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_r1_closure_characterization.py::test_b1_resume_cannot_mint_authorization_from_model_plan - TypeError: test_b1_resume_cannot_mint_authorization_from_model_plan.<locals>.<lambda>() missing 1 required positional argument: 'request_id'
FAILED tests/test_r1_intent_characterization.py::test_r1c10_model_plan_defines_entire_tool_budget_hazard - TypeError: test_r1c10_model_plan_defines_entire_tool_budget_hazard.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_security_characterization.py::test_d_agentcore_snapshot_factory_mirrors_client_scope_context - TypeError: test_d_agentcore_snapshot_factory_mirrors_client_scope_context.<locals>.<lambda>() missing 2 required positional arguments: 'owner_session_id' and 'owner_challenge'
FAILED tests/test_tool_continuity.py::test_parallel_tool_exception_requires_reconciliation - AssertionError: assert 1 == 2
 +  where 1 = len(['status'])
23 failed, 1679 passed, 1 skipped in 31.91s
