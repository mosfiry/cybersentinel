# CI run 60a5d72bd4ab
result: FAILURE

## pytest failed

    def _core(tmp_path, monkeypatch, actions, scope_context=None, request_id="req-b1"):
        plan = _plan(actions)
        core = AgentCore(router=object(), store=MissionStore(Path(tmp_path) / "missions.sqlite3"))
        context = _owner_context(tmp_path, monkeypatch, request_id=request_id)
        core._auth = lambda instruction, owner_token, request_id, owner_session_id, owner_challenge: (context, "policy-context")
        core._plan = lambda objective, observation=None, **kwargs: plan
>       mission = core.run_owner_mission("objective", owner_token="stubbed-auth", run=False, scope_context=scope_context)
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'

tests/test_owner_budget_authorization.py:47: TypeError
________________ test_b1_owner_budget_intersection_is_enforced _________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_owner_budget_intersect0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x771b1f61a2e0>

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
            owner_token="stubbed-auth",
            run=False,
            scope_context={"owner_allowed_tools": ["status"], "forbidden_actions": []},
        )
E       TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'

tests/test_r1_closure_characterization.py:134: TypeError
___________ test_b1_resume_cannot_mint_authorization_from_model_plan ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_resume_cannot_mint_aut0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x771b1fc5ef90>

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
>           core.resume_mission(mission.mission_id, owner_token="stubbed-auth", max_slices=0)
E           TypeError: AgentCore.resume_mission() got an unexpected keyword argument 'owner_token'

tests/test_r1_closure_characterization.py:164: TypeError
___________ test_r1c10_model_plan_defines_entire_tool_budget_hazard ____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_r1c10_model_plan_defines_0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x771b2003cc20>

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
            owner_token="stubbed-auth",
            run=False,
        )
E       TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'

tests/test_r1_intent_characterization.py:624: TypeError
__________ test_d_client_scope_and_criteria_become_mission_authority ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_client_scope_and_criter0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x771b2003e5f0>

    def test_d_client_scope_and_criteria_become_mission_authority(tmp_path, monkeypatch):
        """CURRENT BEHAVIOR: the runtime seam fed by api/chat.py ->
        AgentCore.run_owner_mission (``create_from_owner_instruction``)
        persists client-supplied ``scope_snapshot`` and ``completion_criteria``
        verbatim, and client completion criteria act as the completion
        authority: a tool observation satisfying the client criterion
        completes the mission with no owner-policy linkage to the criteria.
    
        Invariant that the fix must enforce: completion criteria and scope
        boundaries must originate from Owner Policy / Owner Policy Snapshot or
        be rejected; API-client payloads carry no authority.
        """
    
        def executor(mission, step, action_id):
            return {
                "success": True,
                "source": step.action,
                "criterion_id": "client-criterion",
                "target": "client-target",
            }
    
        runtime = _runtime(tmp_path, executor, factory=_client_scope_factory)
        client_scope = {"target_id": "client-target", "allowed_targets": ["client-target"]}
        client_criteria = [{"criterion_id": "client-criterion", "required": True}]
>       mission = _client_mission(tmp_path, monkeypatch, runtime, client_scope, client_criteria)
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_security_characterization.py:381: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_security_characterization.py:347: in _client_mission
    context = _owner_context(tmp_path, monkeypatch)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_security_characterization.py:310: in _owner_context
    evidence = owner_policy._issue_evidence("owner_token", request_id, "proof")
               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
security/owner_policy.py:249: in _issue_evidence
    provisional = OwnerAuthenticationEvidence(method, authenticated_at, expires_at, proof_fingerprint, str(request_id), session_id, nonce, "pending")
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<string>:11: in __init__
    ???
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = OwnerAuthenticationEvidence(method='owner_token', authenticated_at='2026-12-02T00:44:50.559571+00:00', expires_at='202...c0a1e3383defe73c7', request_id='req-d', session_id=None, nonce='6e8Xkb9BfL2Jhvx5DB4JsqSe77XJLueN', signature='pending')

    def __post_init__(self) -> None:
        if self.method not in {item.value for item in OwnerInstructionSource}:
>           raise ValueError("unsupported Owner authentication method")
E           ValueError: unsupported Owner authentication method

security/owner_policy.py:78: ValueError
_____________ test_d_client_allowed_targets_govern_scope_boundary ______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_client_allowed_targets_0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x771b1f7599b0>

    def test_d_client_allowed_targets_govern_scope_boundary(tmp_path, monkeypatch):
        """CURRENT BEHAVIOR: the client-supplied ``allowed_targets`` list is the
        enforced scope boundary at observation time: an observation targeting
        anything outside the client list blocks the mission.
    
        Invariant that the fix must enforce: scope boundaries must derive
        from Owner authority, not from the API payload.
        """
    
        def executor(mission, step, action_id):
            return {
                "success": True,
                "source": step.action,
                "criterion_id": "client-criterion",
                "target": "outside-target",
            }
    
        runtime = _runtime(tmp_path, executor, factory=_client_scope_factory)
        client_scope = {"target_id": "client-target", "allowed_targets": ["client-target"]}
>       mission = _client_mission(tmp_path, monkeypatch, runtime, client_scope, [{"criterion_id": "client-criterion"}])
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_security_characterization.py:414: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_security_characterization.py:347: in _client_mission
    context = _owner_context(tmp_path, monkeypatch)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_security_characterization.py:310: in _owner_context
    evidence = owner_policy._issue_evidence("owner_token", request_id, "proof")
               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
security/owner_policy.py:249: in _issue_evidence
    provisional = OwnerAuthenticationEvidence(method, authenticated_at, expires_at, proof_fingerprint, str(request_id), session_id, nonce, "pending")
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<string>:11: in __init__
    ???
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = OwnerAuthenticationEvidence(method='owner_token', authenticated_at='2026-12-02T00:44:50.581697+00:00', expires_at='202...c0a1e3383defe73c7', request_id='req-d', session_id=None, nonce='BGc-Awn0sSgG_cw4-KfnIYL8K2y1fcEf', signature='pending')

    def __post_init__(self) -> None:
        if self.method not in {item.value for item in OwnerInstructionSource}:
>           raise ValueError("unsupported Owner authentication method")
E           ValueError: unsupported Owner authentication method

security/owner_policy.py:78: ValueError
________ test_d_agentcore_snapshot_factory_mirrors_client_scope_context ________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_agentcore_snapshot_fact0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x771b1f75ad60>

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
>       context = _owner_context(tmp_path, monkeypatch)
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_security_characterization.py:434: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_security_characterization.py:310: in _owner_context
    evidence = owner_policy._issue_evidence("owner_token", request_id, "proof")
               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
security/owner_policy.py:249: in _issue_evidence
    provisional = OwnerAuthenticationEvidence(method, authenticated_at, expires_at, proof_fingerprint, str(request_id), session_id, nonce, "pending")
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<string>:11: in __init__
    ???
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = OwnerAuthenticationEvidence(method='owner_token', authenticated_at='2026-12-02T00:44:50.637716+00:00', expires_at='202...c0a1e3383defe73c7', request_id='req-d', session_id=None, nonce='gxko3iwtm1SAqS5arn_vR2qvrF6tu94o', signature='pending')

    def __post_init__(self) -> None:
        if self.method not in {item.value for item in OwnerInstructionSource}:
>           raise ValueError("unsupported Owner authentication method")
E           ValueError: unsupported Owner authentication method

security/owner_policy.py:78: ValueError
_____________ test_parallel_tool_exception_requires_reconciliation _____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_parallel_tool_exception_r0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x771b1f75b310>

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
_________________ test_registry_has_schema_and_per_tool_policy _________________

    def test_registry_has_schema_and_per_tool_policy():
        assert REGISTRY["search"].risk_class == "read"
        assert REGISTRY["watch"].risk_class == "state-write"
        # Search now returns structured results from SearchService. Governed
        # execution is fail-closed: the read is authorized and carried through
        # the canonical owner-direct proof boundary.
        import security.owner_policy as owner_policy
        from security.authorization import authorize_tool
        from security.authorization_context import AuthorizationContext
        from security.execution_boundary import OwnerDirectBoundary
    
>       evidence = owner_policy._issue_evidence("owner_token", "v44-search", "test")
                   ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_v44_architecture.py:52: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
security/owner_policy.py:249: in _issue_evidence
    provisional = OwnerAuthenticationEvidence(method, authenticated_at, expires_at, proof_fingerprint, str(request_id), session_id, nonce, "pending")
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<string>:11: in __init__
    ???
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = OwnerAuthenticationEvidence(method='owner_token', authenticated_at='2026-12-02T00:44:58.140945+00:00', expires_at='202...6c15b0f00a08', request_id='v44-search', session_id=None, nonce='D3UW6_8Z6rOT7fTjhfk8v8dfBncSiirW', signature='pending')

    def __post_init__(self) -> None:
        if self.method not in {item.value for item in OwnerInstructionSource}:
>           raise ValueError("unsupported Owner authentication method")
E           ValueError: unsupported Owner authentication method

security/owner_policy.py:78: ValueError
________________________ test_tool_timeout_is_explicit _________________________

monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x771b1f99a9e0>

    def test_tool_timeout_is_explicit(monkeypatch):
        def slow(_):
            import time
            time.sleep(0.05)
            return {"ok": True}
        monkeypatch.setitem(registry.REGISTRY, "slow_test", ToolSpec("slow_test", "test", "read", True, None, slow))
        # KNOWN_TOOLS is captured from REGISTRY at import time, so a test tool
        # registered afterwards must also be added to the authorization allowlist
        # the same way production tools are declared before import.
        monkeypatch.setattr("security.authorization.KNOWN_TOOLS", registry.KNOWN_TOOLS | {"slow_test"})
        import security.owner_policy as owner_policy
        from security.authorization import authorize_tool
        from security.authorization_context import AuthorizationContext
        from security.execution_boundary import OwnerDirectBoundary
    
>       evidence = owner_policy._issue_evidence("owner_token", "v46-timeout", "test")
                   ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_v46_lifecycle.py:70: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
security/owner_policy.py:249: in _issue_evidence
    provisional = OwnerAuthenticationEvidence(method, authenticated_at, expires_at, proof_fingerprint, str(request_id), session_id, nonce, "pending")
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<string>:11: in __init__
    ???
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = OwnerAuthenticationEvidence(method='owner_token', authenticated_at='2026-12-02T00:45:00.298824+00:00', expires_at='202...c15b0f00a08', request_id='v46-timeout', session_id=None, nonce='96X9WQhFProGEB2APXzhEKrkJ93TmS1-', signature='pending')

    def __post_init__(self) -> None:
        if self.method not in {item.value for item in OwnerInstructionSource}:
>           raise ValueError("unsupported Owner authentication method")
E           ValueError: unsupported Owner authentication method

security/owner_policy.py:78: ValueError
=========================== short test summary info ============================
FAILED tests/test_agent_core_integration.py::test_agent_028_model_tool_proposal_cannot_authorize - UnboundLocalError: cannot access local variable 'mission' where it is not associated with a value
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_owner_direct_captured_proof_cannot_execute_without_decision - ValueError: unsupported Owner authentication method
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_owner_direct_execution_with_typed_decision_still_executes - ValueError: unsupported Owner authentication method
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_owner_direct_decision_from_another_request_is_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_owner_direct_replay_within_ttl_is_documented_single_run_semantics - ValueError: unsupported Owner authentication method
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_owner_direct_serialized_proof_rebinds_exactly - ValueError: unsupported Owner authentication method
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_owner_direct_class_cannot_be_smuggled_via_explicit_class_kwarg - ValueError: unsupported Owner authentication method
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_authorization_context_fixture_rejects_untyped_sensitive_requests - ValueError: unsupported Owner authentication method
FAILED tests/test_b3_intent_ladder_characterization.py::test_b3_h2_owner_mission_records_no_typed_execution_plan - ValueError: unsupported Owner authentication method
FAILED tests/test_b3_intent_ladder_characterization.py::test_b3_h4_model_steps_outside_owner_budget_still_reach_the_plan - ValueError: unsupported Owner authentication method
FAILED tests/test_execution_proof_boundary.py::test_owner_direct_proof_requires_typed_decision_and_request_identity - ValueError: unsupported Owner authentication method
FAILED tests/test_execution_proof_boundary.py::test_owner_direct_execution_through_registry_boundary - ValueError: unsupported Owner authentication method
FAILED tests/test_execution_proof_boundary.py::test_owner_direct_registry_call_without_proof_is_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_execution_proof_boundary.py::test_execution_class_mismatch_owner_direct_proof_in_mission_bound_call - ValueError: unsupported Owner authentication method
FAILED tests/test_execution_proof_boundary.py::test_registry_binds_proof_to_the_supplied_authorization_decision - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_effective_tools_are_owner_budget_intersection_model_request - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_owner_budget_defaults_to_owner_policy_grant - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_1_unknown_model_tool_never_enters_scope - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested0-granted0-expected0] - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested1-granted1-expected1] - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested2-granted2-expected2] - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested3-granted3-expected3] - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested4-granted4-expected4] - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_no_runtime_authority_minting_from_model_request - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_6_forbidden_action_blocks_budget_authorized_tool - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_7_renamed_or_malformed_model_tools_never_enter_scope - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_8_resume_reuses_documented_authorization_state - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_9_cross_mission_replay_rejected - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_10_post_authorization_mutation_fails_closed - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_empty_effective_scope_denies_at_snapshot_and_proof - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_r1_closure_characterization.py::test_b1_owner_budget_intersection_is_enforced - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_r1_closure_characterization.py::test_b1_resume_cannot_mint_authorization_from_model_plan - TypeError: AgentCore.resume_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_r1_intent_characterization.py::test_r1c10_model_plan_defines_entire_tool_budget_hazard - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_security_characterization.py::test_d_client_scope_and_criteria_become_mission_authority - ValueError: unsupported Owner authentication method
FAILED tests/test_security_characterization.py::test_d_client_allowed_targets_govern_scope_boundary - ValueError: unsupported Owner authentication method
FAILED tests/test_security_characterization.py::test_d_agentcore_snapshot_factory_mirrors_client_scope_context - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_continuity.py::test_parallel_tool_exception_requires_reconciliation - AssertionError: assert 1 == 2
 +  where 1 = len(['status'])
FAILED tests/test_v44_architecture.py::test_registry_has_schema_and_per_tool_policy - ValueError: unsupported Owner authentication method
FAILED tests/test_v46_lifecycle.py::test_tool_timeout_is_explicit - ValueError: unsupported Owner authentication method
ERROR tests/test_b3_c5_final_hardening.py::test_agent_core_slice_executor_passes_live_execution_run_id_to_registry - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_b3_c5_owner_direct_binding.py::test_owner_direct_mission_binds_canonical_execution_plan_at_creation - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_b3_c5_owner_direct_binding.py::test_owner_direct_stored_plan_fingerprint_tamper_is_detected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_b3_c5_owner_direct_binding.py::test_owner_direct_stored_plan_tamper_cannot_widen_authority - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_b3_c5_owner_direct_binding.py::test_owner_direct_unknown_tool_plan_stays_unbound_and_fails_closed - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_live_bridge_reachability_scope_authorized - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_live_dry_run_never_executes - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_dns_execution_without_owner_decision_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_out_of_scope_host_is_rejected_before_execution - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_observed_dns_address_never_widens_scope - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_decision_issued_for_another_tool_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
39 failed, 1652 passed, 1 skipped, 11 errors in 36.99s

## compileall output (last 100 lines)

## pytest output (last 400 lines)

    def _core(tmp_path, monkeypatch, actions, scope_context=None, request_id="req-b1"):
        plan = _plan(actions)
        core = AgentCore(router=object(), store=MissionStore(Path(tmp_path) / "missions.sqlite3"))
        context = _owner_context(tmp_path, monkeypatch, request_id=request_id)
        core._auth = lambda instruction, owner_token, request_id, owner_session_id, owner_challenge: (context, "policy-context")
        core._plan = lambda objective, observation=None, **kwargs: plan
>       mission = core.run_owner_mission("objective", owner_token="stubbed-auth", run=False, scope_context=scope_context)
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'

tests/test_owner_budget_authorization.py:47: TypeError
________________ test_b1_owner_budget_intersection_is_enforced _________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_owner_budget_intersect0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x771b1f61a2e0>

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
            owner_token="stubbed-auth",
            run=False,
            scope_context={"owner_allowed_tools": ["status"], "forbidden_actions": []},
        )
E       TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'

tests/test_r1_closure_characterization.py:134: TypeError
___________ test_b1_resume_cannot_mint_authorization_from_model_plan ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_resume_cannot_mint_aut0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x771b1fc5ef90>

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
>           core.resume_mission(mission.mission_id, owner_token="stubbed-auth", max_slices=0)
E           TypeError: AgentCore.resume_mission() got an unexpected keyword argument 'owner_token'

tests/test_r1_closure_characterization.py:164: TypeError
___________ test_r1c10_model_plan_defines_entire_tool_budget_hazard ____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_r1c10_model_plan_defines_0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x771b2003cc20>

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
            owner_token="stubbed-auth",
            run=False,
        )
E       TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'

tests/test_r1_intent_characterization.py:624: TypeError
__________ test_d_client_scope_and_criteria_become_mission_authority ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_client_scope_and_criter0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x771b2003e5f0>

    def test_d_client_scope_and_criteria_become_mission_authority(tmp_path, monkeypatch):
        """CURRENT BEHAVIOR: the runtime seam fed by api/chat.py ->
        AgentCore.run_owner_mission (``create_from_owner_instruction``)
        persists client-supplied ``scope_snapshot`` and ``completion_criteria``
        verbatim, and client completion criteria act as the completion
        authority: a tool observation satisfying the client criterion
        completes the mission with no owner-policy linkage to the criteria.
    
        Invariant that the fix must enforce: completion criteria and scope
        boundaries must originate from Owner Policy / Owner Policy Snapshot or
        be rejected; API-client payloads carry no authority.
        """
    
        def executor(mission, step, action_id):
            return {
                "success": True,
                "source": step.action,
                "criterion_id": "client-criterion",
                "target": "client-target",
            }
    
        runtime = _runtime(tmp_path, executor, factory=_client_scope_factory)
        client_scope = {"target_id": "client-target", "allowed_targets": ["client-target"]}
        client_criteria = [{"criterion_id": "client-criterion", "required": True}]
>       mission = _client_mission(tmp_path, monkeypatch, runtime, client_scope, client_criteria)
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_security_characterization.py:381: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_security_characterization.py:347: in _client_mission
    context = _owner_context(tmp_path, monkeypatch)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_security_characterization.py:310: in _owner_context
    evidence = owner_policy._issue_evidence("owner_token", request_id, "proof")
               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
security/owner_policy.py:249: in _issue_evidence
    provisional = OwnerAuthenticationEvidence(method, authenticated_at, expires_at, proof_fingerprint, str(request_id), session_id, nonce, "pending")
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<string>:11: in __init__
    ???
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = OwnerAuthenticationEvidence(method='owner_token', authenticated_at='2026-12-02T00:44:50.559571+00:00', expires_at='202...c0a1e3383defe73c7', request_id='req-d', session_id=None, nonce='6e8Xkb9BfL2Jhvx5DB4JsqSe77XJLueN', signature='pending')

    def __post_init__(self) -> None:
        if self.method not in {item.value for item in OwnerInstructionSource}:
>           raise ValueError("unsupported Owner authentication method")
E           ValueError: unsupported Owner authentication method

security/owner_policy.py:78: ValueError
_____________ test_d_client_allowed_targets_govern_scope_boundary ______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_client_allowed_targets_0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x771b1f7599b0>

    def test_d_client_allowed_targets_govern_scope_boundary(tmp_path, monkeypatch):
        """CURRENT BEHAVIOR: the client-supplied ``allowed_targets`` list is the
        enforced scope boundary at observation time: an observation targeting
        anything outside the client list blocks the mission.
    
        Invariant that the fix must enforce: scope boundaries must derive
        from Owner authority, not from the API payload.
        """
    
        def executor(mission, step, action_id):
            return {
                "success": True,
                "source": step.action,
                "criterion_id": "client-criterion",
                "target": "outside-target",
            }
    
        runtime = _runtime(tmp_path, executor, factory=_client_scope_factory)
        client_scope = {"target_id": "client-target", "allowed_targets": ["client-target"]}
>       mission = _client_mission(tmp_path, monkeypatch, runtime, client_scope, [{"criterion_id": "client-criterion"}])
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_security_characterization.py:414: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_security_characterization.py:347: in _client_mission
    context = _owner_context(tmp_path, monkeypatch)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_security_characterization.py:310: in _owner_context
    evidence = owner_policy._issue_evidence("owner_token", request_id, "proof")
               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
security/owner_policy.py:249: in _issue_evidence
    provisional = OwnerAuthenticationEvidence(method, authenticated_at, expires_at, proof_fingerprint, str(request_id), session_id, nonce, "pending")
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<string>:11: in __init__
    ???
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = OwnerAuthenticationEvidence(method='owner_token', authenticated_at='2026-12-02T00:44:50.581697+00:00', expires_at='202...c0a1e3383defe73c7', request_id='req-d', session_id=None, nonce='BGc-Awn0sSgG_cw4-KfnIYL8K2y1fcEf', signature='pending')

    def __post_init__(self) -> None:
        if self.method not in {item.value for item in OwnerInstructionSource}:
>           raise ValueError("unsupported Owner authentication method")
E           ValueError: unsupported Owner authentication method

security/owner_policy.py:78: ValueError
________ test_d_agentcore_snapshot_factory_mirrors_client_scope_context ________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_agentcore_snapshot_fact0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x771b1f75ad60>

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
>       context = _owner_context(tmp_path, monkeypatch)
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_security_characterization.py:434: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_security_characterization.py:310: in _owner_context
    evidence = owner_policy._issue_evidence("owner_token", request_id, "proof")
               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
security/owner_policy.py:249: in _issue_evidence
    provisional = OwnerAuthenticationEvidence(method, authenticated_at, expires_at, proof_fingerprint, str(request_id), session_id, nonce, "pending")
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<string>:11: in __init__
    ???
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = OwnerAuthenticationEvidence(method='owner_token', authenticated_at='2026-12-02T00:44:50.637716+00:00', expires_at='202...c0a1e3383defe73c7', request_id='req-d', session_id=None, nonce='gxko3iwtm1SAqS5arn_vR2qvrF6tu94o', signature='pending')

    def __post_init__(self) -> None:
        if self.method not in {item.value for item in OwnerInstructionSource}:
>           raise ValueError("unsupported Owner authentication method")
E           ValueError: unsupported Owner authentication method

security/owner_policy.py:78: ValueError
_____________ test_parallel_tool_exception_requires_reconciliation _____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_parallel_tool_exception_r0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x771b1f75b310>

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
_________________ test_registry_has_schema_and_per_tool_policy _________________

    def test_registry_has_schema_and_per_tool_policy():
        assert REGISTRY["search"].risk_class == "read"
        assert REGISTRY["watch"].risk_class == "state-write"
        # Search now returns structured results from SearchService. Governed
        # execution is fail-closed: the read is authorized and carried through
        # the canonical owner-direct proof boundary.
        import security.owner_policy as owner_policy
        from security.authorization import authorize_tool
        from security.authorization_context import AuthorizationContext
        from security.execution_boundary import OwnerDirectBoundary
    
>       evidence = owner_policy._issue_evidence("owner_token", "v44-search", "test")
                   ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_v44_architecture.py:52: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
security/owner_policy.py:249: in _issue_evidence
    provisional = OwnerAuthenticationEvidence(method, authenticated_at, expires_at, proof_fingerprint, str(request_id), session_id, nonce, "pending")
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<string>:11: in __init__
    ???
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = OwnerAuthenticationEvidence(method='owner_token', authenticated_at='2026-12-02T00:44:58.140945+00:00', expires_at='202...6c15b0f00a08', request_id='v44-search', session_id=None, nonce='D3UW6_8Z6rOT7fTjhfk8v8dfBncSiirW', signature='pending')

    def __post_init__(self) -> None:
        if self.method not in {item.value for item in OwnerInstructionSource}:
>           raise ValueError("unsupported Owner authentication method")
E           ValueError: unsupported Owner authentication method

security/owner_policy.py:78: ValueError
________________________ test_tool_timeout_is_explicit _________________________

monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x771b1f99a9e0>

    def test_tool_timeout_is_explicit(monkeypatch):
        def slow(_):
            import time
            time.sleep(0.05)
            return {"ok": True}
        monkeypatch.setitem(registry.REGISTRY, "slow_test", ToolSpec("slow_test", "test", "read", True, None, slow))
        # KNOWN_TOOLS is captured from REGISTRY at import time, so a test tool
        # registered afterwards must also be added to the authorization allowlist
        # the same way production tools are declared before import.
        monkeypatch.setattr("security.authorization.KNOWN_TOOLS", registry.KNOWN_TOOLS | {"slow_test"})
        import security.owner_policy as owner_policy
        from security.authorization import authorize_tool
        from security.authorization_context import AuthorizationContext
        from security.execution_boundary import OwnerDirectBoundary
    
>       evidence = owner_policy._issue_evidence("owner_token", "v46-timeout", "test")
                   ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_v46_lifecycle.py:70: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
security/owner_policy.py:249: in _issue_evidence
    provisional = OwnerAuthenticationEvidence(method, authenticated_at, expires_at, proof_fingerprint, str(request_id), session_id, nonce, "pending")
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<string>:11: in __init__
    ???
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = OwnerAuthenticationEvidence(method='owner_token', authenticated_at='2026-12-02T00:45:00.298824+00:00', expires_at='202...c15b0f00a08', request_id='v46-timeout', session_id=None, nonce='96X9WQhFProGEB2APXzhEKrkJ93TmS1-', signature='pending')

    def __post_init__(self) -> None:
        if self.method not in {item.value for item in OwnerInstructionSource}:
>           raise ValueError("unsupported Owner authentication method")
E           ValueError: unsupported Owner authentication method

security/owner_policy.py:78: ValueError
=========================== short test summary info ============================
FAILED tests/test_agent_core_integration.py::test_agent_028_model_tool_proposal_cannot_authorize - UnboundLocalError: cannot access local variable 'mission' where it is not associated with a value
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_owner_direct_captured_proof_cannot_execute_without_decision - ValueError: unsupported Owner authentication method
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_owner_direct_execution_with_typed_decision_still_executes - ValueError: unsupported Owner authentication method
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_owner_direct_decision_from_another_request_is_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_owner_direct_replay_within_ttl_is_documented_single_run_semantics - ValueError: unsupported Owner authentication method
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_owner_direct_serialized_proof_rebinds_exactly - ValueError: unsupported Owner authentication method
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_owner_direct_class_cannot_be_smuggled_via_explicit_class_kwarg - ValueError: unsupported Owner authentication method
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_authorization_context_fixture_rejects_untyped_sensitive_requests - ValueError: unsupported Owner authentication method
FAILED tests/test_b3_intent_ladder_characterization.py::test_b3_h2_owner_mission_records_no_typed_execution_plan - ValueError: unsupported Owner authentication method
FAILED tests/test_b3_intent_ladder_characterization.py::test_b3_h4_model_steps_outside_owner_budget_still_reach_the_plan - ValueError: unsupported Owner authentication method
FAILED tests/test_execution_proof_boundary.py::test_owner_direct_proof_requires_typed_decision_and_request_identity - ValueError: unsupported Owner authentication method
FAILED tests/test_execution_proof_boundary.py::test_owner_direct_execution_through_registry_boundary - ValueError: unsupported Owner authentication method
FAILED tests/test_execution_proof_boundary.py::test_owner_direct_registry_call_without_proof_is_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_execution_proof_boundary.py::test_execution_class_mismatch_owner_direct_proof_in_mission_bound_call - ValueError: unsupported Owner authentication method
FAILED tests/test_execution_proof_boundary.py::test_registry_binds_proof_to_the_supplied_authorization_decision - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_effective_tools_are_owner_budget_intersection_model_request - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_owner_budget_defaults_to_owner_policy_grant - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_1_unknown_model_tool_never_enters_scope - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested0-granted0-expected0] - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested1-granted1-expected1] - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested2-granted2-expected2] - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested3-granted3-expected3] - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested4-granted4-expected4] - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_no_runtime_authority_minting_from_model_request - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_6_forbidden_action_blocks_budget_authorized_tool - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_7_renamed_or_malformed_model_tools_never_enter_scope - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_8_resume_reuses_documented_authorization_state - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_9_cross_mission_replay_rejected - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_b1_10_post_authorization_mutation_fails_closed - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_owner_budget_authorization.py::test_empty_effective_scope_denies_at_snapshot_and_proof - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_r1_closure_characterization.py::test_b1_owner_budget_intersection_is_enforced - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_r1_closure_characterization.py::test_b1_resume_cannot_mint_authorization_from_model_plan - TypeError: AgentCore.resume_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_r1_intent_characterization.py::test_r1c10_model_plan_defines_entire_tool_budget_hazard - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_security_characterization.py::test_d_client_scope_and_criteria_become_mission_authority - ValueError: unsupported Owner authentication method
FAILED tests/test_security_characterization.py::test_d_client_allowed_targets_govern_scope_boundary - ValueError: unsupported Owner authentication method
FAILED tests/test_security_characterization.py::test_d_agentcore_snapshot_factory_mirrors_client_scope_context - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_continuity.py::test_parallel_tool_exception_requires_reconciliation - AssertionError: assert 1 == 2
 +  where 1 = len(['status'])
FAILED tests/test_v44_architecture.py::test_registry_has_schema_and_per_tool_policy - ValueError: unsupported Owner authentication method
FAILED tests/test_v46_lifecycle.py::test_tool_timeout_is_explicit - ValueError: unsupported Owner authentication method
ERROR tests/test_b3_c5_final_hardening.py::test_agent_core_slice_executor_passes_live_execution_run_id_to_registry - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_b3_c5_owner_direct_binding.py::test_owner_direct_mission_binds_canonical_execution_plan_at_creation - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_b3_c5_owner_direct_binding.py::test_owner_direct_stored_plan_fingerprint_tamper_is_detected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_b3_c5_owner_direct_binding.py::test_owner_direct_stored_plan_tamper_cannot_widen_authority - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_b3_c5_owner_direct_binding.py::test_owner_direct_unknown_tool_plan_stays_unbound_and_fails_closed - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_live_bridge_reachability_scope_authorized - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_live_dry_run_never_executes - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_dns_execution_without_owner_decision_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_out_of_scope_host_is_rejected_before_execution - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_observed_dns_address_never_widens_scope - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_decision_issued_for_another_tool_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
39 failed, 1652 passed, 1 skipped, 11 errors in 36.99s
