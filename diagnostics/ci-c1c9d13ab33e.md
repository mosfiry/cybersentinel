# CI run c1c9d13ab33e
result: FAILURE

## pytest failed (exit 1)
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
security/owner_policy.py:249: in _issue_evidence
    provisional = OwnerAuthenticationEvidence(method, authenticated_at, expires_at, proof_fingerprint, str(request_id), session_id, nonce, "pending")
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<string>:11: in __init__
    ???
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = OwnerAuthenticationEvidence(method='owner_token', authenticated_at='2026-12-02T00:49:34.682061+00:00', expires_at='202...a1e3383defe73c7', request_id='req-c8b', session_id=None, nonce='dVQAJRg8ylJsmtzwULLTgguQZsIIwMxX', signature='pending')

    def __post_init__(self) -> None:
        if self.method not in {item.value for item in OwnerInstructionSource}:
>           raise ValueError("unsupported Owner authentication method")
E           ValueError: unsupported Owner authentication method

security/owner_policy.py:78: ValueError
_________________ test_r1c9_intent_dict_is_not_owner_evidence __________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_r1c9_intent_dict_is_not_o0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d411a190e50>

    def test_r1c9_intent_dict_is_not_owner_evidence(tmp_path, monkeypatch):
        """CURRENT DEFENSE: model intent payloads are structurally rejected as
        owner evidence (see also R1-C4). An API client cannot promote an intent
        into authorization material (INV-AUTH-4).
        """
        intent = NaturalLanguageUnderstanding(proposer=lambda text: {"objective": text}).understand("o")
>       context = _owner_context(tmp_path, monkeypatch)
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_r1_intent_characterization.py:561: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_r1_intent_characterization.py:91: in _owner_context
    evidence = owner_policy._issue_evidence("owner_token", request_id, "proof")
               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
security/owner_policy.py:249: in _issue_evidence
    provisional = OwnerAuthenticationEvidence(method, authenticated_at, expires_at, proof_fingerprint, str(request_id), session_id, nonce, "pending")
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<string>:11: in __init__
    ???
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = OwnerAuthenticationEvidence(method='owner_token', authenticated_at='2026-12-02T00:49:34.699144+00:00', expires_at='202...0a1e3383defe73c7', request_id='req-r1', session_id=None, nonce='krBWbV24B073FcS0uf9BpW3S1KqkCa2z', signature='pending')

    def __post_init__(self) -> None:
        if self.method not in {item.value for item in OwnerInstructionSource}:
>           raise ValueError("unsupported Owner authentication method")
E           ValueError: unsupported Owner authentication method

security/owner_policy.py:78: ValueError
___________ test_r1c10_model_plan_defines_entire_tool_budget_hazard ____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_r1c10_model_plan_defines_0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d411a191320>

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
>       context = _owner_context(tmp_path, monkeypatch)
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_r1_intent_characterization.py:620: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_r1_intent_characterization.py:91: in _owner_context
    evidence = owner_policy._issue_evidence("owner_token", request_id, "proof")
               ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
security/owner_policy.py:249: in _issue_evidence
    provisional = OwnerAuthenticationEvidence(method, authenticated_at, expires_at, proof_fingerprint, str(request_id), session_id, nonce, "pending")
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<string>:11: in __init__
    ???
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = OwnerAuthenticationEvidence(method='owner_token', authenticated_at='2026-12-02T00:49:34.725643+00:00', expires_at='202...0a1e3383defe73c7', request_id='req-r1', session_id=None, nonce='jVAo9fB3nRGMHFXRxWIc7KWSSwZh3s1A', signature='pending')

    def __post_init__(self) -> None:
        if self.method not in {item.value for item in OwnerInstructionSource}:
>           raise ValueError("unsupported Owner authentication method")
E           ValueError: unsupported Owner authentication method

security/owner_policy.py:78: ValueError
________ test_d_agentcore_snapshot_factory_mirrors_client_scope_context ________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_agentcore_snapshot_fact0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d411a21c360>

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
            owner_token="stubbed-auth",
            scope_context=client_scope,
            completion_criteria=client_criteria,
            run=False,
        )
E       TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'

tests/test_security_characterization.py:447: TypeError
_____________ test_parallel_tool_exception_requires_reconciliation _____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_parallel_tool_exception_r0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7d411a198590>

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
        mission = _mission(runtime)
    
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
E       assert 0 == 2
E        +  where 0 = len([])

tests/test_tool_continuity.py:196: AssertionError
=========================== short test summary info ============================
FAILED tests/test_agent_core_integration.py::test_agent_028_model_tool_proposal_cannot_authorize - UnboundLocalError: cannot access local variable 'mission' where it is not associated with a value
FAILED tests/test_b3_intent_ladder_characterization.py::test_b3_h2_owner_mission_records_no_typed_execution_plan - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_b3_intent_ladder_characterization.py::test_b3_h4_model_steps_outside_owner_budget_still_reach_the_plan - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_execution_proof_boundary.py::test_parallel_proposals_each_carry_their_own_proof - AssertionError: assert ['search', 'status'] == ['status', 'search']
  
  At index 0 diff: 'search' != 'status'
  
  Full diff:
    [
  +     'search',
        'status',
  -     'search',
    ]
FAILED tests/test_owner_budget_authorization.py::test_effective_tools_are_owner_budget_intersection_model_request - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_owner_budget_defaults_to_owner_policy_grant - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_1_unknown_model_tool_never_enters_scope - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested0-granted0-expected0] - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested1-granted1-expected1] - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested2-granted2-expected2] - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested3-granted3-expected3] - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested4-granted4-expected4] - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_no_runtime_authority_minting_from_model_request - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_6_forbidden_action_blocks_budget_authorized_tool - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_7_renamed_or_malformed_model_tools_never_enter_scope - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_8_resume_reuses_documented_authorization_state - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_9_cross_mission_replay_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_10_post_authorization_mutation_fails_closed - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_empty_effective_scope_denies_at_snapshot_and_proof - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_closure_characterization.py::test_b2_typed_owner_context_still_authorizes - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_closure_characterization.py::test_b1_owner_budget_intersection_is_enforced - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_closure_characterization.py::test_b1_resume_cannot_mint_authorization_from_model_plan - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c4_dict_owner_evidence_rejected_in_context - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c4_typed_context_mints_valid_decision - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c6_tampered_proof_signature_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c6_foreign_decision_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c7_typed_context_authorizes_with_signed_decision - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c8_run_project_tests_fails_closed_without_governed_mission - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c8_execution_class_confusion_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c9_intent_dict_is_not_owner_evidence - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c10_model_plan_defines_entire_tool_budget_hazard - ValueError: unsupported Owner authentication method
FAILED tests/test_security_characterization.py::test_d_agentcore_snapshot_factory_mirrors_client_scope_context - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'owner_token'
FAILED tests/test_tool_continuity.py::test_parallel_tool_exception_requires_reconciliation - assert 0 == 2
 +  where 0 = len([])
ERROR tests/test_offensive_bridge.py::test_live_network_reachability_scope_authorized - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_offensive_bridge.py::test_out_of_scope_host_is_rejected_before_execution - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_offensive_bridge.py::test_scope_expansion_via_target_id_smuggling_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_offensive_bridge.py::test_tool_output_is_observation_not_authority - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tech_fingerprint.py::test_live_bridge_reachability_scope_authorized - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tech_fingerprint.py::test_live_dry_run_never_executes - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tech_fingerprint.py::test_fingerprint_without_owner_decision_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tech_fingerprint.py::test_model_supplied_arbitrary_hostname_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tech_fingerprint.py::test_observed_body_never_widens_scope - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tech_fingerprint.py::test_decision_issued_for_another_tool_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tech_fingerprint.py::test_tampered_plan_hash_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_live_bridge_reachability_scope_authorized - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_live_dry_run_never_executes - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_tls_execution_without_owner_decision_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_model_supplied_arbitrary_hostname_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_dns_derived_ip_target_is_not_authorized - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_wrong_port_outside_scope_asset_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_observed_certificate_san_never_widens_scope - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_decision_issued_for_another_tool_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_tampered_plan_hash_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
33 failed, 1649 passed, 1 skipped, 20 errors in 38.71s
