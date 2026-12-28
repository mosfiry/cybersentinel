# CI run bdf50f8b8c17
result: FAILURE

## pytest failed
E                           scope=("workspace",),
E                           allowed_actions=effective_tools,
E                           forbidden_actions=(),
E                           allowed_tools=effective_tools,
E                           time_window={"timezone": "UTC"},
E                           max_duration=max(60, created_mission.max_iterations * 60),
E                           rate_limits={tool: 1 for tool in effective_tools},
E                           network_boundary={"allowed": ()},
E                           data_boundary={"allowed": (target_identity,)},
E                           credential_boundary={"allowed": ()},
E                           workspace_boundary={"root": workspace_root},
E                           policy_version=str(getattr(authorization_context.policy_snapshot, "policy_version", "owner-policy")),
E                           owner_approval=authorization_context.owner_evidence.proof_fingerprint,
E                           expires_at=authorization_context.owner_evidence.expires_at,
E                       )
E                   mission = runtime.create_from_owner_instruction(
E                       instruction,
E                       plan,
E                       authorization_context=authorization_context,
E                       scope_snapshot=scope_context,
E                       
E                       provenance={"component": "AgentCore", "planner": "model_proposal", "task_profile": task_profile.to_dict(), "owner_budget": owner_budget.to_dict(), "model_requested_tools": list(model_requested_tools), "effective_tools": list(effective_tools), "execution_plan_fingerprint": derived_initial_plan.plan_fingerprint if derived_initial_plan is not None else "", "scope_identity_verified": resolved_scope_snapshot is not None},
E                       authorization_snapshot_factory=authorization_snapshot_factory,
E                   )
E                   if getattr(self, "_last_model_response", None):
E                       mission.progress["initial_model_response"] = dict(self._last_model_response)
E                   if derived_initial_plan is not None:
E                       # B3-C5-A part 2 (B3-H2): the Owner-direct mission binds its
E                       # derived canonical ExecutionPlan at creation, so the canonical
E                       # plan identity is fixed before the first slice executes and
E                       # every proof on the owner-direct path binds it (Owner Policy ->
E                       # Owner Budget -> Effective Tools -> canonical ExecutionPlan ->
E                       # Mission/Run binding -> Snapshot -> Action Identity -> Proof ->
E                       # Registry -> Handler). A mission whose legacy plan cannot
E                       # enter any canonical ExecutionPlan stays unbound and fails
E                       # closed at the slice gate (B3-H3). The binding never widens
E                       # anything: the plan is the trusted derivation from the Owner
E                       # budget, and the slice gate always re-derives ground truth.
E                       bind_execution_plan(mission, derived_initial_plan)
E                   mission.semantic_intent = NaturalLanguageUnderstanding().understand(instruction).to_dict()
E                   adaptive_knowledge = self.knowledge_retriever.retrieve_adaptive(instruction, required_evidence=("supporting evidence", "counter-evidence"), limit=5)
E                   mission.knowledge_context = list(adaptive_knowledge.get("results", ()))
E                   mission.progress["knowledge_retrieval"] = {key: value for key, value in adaptive_knowledge.items() if key != "results"}
E                   mission.strategy_state = StrategyState("initial_investigation", mission.objective).to_dict()
E                   if any(token in instruction.casefold() for token in ("investigate", "whether", "تحقق", "حقق", "حادث", "incident")):
E                       mission.hypotheses = [HypothesisState("H1", f"Primary explanation for: {mission.objective}", HypothesisStatus.ACTIVE, 0.5, provenance={"source": "owner_objective", "authority": None}).to_dict()]
E                   self.store.save(mission)
E                   if not run:
E                       return mission
E                   if plan.steps and plan.steps[0].action == "__planning_failure__":
E                       # Preserve the model's untrusted final text for presentation, but
E                       # do not execute a fabricated planning step or call the provider
E                       # repeatedly. Completion remains unavailable without evidence.
E                       return self.store.save(mission)
E                   # Every configured provider enters MissionRuntime. Providers that do
E                   # not advertise native tool calling use MissionRuntime's durable slice
E                   # planner; this is a compatibility mode inside the same engine, not a
E                   # second AgentTaskRuntime/core-engine execution path.
E                   capabilities = [getattr(provider, "capabilities", None) for provider in getattr(self.router, "providers", ())]
E                   if any(getattr(item, "native_chat", False) and getattr(item, "tool_calling", False) for item in capabilities):
E                       from .model_protocol import RouterNativeModel
E                       return runtime.run_model_loop(mission.mission_id, RouterNativeModel(self.router), tools=self._schemas(), max_turns=self.max_iterations)
E                   result = runtime.run_to_completion(mission.mission_id, max_slices=self.max_iterations)
E                   last_response = getattr(self, "_last_model_response", None)
E                   if isinstance(last_response, dict) and last_response.get("content"):
E                       result.progress["last_model_content"] = str(last_response["content"])
E                       result.progress["last_model_response"] = dict(last_response)
E                       self.store.save(result)
E                   # Text-only compatibility providers do not expose a native continuation
E                   # channel. A final interpretation is presentation-only: deterministic
E                   # verification has already decided the mission status.
E                   initial = result.progress.get("initial_model_response", {})
E                   if initial.get("tool_calls") and not result.progress.get("last_model_content"):
E                       try:
E                           final_response = self._ask(result.objective, result.observations[-1] if result.observations else None, policy_context=policy_context, request_id=result.request_id, conversation_id=result.mission_id)
E                           if final_response.get("content"):
E                               result.progress["last_model_content"] = str(final_response["content"])
E                               result.progress["last_model_response"] = dict(final_response)
E                               self.store.save(result)
E                       except Exception:
E                           pass
E                   return result

tests/test_mission_boundaries_not_caller_defined.py:199: AssertionError
___________ test_b1_6_forbidden_action_blocks_budget_authorized_tool ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_6_forbidden_action_blo0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7f90975a9010>

    def test_b1_6_forbidden_action_blocks_budget_authorized_tool(tmp_path, monkeypatch):
>       core, mission = _core(tmp_path, monkeypatch, ("watch",), scope_context={"owner_allowed_tools": ["watch"], "forbidden_actions": ["watch"]})
                        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_budget_authorization.py:134: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_owner_budget_authorization.py:47: in _core
    mission = core.run_owner_mission("objective", owner_session_token="stubbed-auth", run=False, scope_context=scope_context)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7f90966a7770>
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
        authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
        resolved_scope_snapshot = None
        if isinstance(scope_context, dict) and scope_context.get("scope_snapshot_id"):
            resolved_scope_snapshot = get_snapshot(scope_context["scope_snapshot_id"])
            if resolved_scope_snapshot is None:
                raise PermissionError("invalid_scope_context")
            authorization_context = AuthorizationContext(
                request_id=authorization_context.request_id,
                owner_evidence=authorization_context.owner_evidence,
                policy_snapshot=authorization_context.policy_snapshot,
                scope_snapshot=resolved_scope_snapshot,
                session_id=authorization_context.session_id,
            )
        # Session 85 (B3-H3/H4, Finding D closure): the client scope_snapshot
        # persistence surface is verified, not trusted. See
        # _verify_scope_identity: verification runs BEFORE the plan call, so a
        # rejected identifier never reaches the provider, the mission store,
        # the authorization snapshot, or any proof derivation.
        _verify_scope_identity(scope_context, resolved_scope_snapshot)
        # Session 87 (B3-H3/H4, Finding D containment): authorization snapshot
        # boundaries are Owner Policy territory and are never caller-defined.
        # The client-facing entrypoints sanitize these keys (Sessions 81/82/83);
        # this fail-closed guard closes the latent surface inside
        # run_owner_mission itself: a scope_context carrying any boundary key
        # is rejected BEFORE any planning, persistence, provider call, or
        # snapshot derivation. The snapshot boundaries below take their
        # restrictive policy defaults unconditionally.
        for boundary_key in _CALLER_BOUNDARY_KEYS:
            if isinstance(scope_context, dict) and boundary_key in scope_context:
>               raise PermissionError(f"authorization boundaries are not caller-defined: {boundary_key}")
E               PermissionError: authorization boundaries are not caller-defined: forbidden_actions

agent/agent_core.py:339: PermissionError
________________ test_b1_owner_budget_intersection_is_enforced _________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_owner_budget_intersect0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7f9096f6e200>

    def test_b1_owner_budget_intersection_is_enforced(tmp_path, monkeypatch):
        """INV-SCOPE-2 enforced: the Owner declares owner_allowed_tools=["status"]
        while the model plans status+search. Only the intersection enters the
        authorization snapshot; the model plan can never widen the scope."""
        plan = _plan(("status", "search"))
        core = AgentCore(router=object(), store=MissionStore(Path(tmp_path) / "missions-core.sqlite3"))
        context = _owner_context(tmp_path, monkeypatch)
        core._auth = lambda instruction, owner_session_token, request_id: (context, "policy-context")
        core._plan = lambda objective, observation=None, **kwargs: plan
>       mission = core.run_owner_mission(
            "check the workspace",
            owner_session_token="stubbed-auth",
            run=False,
            scope_context={"owner_allowed_tools": ["status"], "forbidden_actions": []},
        )

tests/test_r1_closure_characterization.py:134: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7f9097005880>
instruction = 'check the workspace'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
        authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
        resolved_scope_snapshot = None
        if isinstance(scope_context, dict) and scope_context.get("scope_snapshot_id"):
            resolved_scope_snapshot = get_snapshot(scope_context["scope_snapshot_id"])
            if resolved_scope_snapshot is None:
                raise PermissionError("invalid_scope_context")
            authorization_context = AuthorizationContext(
                request_id=authorization_context.request_id,
                owner_evidence=authorization_context.owner_evidence,
                policy_snapshot=authorization_context.policy_snapshot,
                scope_snapshot=resolved_scope_snapshot,
                session_id=authorization_context.session_id,
            )
        # Session 85 (B3-H3/H4, Finding D closure): the client scope_snapshot
        # persistence surface is verified, not trusted. See
        # _verify_scope_identity: verification runs BEFORE the plan call, so a
        # rejected identifier never reaches the provider, the mission store,
        # the authorization snapshot, or any proof derivation.
        _verify_scope_identity(scope_context, resolved_scope_snapshot)
        # Session 87 (B3-H3/H4, Finding D containment): authorization snapshot
        # boundaries are Owner Policy territory and are never caller-defined.
        # The client-facing entrypoints sanitize these keys (Sessions 81/82/83);
        # this fail-closed guard closes the latent surface inside
        # run_owner_mission itself: a scope_context carrying any boundary key
        # is rejected BEFORE any planning, persistence, provider call, or
        # snapshot derivation. The snapshot boundaries below take their
        # restrictive policy defaults unconditionally.
        for boundary_key in _CALLER_BOUNDARY_KEYS:
            if isinstance(scope_context, dict) and boundary_key in scope_context:
>               raise PermissionError(f"authorization boundaries are not caller-defined: {boundary_key}")
E               PermissionError: authorization boundaries are not caller-defined: forbidden_actions

agent/agent_core.py:339: PermissionError
________ test_d_agentcore_snapshot_factory_mirrors_client_scope_context ________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_agentcore_snapshot_fact0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7f90970d0520>

    def test_d_agentcore_snapshot_factory_mirrors_client_scope_context(tmp_path, monkeypatch):
        """CURRENT BEHAVIOR: ``AgentCore.run_owner_mission`` builds the mission
        authorization snapshot directly from the client ``scope_context``:
        workspace root, target identity, scope tuple, network and credential
        boundaries all mirror the client payload (the criteria input was
        removed entirely by Session 84; the snapshot boundary surface remains
        the open Finding D unit).  (The tool allowlist
        itself comes from the model-planned steps - the Finding B overlap.)
    
        Invariant that the fix must enforce: the capability budget must
        originate from Owner Policy; client input may narrow it at most.
        """
        plan = _plan()
        core = AgentCore(router=object(), store=MissionStore(Path(tmp_path) / "missions-core.sqlite3"))
        context = _owner_context(tmp_path, monkeypatch)
        core._auth = lambda instruction, owner_session_token, request_id: (context, "policy-context")
        core._plan = lambda objective, observation=None, **kwargs: plan
    
        client_scope = {
            "workspace_root": "/client/chosen/root",
            "target_id": "client-target",
            "scope": ["workspace"],
            "allowed_networks": ["client.example"],
            "allowed_credentials": [],
        }
>       mission = core.run_owner_mission(
            "check the workspace",
            owner_session_token="stubbed-auth",
            scope_context=client_scope,
            run=False,
        )

tests/test_security_characterization.py:448: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7f9097006d50>
instruction = 'check the workspace'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
        authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
        resolved_scope_snapshot = None
        if isinstance(scope_context, dict) and scope_context.get("scope_snapshot_id"):
            resolved_scope_snapshot = get_snapshot(scope_context["scope_snapshot_id"])
            if resolved_scope_snapshot is None:
                raise PermissionError("invalid_scope_context")
            authorization_context = AuthorizationContext(
                request_id=authorization_context.request_id,
                owner_evidence=authorization_context.owner_evidence,
                policy_snapshot=authorization_context.policy_snapshot,
                scope_snapshot=resolved_scope_snapshot,
                session_id=authorization_context.session_id,
            )
        # Session 85 (B3-H3/H4, Finding D closure): the client scope_snapshot
        # persistence surface is verified, not trusted. See
        # _verify_scope_identity: verification runs BEFORE the plan call, so a
        # rejected identifier never reaches the provider, the mission store,
        # the authorization snapshot, or any proof derivation.
        _verify_scope_identity(scope_context, resolved_scope_snapshot)
        # Session 87 (B3-H3/H4, Finding D containment): authorization snapshot
        # boundaries are Owner Policy territory and are never caller-defined.
        # The client-facing entrypoints sanitize these keys (Sessions 81/82/83);
        # this fail-closed guard closes the latent surface inside
        # run_owner_mission itself: a scope_context carrying any boundary key
        # is rejected BEFORE any planning, persistence, provider call, or
        # snapshot derivation. The snapshot boundaries below take their
        # restrictive policy defaults unconditionally.
        for boundary_key in _CALLER_BOUNDARY_KEYS:
            if isinstance(scope_context, dict) and boundary_key in scope_context:
>               raise PermissionError(f"authorization boundaries are not caller-defined: {boundary_key}")
E               PermissionError: authorization boundaries are not caller-defined: workspace_root

agent/agent_core.py:339: PermissionError
=========================== short test summary info ============================
FAILED tests/test_mission_boundaries_not_caller_defined.py::test_bridge_factory_clean_context_defaults - AttributeError: 'types.SimpleNamespace' object has no attribute 'progress'
FAILED tests/test_mission_boundaries_not_caller_defined.py::test_drift_guard_no_caller_boundary_reads_in_run_owner_mission - assert 'scope_context or {}).get("' not in '    def run...urn result\n'
  
  'scope_context or {}).get("' is contained here:
    ty = str((scope_context or {}).get("target_id") or "local-workspace")
  ?           ++++++++++++++++++++++++++
            # Session 87: the workspace boundary is a policy default, never caller-defined.
            workspace_root = str(Path.cwd().resolve())
            # INV-SCOPE-2 (B-1 closure): the authorized tool scope is the Owner
            # budget intersected with the model request. The model plan can only
            # narrow the budget; it can never mint, widen, or redefine authority.
            owner_budget = OwnerAuthorizedToolBudget.from_owner_declaration(
                scope_context,
                policy_version=str(getattr(authorization_context.policy_snapshot, "policy_version", "owner-policy")),
                owner_approval=authorization_context.owner_evidence.proof_fingerprint,
            )
            model_requested_tools = tuple(step.action for step in plan.steps if step.action != "__planning_failure__")
            # B3-C4B (sections 7 and 16): the legacy Plan/PlanStep representation
            # reaches executable authority only through the compatibility
            # adapter: PlanStep -> validated ActionIntent ->
            # derive_execution_plan(owner_budget, action_intents). The Owner
            # budget is the only tool-authority source; the derived effective
            # tools are the tool names of the derived ExecutionPlan, so the
            # snapshot allowlist corresponds exactly to the derived plan. The
            # model can only narrow; it can never add, widen, or mint tools.
            from security.execution_plan_runtime import bind_execution_plan, legacy_plan_effective_tools
            effective_tools, derived_initial_plan = legacy_plan_effective_tools(owner_budget, plan, request_id=request_id)
            if not set(effective_tools) <= set(owner_budget.intersect(model_requested_tools)):
                raise PermissionError("derived execution plan widened the Owner budget intersection (INV-C4-4)")
    
            def authorization_snapshot_factory(created_mission: Mission) -> MissionAuthorizationSnapshot:
                return MissionAuthorizationSnapshot.create(
                    owner_identity=created_mission.owner_identity_ref,
                    mission_id=created_mission.mission_id,
                    target_identity=target_identity,
                    scope=("workspace",),
                    allowed_actions=effective_tools,
                    forbidden_actions=(),
                    allowed_tools=effective_tools,
                    time_window={"timezone": "UTC"},
                    max_duration=max(60, created_mission.max_iterations * 60),
                    rate_limits={tool: 1 for tool in effective_tools},
                    network_boundary={"allowed": ()},
                    data_boundary={"allowed": (target_identity,)},
                    credential_boundary={"allowed": ()},
                    workspace_boundary={"root": workspace_root},
                    policy_version=str(getattr(authorization_context.policy_snapshot, "policy_version", "owner-policy")),
                    owner_approval=authorization_context.owner_evidence.proof_fingerprint,
                    expires_at=authorization_context.owner_evidence.expires_at,
                )
            mission = runtime.create_from_owner_instruction(
                instruction,
                plan,
                authorization_context=authorization_context,
                scope_snapshot=scope_context,
                
                provenance={"component": "AgentCore", "planner": "model_proposal", "task_profile": task_profile.to_dict(), "owner_budget": owner_budget.to_dict(), "model_requested_tools": list(model_requested_tools), "effective_tools": list(effective_tools), "execution_plan_fingerprint": derived_initial_plan.plan_fingerprint if derived_initial_plan is not None else "", "scope_identity_verified": resolved_scope_snapshot is not None},
                authorization_snapshot_factory=authorization_snapshot_factory,
            )
            if getattr(self, "_last_model_response", None):
                mission.progress["initial_model_response"] = dict(self._last_model_response)
            if derived_initial_plan is not None:
                # B3-C5-A part 2 (B3-H2): the Owner-direct mission binds its
                # derived canonical ExecutionPlan at creation, so the canonical
                # plan identity is fixed before the first slice executes and
                # every proof on the owner-direct path binds it (Owner Policy ->
                # Owner Budget -> Effective Tools -> canonical ExecutionPlan ->
                # Mission/Run binding -> Snapshot -> Action Identity -> Proof ->
                # Registry -> Handler). A mission whose legacy plan cannot
                # enter any canonical ExecutionPlan stays unbound and fails
                # closed at the slice gate (B3-H3). The binding never widens
                # anything: the plan is the trusted derivation from the Owner
                # budget, and the slice gate always re-derives ground truth.
                bind_execution_plan(mission, derived_initial_plan)
            mission.semantic_intent = NaturalLanguageUnderstanding().understand(instruction).to_dict()
            adaptive_knowledge = self.knowledge_retriever.retrieve_adaptive(instruction, required_evidence=("supporting evidence", "counter-evidence"), limit=5)
            mission.knowledge_context = list(adaptive_knowledge.get("results", ()))
            mission.progress["knowledge_retrieval"] = {key: value for key, value in adaptive_knowledge.items() if key != "results"}
            mission.strategy_state = StrategyState("initial_investigation", mission.objective).to_dict()
            if any(token in instruction.casefold() for token in ("investigate", "whether", "تحقق", "حقق", "حادث", "incident")):
                mission.hypotheses = [HypothesisState("H1", f"Primary explanation for: {mission.objective}", HypothesisStatus.ACTIVE, 0.5, provenance={"source": "owner_objective", "authority": None}).to_dict()]
            self.store.save(mission)
            if not run:
                return mission
            if plan.steps and plan.steps[0].action == "__planning_failure__":
                # Preserve the model's untrusted final text for presentation, but
                # do not execute a fabricated planning step or call the provider
                # repeatedly. Completion remains unavailable without evidence.
                return self.store.save(mission)
            # Every configured provider enters MissionRuntime. Providers that do
            # not advertise native tool calling use MissionRuntime's durable slice
            # planner; this is a compatibility mode inside the same engine, not a
            # second AgentTaskRuntime/core-engine execution path.
            capabilities = [getattr(provider, "capabilities", None) for provider in getattr(self.router, "providers", ())]
            if any(getattr(item, "native_chat", False) and getattr(item, "tool_calling", False) for item in capabilities):
                from .model_protocol import RouterNativeModel
                return runtime.run_model_loop(mission.mission_id, RouterNativeModel(self.router), tools=self._schemas(), max_turns=self.max_iterations)
            result = runtime.run_to_completion(mission.mission_id, max_slices=self.max_iterations)
            last_response = getattr(self, "_last_model_response", None)
            if isinstance(last_response, dict) and last_response.get("content"):
                result.progress["last_model_content"] = str(last_response["content"])
                result.progress["last_model_response"] = dict(last_response)
                self.store.save(result)
            # Text-only compatibility providers do not expose a native continuation
            # channel. A final interpretation is presentation-only: deterministic
            # verification has already decided the mission status.
            initial = result.progress.get("initial_model_response", {})
            if initial.get("tool_calls") and not result.progress.get("last_model_content"):
                try:
                    final_response = self._ask(result.objective, result.observations[-1] if result.observations else None, policy_context=policy_context, request_id=result.request_id, conversation_id=result.mission_id)
                    if final_response.get("content"):
                        result.progress["last_model_content"] = str(final_response["content"])
                        result.progress["last_model_response"] = dict(final_response)
                        self.store.save(result)
                except Exception:
                    pass
            return result
FAILED tests/test_owner_budget_authorization.py::test_b1_6_forbidden_action_blocks_budget_authorized_tool - PermissionError: authorization boundaries are not caller-defined: forbidden_actions
FAILED tests/test_r1_closure_characterization.py::test_b1_owner_budget_intersection_is_enforced - PermissionError: authorization boundaries are not caller-defined: forbidden_actions
FAILED tests/test_security_characterization.py::test_d_agentcore_snapshot_factory_mirrors_client_scope_context - PermissionError: authorization boundaries are not caller-defined: workspace_root
5 failed, 2032 passed, 2 skipped in 44.24s

## compileall output (last 100 lines)

## pytest output (last 400 lines)
E                           scope=("workspace",),
E                           allowed_actions=effective_tools,
E                           forbidden_actions=(),
E                           allowed_tools=effective_tools,
E                           time_window={"timezone": "UTC"},
E                           max_duration=max(60, created_mission.max_iterations * 60),
E                           rate_limits={tool: 1 for tool in effective_tools},
E                           network_boundary={"allowed": ()},
E                           data_boundary={"allowed": (target_identity,)},
E                           credential_boundary={"allowed": ()},
E                           workspace_boundary={"root": workspace_root},
E                           policy_version=str(getattr(authorization_context.policy_snapshot, "policy_version", "owner-policy")),
E                           owner_approval=authorization_context.owner_evidence.proof_fingerprint,
E                           expires_at=authorization_context.owner_evidence.expires_at,
E                       )
E                   mission = runtime.create_from_owner_instruction(
E                       instruction,
E                       plan,
E                       authorization_context=authorization_context,
E                       scope_snapshot=scope_context,
E                       
E                       provenance={"component": "AgentCore", "planner": "model_proposal", "task_profile": task_profile.to_dict(), "owner_budget": owner_budget.to_dict(), "model_requested_tools": list(model_requested_tools), "effective_tools": list(effective_tools), "execution_plan_fingerprint": derived_initial_plan.plan_fingerprint if derived_initial_plan is not None else "", "scope_identity_verified": resolved_scope_snapshot is not None},
E                       authorization_snapshot_factory=authorization_snapshot_factory,
E                   )
E                   if getattr(self, "_last_model_response", None):
E                       mission.progress["initial_model_response"] = dict(self._last_model_response)
E                   if derived_initial_plan is not None:
E                       # B3-C5-A part 2 (B3-H2): the Owner-direct mission binds its
E                       # derived canonical ExecutionPlan at creation, so the canonical
E                       # plan identity is fixed before the first slice executes and
E                       # every proof on the owner-direct path binds it (Owner Policy ->
E                       # Owner Budget -> Effective Tools -> canonical ExecutionPlan ->
E                       # Mission/Run binding -> Snapshot -> Action Identity -> Proof ->
E                       # Registry -> Handler). A mission whose legacy plan cannot
E                       # enter any canonical ExecutionPlan stays unbound and fails
E                       # closed at the slice gate (B3-H3). The binding never widens
E                       # anything: the plan is the trusted derivation from the Owner
E                       # budget, and the slice gate always re-derives ground truth.
E                       bind_execution_plan(mission, derived_initial_plan)
E                   mission.semantic_intent = NaturalLanguageUnderstanding().understand(instruction).to_dict()
E                   adaptive_knowledge = self.knowledge_retriever.retrieve_adaptive(instruction, required_evidence=("supporting evidence", "counter-evidence"), limit=5)
E                   mission.knowledge_context = list(adaptive_knowledge.get("results", ()))
E                   mission.progress["knowledge_retrieval"] = {key: value for key, value in adaptive_knowledge.items() if key != "results"}
E                   mission.strategy_state = StrategyState("initial_investigation", mission.objective).to_dict()
E                   if any(token in instruction.casefold() for token in ("investigate", "whether", "تحقق", "حقق", "حادث", "incident")):
E                       mission.hypotheses = [HypothesisState("H1", f"Primary explanation for: {mission.objective}", HypothesisStatus.ACTIVE, 0.5, provenance={"source": "owner_objective", "authority": None}).to_dict()]
E                   self.store.save(mission)
E                   if not run:
E                       return mission
E                   if plan.steps and plan.steps[0].action == "__planning_failure__":
E                       # Preserve the model's untrusted final text for presentation, but
E                       # do not execute a fabricated planning step or call the provider
E                       # repeatedly. Completion remains unavailable without evidence.
E                       return self.store.save(mission)
E                   # Every configured provider enters MissionRuntime. Providers that do
E                   # not advertise native tool calling use MissionRuntime's durable slice
E                   # planner; this is a compatibility mode inside the same engine, not a
E                   # second AgentTaskRuntime/core-engine execution path.
E                   capabilities = [getattr(provider, "capabilities", None) for provider in getattr(self.router, "providers", ())]
E                   if any(getattr(item, "native_chat", False) and getattr(item, "tool_calling", False) for item in capabilities):
E                       from .model_protocol import RouterNativeModel
E                       return runtime.run_model_loop(mission.mission_id, RouterNativeModel(self.router), tools=self._schemas(), max_turns=self.max_iterations)
E                   result = runtime.run_to_completion(mission.mission_id, max_slices=self.max_iterations)
E                   last_response = getattr(self, "_last_model_response", None)
E                   if isinstance(last_response, dict) and last_response.get("content"):
E                       result.progress["last_model_content"] = str(last_response["content"])
E                       result.progress["last_model_response"] = dict(last_response)
E                       self.store.save(result)
E                   # Text-only compatibility providers do not expose a native continuation
E                   # channel. A final interpretation is presentation-only: deterministic
E                   # verification has already decided the mission status.
E                   initial = result.progress.get("initial_model_response", {})
E                   if initial.get("tool_calls") and not result.progress.get("last_model_content"):
E                       try:
E                           final_response = self._ask(result.objective, result.observations[-1] if result.observations else None, policy_context=policy_context, request_id=result.request_id, conversation_id=result.mission_id)
E                           if final_response.get("content"):
E                               result.progress["last_model_content"] = str(final_response["content"])
E                               result.progress["last_model_response"] = dict(final_response)
E                               self.store.save(result)
E                       except Exception:
E                           pass
E                   return result

tests/test_mission_boundaries_not_caller_defined.py:199: AssertionError
___________ test_b1_6_forbidden_action_blocks_budget_authorized_tool ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_6_forbidden_action_blo0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7f90975a9010>

    def test_b1_6_forbidden_action_blocks_budget_authorized_tool(tmp_path, monkeypatch):
>       core, mission = _core(tmp_path, monkeypatch, ("watch",), scope_context={"owner_allowed_tools": ["watch"], "forbidden_actions": ["watch"]})
                        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_budget_authorization.py:134: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_owner_budget_authorization.py:47: in _core
    mission = core.run_owner_mission("objective", owner_session_token="stubbed-auth", run=False, scope_context=scope_context)
              ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7f90966a7770>
instruction = 'objective'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
        authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
        resolved_scope_snapshot = None
        if isinstance(scope_context, dict) and scope_context.get("scope_snapshot_id"):
            resolved_scope_snapshot = get_snapshot(scope_context["scope_snapshot_id"])
            if resolved_scope_snapshot is None:
                raise PermissionError("invalid_scope_context")
            authorization_context = AuthorizationContext(
                request_id=authorization_context.request_id,
                owner_evidence=authorization_context.owner_evidence,
                policy_snapshot=authorization_context.policy_snapshot,
                scope_snapshot=resolved_scope_snapshot,
                session_id=authorization_context.session_id,
            )
        # Session 85 (B3-H3/H4, Finding D closure): the client scope_snapshot
        # persistence surface is verified, not trusted. See
        # _verify_scope_identity: verification runs BEFORE the plan call, so a
        # rejected identifier never reaches the provider, the mission store,
        # the authorization snapshot, or any proof derivation.
        _verify_scope_identity(scope_context, resolved_scope_snapshot)
        # Session 87 (B3-H3/H4, Finding D containment): authorization snapshot
        # boundaries are Owner Policy territory and are never caller-defined.
        # The client-facing entrypoints sanitize these keys (Sessions 81/82/83);
        # this fail-closed guard closes the latent surface inside
        # run_owner_mission itself: a scope_context carrying any boundary key
        # is rejected BEFORE any planning, persistence, provider call, or
        # snapshot derivation. The snapshot boundaries below take their
        # restrictive policy defaults unconditionally.
        for boundary_key in _CALLER_BOUNDARY_KEYS:
            if isinstance(scope_context, dict) and boundary_key in scope_context:
>               raise PermissionError(f"authorization boundaries are not caller-defined: {boundary_key}")
E               PermissionError: authorization boundaries are not caller-defined: forbidden_actions

agent/agent_core.py:339: PermissionError
________________ test_b1_owner_budget_intersection_is_enforced _________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_b1_owner_budget_intersect0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7f9096f6e200>

    def test_b1_owner_budget_intersection_is_enforced(tmp_path, monkeypatch):
        """INV-SCOPE-2 enforced: the Owner declares owner_allowed_tools=["status"]
        while the model plans status+search. Only the intersection enters the
        authorization snapshot; the model plan can never widen the scope."""
        plan = _plan(("status", "search"))
        core = AgentCore(router=object(), store=MissionStore(Path(tmp_path) / "missions-core.sqlite3"))
        context = _owner_context(tmp_path, monkeypatch)
        core._auth = lambda instruction, owner_session_token, request_id: (context, "policy-context")
        core._plan = lambda objective, observation=None, **kwargs: plan
>       mission = core.run_owner_mission(
            "check the workspace",
            owner_session_token="stubbed-auth",
            run=False,
            scope_context={"owner_allowed_tools": ["status"], "forbidden_actions": []},
        )

tests/test_r1_closure_characterization.py:134: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7f9097005880>
instruction = 'check the workspace'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
        authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
        resolved_scope_snapshot = None
        if isinstance(scope_context, dict) and scope_context.get("scope_snapshot_id"):
            resolved_scope_snapshot = get_snapshot(scope_context["scope_snapshot_id"])
            if resolved_scope_snapshot is None:
                raise PermissionError("invalid_scope_context")
            authorization_context = AuthorizationContext(
                request_id=authorization_context.request_id,
                owner_evidence=authorization_context.owner_evidence,
                policy_snapshot=authorization_context.policy_snapshot,
                scope_snapshot=resolved_scope_snapshot,
                session_id=authorization_context.session_id,
            )
        # Session 85 (B3-H3/H4, Finding D closure): the client scope_snapshot
        # persistence surface is verified, not trusted. See
        # _verify_scope_identity: verification runs BEFORE the plan call, so a
        # rejected identifier never reaches the provider, the mission store,
        # the authorization snapshot, or any proof derivation.
        _verify_scope_identity(scope_context, resolved_scope_snapshot)
        # Session 87 (B3-H3/H4, Finding D containment): authorization snapshot
        # boundaries are Owner Policy territory and are never caller-defined.
        # The client-facing entrypoints sanitize these keys (Sessions 81/82/83);
        # this fail-closed guard closes the latent surface inside
        # run_owner_mission itself: a scope_context carrying any boundary key
        # is rejected BEFORE any planning, persistence, provider call, or
        # snapshot derivation. The snapshot boundaries below take their
        # restrictive policy defaults unconditionally.
        for boundary_key in _CALLER_BOUNDARY_KEYS:
            if isinstance(scope_context, dict) and boundary_key in scope_context:
>               raise PermissionError(f"authorization boundaries are not caller-defined: {boundary_key}")
E               PermissionError: authorization boundaries are not caller-defined: forbidden_actions

agent/agent_core.py:339: PermissionError
________ test_d_agentcore_snapshot_factory_mirrors_client_scope_context ________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_agentcore_snapshot_fact0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7f90970d0520>

    def test_d_agentcore_snapshot_factory_mirrors_client_scope_context(tmp_path, monkeypatch):
        """CURRENT BEHAVIOR: ``AgentCore.run_owner_mission`` builds the mission
        authorization snapshot directly from the client ``scope_context``:
        workspace root, target identity, scope tuple, network and credential
        boundaries all mirror the client payload (the criteria input was
        removed entirely by Session 84; the snapshot boundary surface remains
        the open Finding D unit).  (The tool allowlist
        itself comes from the model-planned steps - the Finding B overlap.)
    
        Invariant that the fix must enforce: the capability budget must
        originate from Owner Policy; client input may narrow it at most.
        """
        plan = _plan()
        core = AgentCore(router=object(), store=MissionStore(Path(tmp_path) / "missions-core.sqlite3"))
        context = _owner_context(tmp_path, monkeypatch)
        core._auth = lambda instruction, owner_session_token, request_id: (context, "policy-context")
        core._plan = lambda objective, observation=None, **kwargs: plan
    
        client_scope = {
            "workspace_root": "/client/chosen/root",
            "target_id": "client-target",
            "scope": ["workspace"],
            "allowed_networks": ["client.example"],
            "allowed_credentials": [],
        }
>       mission = core.run_owner_mission(
            "check the workspace",
            owner_session_token="stubbed-auth",
            scope_context=client_scope,
            run=False,
        )

tests/test_security_characterization.py:448: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

self = <agent.agent_core.AgentCore object at 0x7f9097006d50>
instruction = 'check the workspace'

    def run_owner_mission(self, instruction: str, *, owner_session_token: str, request_id: str | None = None, scope_context: dict[str, Any] | None = None, run: bool = True) -> Mission:
        request_id = request_id or uuid.uuid4().hex
        authorization_context, policy_context = self._auth(instruction, owner_session_token, request_id)
        resolved_scope_snapshot = None
        if isinstance(scope_context, dict) and scope_context.get("scope_snapshot_id"):
            resolved_scope_snapshot = get_snapshot(scope_context["scope_snapshot_id"])
            if resolved_scope_snapshot is None:
                raise PermissionError("invalid_scope_context")
            authorization_context = AuthorizationContext(
                request_id=authorization_context.request_id,
                owner_evidence=authorization_context.owner_evidence,
                policy_snapshot=authorization_context.policy_snapshot,
                scope_snapshot=resolved_scope_snapshot,
                session_id=authorization_context.session_id,
            )
        # Session 85 (B3-H3/H4, Finding D closure): the client scope_snapshot
        # persistence surface is verified, not trusted. See
        # _verify_scope_identity: verification runs BEFORE the plan call, so a
        # rejected identifier never reaches the provider, the mission store,
        # the authorization snapshot, or any proof derivation.
        _verify_scope_identity(scope_context, resolved_scope_snapshot)
        # Session 87 (B3-H3/H4, Finding D containment): authorization snapshot
        # boundaries are Owner Policy territory and are never caller-defined.
        # The client-facing entrypoints sanitize these keys (Sessions 81/82/83);
        # this fail-closed guard closes the latent surface inside
        # run_owner_mission itself: a scope_context carrying any boundary key
        # is rejected BEFORE any planning, persistence, provider call, or
        # snapshot derivation. The snapshot boundaries below take their
        # restrictive policy defaults unconditionally.
        for boundary_key in _CALLER_BOUNDARY_KEYS:
            if isinstance(scope_context, dict) and boundary_key in scope_context:
>               raise PermissionError(f"authorization boundaries are not caller-defined: {boundary_key}")
E               PermissionError: authorization boundaries are not caller-defined: workspace_root

agent/agent_core.py:339: PermissionError
=========================== short test summary info ============================
FAILED tests/test_mission_boundaries_not_caller_defined.py::test_bridge_factory_clean_context_defaults - AttributeError: 'types.SimpleNamespace' object has no attribute 'progress'
FAILED tests/test_mission_boundaries_not_caller_defined.py::test_drift_guard_no_caller_boundary_reads_in_run_owner_mission - assert 'scope_context or {}).get("' not in '    def run...urn result\n'
  
  'scope_context or {}).get("' is contained here:
    ty = str((scope_context or {}).get("target_id") or "local-workspace")
  ?           ++++++++++++++++++++++++++
            # Session 87: the workspace boundary is a policy default, never caller-defined.
            workspace_root = str(Path.cwd().resolve())
            # INV-SCOPE-2 (B-1 closure): the authorized tool scope is the Owner
            # budget intersected with the model request. The model plan can only
            # narrow the budget; it can never mint, widen, or redefine authority.
            owner_budget = OwnerAuthorizedToolBudget.from_owner_declaration(
                scope_context,
                policy_version=str(getattr(authorization_context.policy_snapshot, "policy_version", "owner-policy")),
                owner_approval=authorization_context.owner_evidence.proof_fingerprint,
            )
            model_requested_tools = tuple(step.action for step in plan.steps if step.action != "__planning_failure__")
            # B3-C4B (sections 7 and 16): the legacy Plan/PlanStep representation
            # reaches executable authority only through the compatibility
            # adapter: PlanStep -> validated ActionIntent ->
            # derive_execution_plan(owner_budget, action_intents). The Owner
            # budget is the only tool-authority source; the derived effective
            # tools are the tool names of the derived ExecutionPlan, so the
            # snapshot allowlist corresponds exactly to the derived plan. The
            # model can only narrow; it can never add, widen, or mint tools.
            from security.execution_plan_runtime import bind_execution_plan, legacy_plan_effective_tools
            effective_tools, derived_initial_plan = legacy_plan_effective_tools(owner_budget, plan, request_id=request_id)
            if not set(effective_tools) <= set(owner_budget.intersect(model_requested_tools)):
                raise PermissionError("derived execution plan widened the Owner budget intersection (INV-C4-4)")
    
            def authorization_snapshot_factory(created_mission: Mission) -> MissionAuthorizationSnapshot:
                return MissionAuthorizationSnapshot.create(
                    owner_identity=created_mission.owner_identity_ref,
                    mission_id=created_mission.mission_id,
                    target_identity=target_identity,
                    scope=("workspace",),
                    allowed_actions=effective_tools,
                    forbidden_actions=(),
                    allowed_tools=effective_tools,
                    time_window={"timezone": "UTC"},
                    max_duration=max(60, created_mission.max_iterations * 60),
                    rate_limits={tool: 1 for tool in effective_tools},
                    network_boundary={"allowed": ()},
                    data_boundary={"allowed": (target_identity,)},
                    credential_boundary={"allowed": ()},
                    workspace_boundary={"root": workspace_root},
                    policy_version=str(getattr(authorization_context.policy_snapshot, "policy_version", "owner-policy")),
                    owner_approval=authorization_context.owner_evidence.proof_fingerprint,
                    expires_at=authorization_context.owner_evidence.expires_at,
                )
            mission = runtime.create_from_owner_instruction(
                instruction,
                plan,
                authorization_context=authorization_context,
                scope_snapshot=scope_context,
                
                provenance={"component": "AgentCore", "planner": "model_proposal", "task_profile": task_profile.to_dict(), "owner_budget": owner_budget.to_dict(), "model_requested_tools": list(model_requested_tools), "effective_tools": list(effective_tools), "execution_plan_fingerprint": derived_initial_plan.plan_fingerprint if derived_initial_plan is not None else "", "scope_identity_verified": resolved_scope_snapshot is not None},
                authorization_snapshot_factory=authorization_snapshot_factory,
            )
            if getattr(self, "_last_model_response", None):
                mission.progress["initial_model_response"] = dict(self._last_model_response)
            if derived_initial_plan is not None:
                # B3-C5-A part 2 (B3-H2): the Owner-direct mission binds its
                # derived canonical ExecutionPlan at creation, so the canonical
                # plan identity is fixed before the first slice executes and
                # every proof on the owner-direct path binds it (Owner Policy ->
                # Owner Budget -> Effective Tools -> canonical ExecutionPlan ->
                # Mission/Run binding -> Snapshot -> Action Identity -> Proof ->
                # Registry -> Handler). A mission whose legacy plan cannot
                # enter any canonical ExecutionPlan stays unbound and fails
                # closed at the slice gate (B3-H3). The binding never widens
                # anything: the plan is the trusted derivation from the Owner
                # budget, and the slice gate always re-derives ground truth.
                bind_execution_plan(mission, derived_initial_plan)
            mission.semantic_intent = NaturalLanguageUnderstanding().understand(instruction).to_dict()
            adaptive_knowledge = self.knowledge_retriever.retrieve_adaptive(instruction, required_evidence=("supporting evidence", "counter-evidence"), limit=5)
            mission.knowledge_context = list(adaptive_knowledge.get("results", ()))
            mission.progress["knowledge_retrieval"] = {key: value for key, value in adaptive_knowledge.items() if key != "results"}
            mission.strategy_state = StrategyState("initial_investigation", mission.objective).to_dict()
            if any(token in instruction.casefold() for token in ("investigate", "whether", "تحقق", "حقق", "حادث", "incident")):
                mission.hypotheses = [HypothesisState("H1", f"Primary explanation for: {mission.objective}", HypothesisStatus.ACTIVE, 0.5, provenance={"source": "owner_objective", "authority": None}).to_dict()]
            self.store.save(mission)
            if not run:
                return mission
            if plan.steps and plan.steps[0].action == "__planning_failure__":
                # Preserve the model's untrusted final text for presentation, but
                # do not execute a fabricated planning step or call the provider
                # repeatedly. Completion remains unavailable without evidence.
                return self.store.save(mission)
            # Every configured provider enters MissionRuntime. Providers that do
            # not advertise native tool calling use MissionRuntime's durable slice
            # planner; this is a compatibility mode inside the same engine, not a
            # second AgentTaskRuntime/core-engine execution path.
            capabilities = [getattr(provider, "capabilities", None) for provider in getattr(self.router, "providers", ())]
            if any(getattr(item, "native_chat", False) and getattr(item, "tool_calling", False) for item in capabilities):
                from .model_protocol import RouterNativeModel
                return runtime.run_model_loop(mission.mission_id, RouterNativeModel(self.router), tools=self._schemas(), max_turns=self.max_iterations)
            result = runtime.run_to_completion(mission.mission_id, max_slices=self.max_iterations)
            last_response = getattr(self, "_last_model_response", None)
            if isinstance(last_response, dict) and last_response.get("content"):
                result.progress["last_model_content"] = str(last_response["content"])
                result.progress["last_model_response"] = dict(last_response)
                self.store.save(result)
            # Text-only compatibility providers do not expose a native continuation
            # channel. A final interpretation is presentation-only: deterministic
            # verification has already decided the mission status.
            initial = result.progress.get("initial_model_response", {})
            if initial.get("tool_calls") and not result.progress.get("last_model_content"):
                try:
                    final_response = self._ask(result.objective, result.observations[-1] if result.observations else None, policy_context=policy_context, request_id=result.request_id, conversation_id=result.mission_id)
                    if final_response.get("content"):
                        result.progress["last_model_content"] = str(final_response["content"])
                        result.progress["last_model_response"] = dict(final_response)
                        self.store.save(result)
                except Exception:
                    pass
            return result
FAILED tests/test_owner_budget_authorization.py::test_b1_6_forbidden_action_blocks_budget_authorized_tool - PermissionError: authorization boundaries are not caller-defined: forbidden_actions
FAILED tests/test_r1_closure_characterization.py::test_b1_owner_budget_intersection_is_enforced - PermissionError: authorization boundaries are not caller-defined: forbidden_actions
FAILED tests/test_security_characterization.py::test_d_agentcore_snapshot_factory_mirrors_client_scope_context - PermissionError: authorization boundaries are not caller-defined: workspace_root
5 failed, 2032 passed, 2 skipped in 44.24s
