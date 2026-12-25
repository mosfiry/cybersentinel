# CI run e86eb89dbe86
result: FAILURE

## pytest failed (exit 1)
........................................................................ [  3%]
........................................................................ [  7%]
........................................................................ [ 10%]
........................................................................ [ 14%]
........................................................................ [ 18%]
........................................................................ [ 21%]
........................................................................ [ 25%]
........................................................................ [ 29%]
........................................................................ [ 32%]
........................................................................ [ 36%]
........................................................................ [ 40%]
........................................................................ [ 43%]
........................................................................ [ 47%]
........................................................................ [ 50%]
........................................................................ [ 54%]
...............F........................................................ [ 58%]
........................................................................ [ 61%]
........................................................................ [ 65%]
........................................................................ [ 69%]
..................s..................................................... [ 72%]
.............s.......................................................... [ 76%]
........................................................................ [ 80%]
..................................FFF................................... [ 83%]
........................................................................ [ 87%]
........................................................................ [ 91%]
........................................................................ [ 94%]
........................................................................ [ 98%]
.................................                                        [100%]
=================================== FAILURES ===================================
_________ test_bridge_plan_criteria_inert_never_mint_mission_criteria __________

isolated_dbs = PosixPath('/tmp/pytest-of-runner/pytest-0/test_bridge_plan_criteria_iner0')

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
>       mission = bridge_mod._handle_client_plan_mission(payload, mission_service=service, snapshot_factory=factory)
                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_mission_completion_criteria_not_caller_minted.py:106: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

payload = {'objective': 'plan criteria probe', 'plan': {'completion_criteria': [{'check': 'runtime', 'criterion_id': 'trivial', ...', 'objective': 'check status', 'step_id': 's1'}], 'version': 1}, 'scope_context': {'owner_allowed_tools': ['status']}}

    def _handle_client_plan_mission(payload: dict, *, mission_service, snapshot_factory):
        """B3-H3/H4 (Session 82, Finding D containment): the direct bridge
        mission-creation path runs the SAME shared client authority-input firewall
        as the canonical chat path, BEFORE any plan parsing, snapshot derivation,
        or mission persistence:
    
        - completion_criteria is never a client input: the deterministic
          GoalVerification contract derives from the mission contract. A
          client-supplied value is rejected outright; when the payload is clean
          the mission keeps Mission.create's default empty criteria, identical to
          every mission created without it.
        - scope_context may only carry the narrowing-only Owner declaration
          (owner_allowed_tools) plus identifier keys resolved against Owner-minted
          scope state downstream. Any boundary or authority-shaped key
          (workspace_root, allowed_networks, allowed_credentials,
          forbidden_actions, scope, ...) is rejected fail-closed: the snapshot
          trust boundaries are Owner Policy territory, never this client's own
          inputs. With a clean payload the snapshot boundaries take their
          restrictive defaults (cwd workspace root, empty network/credential
          allowances).
        """
        # Shared firewall: this is the exact sanitizer the canonical chat path
        # uses (Session 81); importing it keeps one authority-input contract for
        # every client-facing mission-creation entrypoint.
        sanitized_scope_context = _sanitize_chat_mission_inputs(payload)
        objective = str(payload.get("objective") or payload.get("text") or "").strip()
        if not objective:
            raise ValueError("objective_required")
        raw_plan = payload["plan"]
        raw_steps = raw_plan.get("steps", [])
        steps = tuple(PlanStep(step_id=str(item["step_id"]), objective=str(item.get("objective", item["step_id"])), prerequisites=tuple(item.get("prerequisites", ())), action=str(item.get("action", "")), expected_observation=str(item.get("expected_observation", "")), authorization_requirement=str(item.get("authorization_requirement", "owner")), scope_requirement=str(item.get("scope_requirement", "")), retry_policy=dict(item.get("retry_policy", {})), verification=tuple(item.get("verification", ()))) for item in raw_steps)
        plan = Plan(version=int(raw_plan.get("version", 1)), objective=objective, assumptions=tuple(raw_plan.get("assumptions", ())), steps=steps, dependencies=tuple(raw_plan.get("dependencies", ())), completion_criteria=tuple(raw_plan.get("completion_criteria", ())), risk=str(raw_plan.get("risk", "unknown")), created_from=str(raw_plan.get("created_from", "api")))
        owner_identity = "owner-password-session"
        mission = mission_service.create_mission(
            objective,
            objective,
            plan,
            owner_identity_ref=owner_identity,
            scope_snapshot=sanitized_scope_context,
>           authorization_snapshot_factory=snapshot_factory(owner_identity, sanitized_scope_context),
                                           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
        )
E       TypeError: Handler._mission_snapshot_factory.<locals>.factory() takes 1 positional argument but 2 were given

bridge.py:80: TypeError
__________ test_d_client_scope_and_criteria_become_mission_authority ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_client_scope_and_criter0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7fd1719d5cc0>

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

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_client_scope_and_criter0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7fd1719d5cc0>
runtime = <agent.mission_runtime.MissionRuntime object at 0x7fd1714ce3f0>
scope = {'allowed_targets': ['client-target'], 'target_id': 'client-target'}
criteria = [{'criterion_id': 'client-criterion', 'required': True}]

    def _client_mission(tmp_path, monkeypatch, runtime, scope, criteria):
        from security.authorization_context import AuthorizationContext  # noqa: F401
    
        context = _owner_context(tmp_path, monkeypatch)
>       return runtime.create_from_owner_instruction(
            "client supplied objective",
            _plan(),
            authorization_context=context,
            scope_snapshot=scope,
            completion_criteria=criteria,
        )
E       TypeError: MissionRuntime.create_from_owner_instruction() got an unexpected keyword argument 'completion_criteria'

tests/test_security_characterization.py:348: TypeError
_____________ test_d_client_allowed_targets_govern_scope_boundary ______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_client_allowed_targets_0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7fd171737150>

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

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_client_allowed_targets_0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7fd171737150>
runtime = <agent.mission_runtime.MissionRuntime object at 0x7fd1714ce5d0>
scope = {'allowed_targets': ['client-target'], 'target_id': 'client-target'}
criteria = [{'criterion_id': 'client-criterion'}]

    def _client_mission(tmp_path, monkeypatch, runtime, scope, criteria):
        from security.authorization_context import AuthorizationContext  # noqa: F401
    
        context = _owner_context(tmp_path, monkeypatch)
>       return runtime.create_from_owner_instruction(
            "client supplied objective",
            _plan(),
            authorization_context=context,
            scope_snapshot=scope,
            completion_criteria=criteria,
        )
E       TypeError: MissionRuntime.create_from_owner_instruction() got an unexpected keyword argument 'completion_criteria'

tests/test_security_characterization.py:348: TypeError
________ test_d_agentcore_snapshot_factory_mirrors_client_scope_context ________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_d_agentcore_snapshot_fact0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7fd173550830>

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
        core._auth = lambda instruction, owner_session_token, request_id: (context, "policy-context")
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
E       TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'completion_criteria'

tests/test_security_characterization.py:447: TypeError
=========================== short test summary info ============================
FAILED tests/test_owner_mission_completion_criteria_not_caller_minted.py::test_bridge_plan_criteria_inert_never_mint_mission_criteria - TypeError: Handler._mission_snapshot_factory.<locals>.factory() takes 1 positional argument but 2 were given
FAILED tests/test_security_characterization.py::test_d_client_scope_and_criteria_become_mission_authority - TypeError: MissionRuntime.create_from_owner_instruction() got an unexpected keyword argument 'completion_criteria'
FAILED tests/test_security_characterization.py::test_d_client_allowed_targets_govern_scope_boundary - TypeError: MissionRuntime.create_from_owner_instruction() got an unexpected keyword argument 'completion_criteria'
FAILED tests/test_security_characterization.py::test_d_agentcore_snapshot_factory_mirrors_client_scope_context - TypeError: AgentCore.run_owner_mission() got an unexpected keyword argument 'completion_criteria'
4 failed, 1971 passed, 2 skipped in 38.40s
