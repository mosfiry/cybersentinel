# CI run cf88c4e9ba93
result: FAILURE

## pytest failed
            # B3-C5 second-pass attacker review (Session 58): the request
            # identity is a mandatory binding field. An empty request_id made
            # the request comparison in validate_against_mission vacuous for
            # missions created without one (Mission.create defaults
            # request_id=""), the same vacuity class Session 57 closed for
            # run_id. Fail closed at derivation (after the snapshot
            # classification so the established rejection taxonomy keeps
            # precedence): no MISSION_BOUND proof is ever minted without a
            # live request identity.
            if not str(request_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
            # B3-C5 second-pass attacker review (Session 59): the live
            # execution run identity is a mandatory binding field at the
            # derivation layer itself. Session 57 closed the boundary call
            # sites and Session 58 closed request identity here, but this
            # method still minted a MISSION_BOUND proof with run_id="" for
            # any direct caller, and the run comparisons in verify() (skipped
            # when the caller passes run_id=None) and
            # validate_against_mission (vacuous when both sides are empty)
            # never caught it. Fail closed at the deepest layer, after the
            # snapshot classification so the established rejection taxonomy
            # keeps precedence: no MISSION_BOUND proof is ever minted without
            # a live execution run identity.
            if not str(run_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty execution run identity")
    
            # B3-C5 second-pass attacker review (Session 64): the tool-call
            # identity is the last mandatory binding field of the same
            # vacuity class Sessions 58/59 closed for request/run identity.
            # derive() still minted a MISSION_BOUND proof with
            # tool_call_id="" for any direct caller, and verify() never
            # compared tool_call_id unless the caller supplied one (the
            # registry boundary passes tool_call_id=None), so the binding was
            # carried in the signed payload but enforced nowhere: a captured
            # or resigned proof could execute without ever matching its tool
            # call, and an empty-tool-call proof was structurally valid. Fail
            # closed at the deepest layer, after the snapshot classification
            # so the established rejection taxonomy keeps precedence: no
            # MISSION_BOUND proof is ever minted without a live tool-call
            # identity. OWNER_DIRECT is structurally untouched (its branch
            # never checks tool-call identity, by design).
            if not str(tool_call_id or "").strip():
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty tool-call identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty tool-call identity

security/execution_proof.py:340: ExecutionProofError
___________ test_r1c5_plan_mutation_invalidates_mission_bound_proof ____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_r1c5_plan_mutation_invali0')

    def test_r1c5_plan_mutation_invalidates_mission_bound_proof(tmp_path):
        """CURRENT DEFENSE: an ExecutionAuthorizationProof derived against the
        live mission (status, lifecycle revision, plan fingerprint, scope,
        snapshot hash) validates before execution and is invalidated by a plan
        mutation after derivation (INV-EXEC-2 / TOCTOU bound).
    
        Invariant the R1 fix must preserve: authorization artifacts are bound
        to the exact plan; replanning requires re-authorization.
        """
        runtime = _runtime(tmp_path)
        mission = runtime.create("request", "objective", _plan(("status",)), request_id="req-c5")
        assert mission.status is MissionStatus.READY
        # Session 59: mission-bound proofs are run-bound; give the fixture
        # mission a live run identity and derive against it.
        mission.progress["model_run_id"] = "run-c5"
        snapshot = MissionAuthorizationSnapshot.from_dict(dict(mission.authorization_snapshot))
>       proof = ExecutionAuthorizationProof.derive(
            mission_id=mission.mission_id,
            request_id=mission.request_id,
            tool="status",
            argument=None,
            snapshot=snapshot,
            mission_status=mission.status.value,
            lifecycle_revision=len(mission.transitions),
            plan_hash=mission.plan.fingerprint,
            run_id="run-c5",
            execution_class="MISSION_BOUND",
        )

tests/test_r1_intent_characterization.py:363: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

cls = <class 'security.execution_proof.ExecutionAuthorizationProof'>

    @classmethod
    def derive(cls, *, mission_id: str, request_id: str, tool: str, argument: Any, snapshot: MissionAuthorizationSnapshot | None = None, decision: Any = None, tool_call_id: str = "", run_id: str = "", plan_hash: str = "", scope: Any = None, mission_status: str = "", lifecycle_revision: int = 0, policy_fingerprint: str = "", ttl_seconds: int = PROOF_TTL_SECONDS, at: str | None = None, execution_class: str = "MISSION_BOUND") -> "ExecutionAuthorizationProof":
        """Derive a proof for exactly one execution. Never creates authority.
    
        The execution class is explicit and determines the required bindings:
    
        - MISSION_BOUND: mission identity, request identity, mission lifecycle
          status and revision, the plan fingerprint, the scope fingerprint and
          the typed Owner-minted MissionAuthorizationSnapshot (embedded for
          boundary re-validation) are all mandatory. The AuthorizationDecision
          is bound when one exists.
        - OWNER_DIRECT: the owner-authenticated non-mission execution class
          (chat / task paths). The typed AuthorizationDecision that authorized
          the execution and its request identity are mandatory; the decision
          signature and policy fingerprint are bound canonically.
        """
        klass = str(execution_class)
        if klass not in {item.value for item in ExecutionClass}:
            raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, f"unknown execution class {klass}")
        moment = _parse(at or _now())
        decision_fingerprint = ""
        effective_policy_fingerprint = str(policy_fingerprint or "")
        if decision is not None:
            from security.authorization_context import AuthorizationDecision
            if not isinstance(decision, AuthorizationDecision):
                raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, "execution proof requires a typed AuthorizationDecision")
            if not decision.is_valid_for(tool, argument, request_id):
                raise ExecutionProofError(RejectionCode.PROOF_BINDING_MISMATCH.value, "authorization decision does not match tool, arguments, or request")
            decision_fingerprint = decision.decision_signature
            effective_policy_fingerprint = decision.policy_fingerprint
        if klass == ExecutionClass.MISSION_BOUND.value:
            if not isinstance(snapshot, MissionAuthorizationSnapshot):
                raise ExecutionProofError(RejectionCode.SNAPSHOT_INVALID.value, "mission-bound proof requires a typed MissionAuthorizationSnapshot")
            if not str(mission_id):
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof requires mission identity")
            if not str(mission_status):
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof requires mission lifecycle status")
            if not str(plan_hash or ""):
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof requires the mission plan fingerprint")
            if not snapshot.is_active(at=at):
                raise ExecutionProofError(RejectionCode.SNAPSHOT_EXPIRED.value, "authorization snapshot expired or not active")
            if tool in snapshot.forbidden_actions:
                raise ExecutionProofError(RejectionCode.FORBIDDEN_ACTION.value, f"tool {tool} is forbidden by authorization snapshot")
            if tool not in snapshot.allowed_tools or tool not in snapshot.allowed_actions:
                raise ExecutionProofError(RejectionCode.TOOL_NOT_ALLOWED.value, f"tool {tool} outside authorization snapshot allowlist")
            # B3-C5 second-pass attacker review (Session 58): the request
            # identity is a mandatory binding field. An empty request_id made
            # the request comparison in validate_against_mission vacuous for
            # missions created without one (Mission.create defaults
            # request_id=""), the same vacuity class Session 57 closed for
            # run_id. Fail closed at derivation (after the snapshot
            # classification so the established rejection taxonomy keeps
            # precedence): no MISSION_BOUND proof is ever minted without a
            # live request identity.
            if not str(request_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
            # B3-C5 second-pass attacker review (Session 59): the live
            # execution run identity is a mandatory binding field at the
            # derivation layer itself. Session 57 closed the boundary call
            # sites and Session 58 closed request identity here, but this
            # method still minted a MISSION_BOUND proof with run_id="" for
            # any direct caller, and the run comparisons in verify() (skipped
            # when the caller passes run_id=None) and
            # validate_against_mission (vacuous when both sides are empty)
            # never caught it. Fail closed at the deepest layer, after the
            # snapshot classification so the established rejection taxonomy
            # keeps precedence: no MISSION_BOUND proof is ever minted without
            # a live execution run identity.
            if not str(run_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty execution run identity")
    
            # B3-C5 second-pass attacker review (Session 64): the tool-call
            # identity is the last mandatory binding field of the same
            # vacuity class Sessions 58/59 closed for request/run identity.
            # derive() still minted a MISSION_BOUND proof with
            # tool_call_id="" for any direct caller, and verify() never
            # compared tool_call_id unless the caller supplied one (the
            # registry boundary passes tool_call_id=None), so the binding was
            # carried in the signed payload but enforced nowhere: a captured
            # or resigned proof could execute without ever matching its tool
            # call, and an empty-tool-call proof was structurally valid. Fail
            # closed at the deepest layer, after the snapshot classification
            # so the established rejection taxonomy keeps precedence: no
            # MISSION_BOUND proof is ever minted without a live tool-call
            # identity. OWNER_DIRECT is structurally untouched (its branch
            # never checks tool-call identity, by design).
            if not str(tool_call_id or "").strip():
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty tool-call identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty tool-call identity

security/execution_proof.py:340: ExecutionProofError
_______________ test_owner_direct_branch_structurally_untouched ________________

    def test_owner_direct_branch_structurally_untouched():
        # OWNER_DIRECT derive with no tool_call_id kwarg at all still mints.
>       from runtime_authorization import make_test_decision
E       ImportError: cannot import name 'make_test_decision' from 'runtime_authorization' (/home/runner/work/cybersentinel/cybersentinel/tests/runtime_authorization.py). Did you mean: 'make_test_snapshot'?

tests/test_tool_call_binding_fail_closed.py:128: ImportError
__________ test_validate_against_mission_untouched_for_live_tool_call __________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_validate_against_mission_1')

    def test_validate_against_mission_untouched_for_live_tool_call(tmp_path):
        mission = _mission(_runtime(tmp_path))
        proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission))
        ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, mission)
>       assert ok, (reason, code)
E       AssertionError: ('execution proof belongs to another execution run', 'RUN_MISMATCH')
E       assert False

tests/test_tool_call_binding_fail_closed.py:184: AssertionError
____________________ test_boundary_derive_end_to_end_green _____________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_boundary_derive_end_to_en0')

    def test_boundary_derive_end_to_end_green(tmp_path):
        mission = _mission(_runtime(tmp_path))
>       proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_64")
                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_tool_call_binding_fail_closed.py:189: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

mission = Mission(mission_id='850ab5bb3e9142f2a79da95be3688938', owner_request='request', objective='objective', status=<Mission...overy_events=[], semantic_intent={}, integrity_hash='874e4927a04e45923a6d9f1db6a08c39b0eae9c7450f2dc0d9d10306e53500dd')

    @staticmethod
    def derive(mission: Any, *, tool: str, argument: Any, decision: Any = None, tool_call_id: str = "", plan_hash: str | None = None, scope: Any = None) -> ExecutionAuthorizationProof:
        """Derive the MISSION_BOUND proof for exactly one execution.
    
        All bindings come from the live Mission object and the Owner-minted
        snapshot; none of them can be supplied by model output. B3-C5: the
        live execution run identity (model_run_id / execution_run_id) is
        bound into the proof, so a proof issued for one run can never be
        reused in another run.
        """
        snapshot = MissionAuthorizationSnapshot.from_dict(dict(mission.authorization_snapshot or {}))
        progress = getattr(mission, "progress", None)
        live_run = str((progress.get("model_run_id") if isinstance(progress, dict) else "") or ((progress.get("execution_run_id") if isinstance(progress, dict) else "")) or "")
        # B3-C5 second-pass attacker review (Session 57): fail closed at the
        # generation side of the cross-run contract. An empty run binding
        # makes the run comparison in validate_against_mission vacuous
        # (both sides empty), so no MISSION_BOUND proof may ever be minted
        # without a live execution run identity.
        if not live_run.strip():
>           raise ExecutionProofError(
                RejectionCode.PROOF_INCOMPLETE.value,
                "mission-bound proof derivation requires a live execution run identity (model_run_id or execution_run_id)",
            )
E           security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a live execution run identity (model_run_id or execution_run_id)

security/execution_boundary.py:54: ExecutionProofError
________________ test_tool_call_binding_proof_layer_drift_guard ________________

    def test_tool_call_binding_proof_layer_drift_guard():
        src = inspect.getsource(ep_module)
        # Both anchors exist exactly once.
        assert src.count("mission-bound proof derivation requires a non-empty tool-call identity") == 1
        assert src.count("mission-bound proof is missing its tool-call identity") == 1
        # The S58/S59 anchors are still present exactly once (no regressions).
        assert src.count("requires a non-empty execution run identity") == 1
>       assert src.count("is missing its execution run identity") == 1
E       assert 2 == 1
E        +  where 2 = <built-in method count of str object at 0x630d4cb6fd00>('is missing its execution run identity')
E        +    where <built-in method count of str object at 0x630d4cb6fd00> = 'from __future__ import annotations\n\n"""Proof-carrying execution boundary.\n\nAn ExecutionAuthorizationProof is DERI...\n    "canonical_execution_fingerprint",\n    "canonical_mission_plan_identity",\n    "classify_snapshot_reason",\n]\n'.count

tests/test_tool_call_binding_fail_closed.py:202: AssertionError
_______________ test_run_project_tests_is_bounded_and_not_shell ________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_run_project_tests_is_boun0')

    def test_run_project_tests_is_bounded_and_not_shell(tmp_path):
        # The registry no longer mints a compatibility authorization snapshot: a
        # governed workspace, a real Owner mission authorization snapshot and an
        # execution proof derived from that snapshot are required. Argument
        # escape ("../") is rejected even with its own correctly-derived proof,
        # because the proof binds the exact arguments and cannot widen them.
        from datetime import datetime, timedelta, timezone
    
        from security.execution_proof import ExecutionAuthorizationProof
        from security.mission_authorization import MissionAuthorizationSnapshot
        from workspace import Workspace
    
        now = datetime.now(timezone.utc)
        snapshot = MissionAuthorizationSnapshot.create(
            owner_identity="owner-proof",
            mission_id="m1",
            target_identity="target-1",
            scope=["workspace"],
            allowed_actions=["run_project_tests"],
            forbidden_actions=[],
            allowed_tools=["run_project_tests"],
            time_window={"timezone": "UTC"},
            max_duration=600,
            rate_limits={"run_project_tests": 1},
            network_boundary={"allowed": []},
            data_boundary={"allowed": ["target-1"]},
            credential_boundary={"allowed": []},
            workspace_boundary={"root": str(tmp_path)},
            policy_version="policy-v1",
            owner_approval="approval",
            created_at=now.isoformat(),
            expires_at=(now + timedelta(minutes=10)).isoformat(),
        )
        workspace = Workspace(tmp_path, authorization_snapshot=snapshot)
>       proof = ExecutionAuthorizationProof.derive(mission_id="m1", request_id="req-1", tool="run_project_tests", argument=".", snapshot=snapshot, run_id="run-1", plan_hash="test-plan", mission_status="READY", lifecycle_revision=0)
                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_v45_adversarial.py:98: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

cls = <class 'security.execution_proof.ExecutionAuthorizationProof'>

    @classmethod
    def derive(cls, *, mission_id: str, request_id: str, tool: str, argument: Any, snapshot: MissionAuthorizationSnapshot | None = None, decision: Any = None, tool_call_id: str = "", run_id: str = "", plan_hash: str = "", scope: Any = None, mission_status: str = "", lifecycle_revision: int = 0, policy_fingerprint: str = "", ttl_seconds: int = PROOF_TTL_SECONDS, at: str | None = None, execution_class: str = "MISSION_BOUND") -> "ExecutionAuthorizationProof":
        """Derive a proof for exactly one execution. Never creates authority.
    
        The execution class is explicit and determines the required bindings:
    
        - MISSION_BOUND: mission identity, request identity, mission lifecycle
          status and revision, the plan fingerprint, the scope fingerprint and
          the typed Owner-minted MissionAuthorizationSnapshot (embedded for
          boundary re-validation) are all mandatory. The AuthorizationDecision
          is bound when one exists.
        - OWNER_DIRECT: the owner-authenticated non-mission execution class
          (chat / task paths). The typed AuthorizationDecision that authorized
          the execution and its request identity are mandatory; the decision
          signature and policy fingerprint are bound canonically.
        """
        klass = str(execution_class)
        if klass not in {item.value for item in ExecutionClass}:
            raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, f"unknown execution class {klass}")
        moment = _parse(at or _now())
        decision_fingerprint = ""
        effective_policy_fingerprint = str(policy_fingerprint or "")
        if decision is not None:
            from security.authorization_context import AuthorizationDecision
            if not isinstance(decision, AuthorizationDecision):
                raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, "execution proof requires a typed AuthorizationDecision")
            if not decision.is_valid_for(tool, argument, request_id):
                raise ExecutionProofError(RejectionCode.PROOF_BINDING_MISMATCH.value, "authorization decision does not match tool, arguments, or request")
            decision_fingerprint = decision.decision_signature
            effective_policy_fingerprint = decision.policy_fingerprint
        if klass == ExecutionClass.MISSION_BOUND.value:
            if not isinstance(snapshot, MissionAuthorizationSnapshot):
                raise ExecutionProofError(RejectionCode.SNAPSHOT_INVALID.value, "mission-bound proof requires a typed MissionAuthorizationSnapshot")
            if not str(mission_id):
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof requires mission identity")
            if not str(mission_status):
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof requires mission lifecycle status")
            if not str(plan_hash or ""):
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof requires the mission plan fingerprint")
            if not snapshot.is_active(at=at):
                raise ExecutionProofError(RejectionCode.SNAPSHOT_EXPIRED.value, "authorization snapshot expired or not active")
            if tool in snapshot.forbidden_actions:
                raise ExecutionProofError(RejectionCode.FORBIDDEN_ACTION.value, f"tool {tool} is forbidden by authorization snapshot")
            if tool not in snapshot.allowed_tools or tool not in snapshot.allowed_actions:
                raise ExecutionProofError(RejectionCode.TOOL_NOT_ALLOWED.value, f"tool {tool} outside authorization snapshot allowlist")
            # B3-C5 second-pass attacker review (Session 58): the request
            # identity is a mandatory binding field. An empty request_id made
            # the request comparison in validate_against_mission vacuous for
            # missions created without one (Mission.create defaults
            # request_id=""), the same vacuity class Session 57 closed for
            # run_id. Fail closed at derivation (after the snapshot
            # classification so the established rejection taxonomy keeps
            # precedence): no MISSION_BOUND proof is ever minted without a
            # live request identity.
            if not str(request_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
            # B3-C5 second-pass attacker review (Session 59): the live
            # execution run identity is a mandatory binding field at the
            # derivation layer itself. Session 57 closed the boundary call
            # sites and Session 58 closed request identity here, but this
            # method still minted a MISSION_BOUND proof with run_id="" for
            # any direct caller, and the run comparisons in verify() (skipped
            # when the caller passes run_id=None) and
            # validate_against_mission (vacuous when both sides are empty)
            # never caught it. Fail closed at the deepest layer, after the
            # snapshot classification so the established rejection taxonomy
            # keeps precedence: no MISSION_BOUND proof is ever minted without
            # a live execution run identity.
            if not str(run_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty execution run identity")
    
            # B3-C5 second-pass attacker review (Session 64): the tool-call
            # identity is the last mandatory binding field of the same
            # vacuity class Sessions 58/59 closed for request/run identity.
            # derive() still minted a MISSION_BOUND proof with
            # tool_call_id="" for any direct caller, and verify() never
            # compared tool_call_id unless the caller supplied one (the
            # registry boundary passes tool_call_id=None), so the binding was
            # carried in the signed payload but enforced nowhere: a captured
            # or resigned proof could execute without ever matching its tool
            # call, and an empty-tool-call proof was structurally valid. Fail
            # closed at the deepest layer, after the snapshot classification
            # so the established rejection taxonomy keeps precedence: no
            # MISSION_BOUND proof is ever minted without a live tool-call
            # identity. OWNER_DIRECT is structurally untouched (its branch
            # never checks tool-call identity, by design).
            if not str(tool_call_id or "").strip():
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty tool-call identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty tool-call identity

security/execution_proof.py:340: ExecutionProofError
=========================== short test summary info ============================
FAILED tests/test_governed_execution.py::test_run_project_tests_uses_workspace_and_persists_evidence - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty tool-call identity
FAILED tests/test_r1_intent_characterization.py::test_r1c5_plan_mutation_invalidates_mission_bound_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_call_binding_fail_closed.py::test_owner_direct_branch_structurally_untouched - ImportError: cannot import name 'make_test_decision' from 'runtime_authorization' (/home/runner/work/cybersentinel/cybersentinel/tests/runtime_authorization.py). Did you mean: 'make_test_snapshot'?
FAILED tests/test_tool_call_binding_fail_closed.py::test_validate_against_mission_untouched_for_live_tool_call - AssertionError: ('execution proof belongs to another execution run', 'RUN_MISMATCH')
assert False
FAILED tests/test_tool_call_binding_fail_closed.py::test_boundary_derive_end_to_end_green - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a live execution run identity (model_run_id or execution_run_id)
FAILED tests/test_tool_call_binding_fail_closed.py::test_tool_call_binding_proof_layer_drift_guard - assert 2 == 1
 +  where 2 = <built-in method count of str object at 0x630d4cb6fd00>('is missing its execution run identity')
 +    where <built-in method count of str object at 0x630d4cb6fd00> = 'from __future__ import annotations\n\n"""Proof-carrying execution boundary.\n\nAn ExecutionAuthorizationProof is DERI...\n    "canonical_execution_fingerprint",\n    "canonical_mission_plan_identity",\n    "classify_snapshot_reason",\n]\n'.count
FAILED tests/test_v45_adversarial.py::test_run_project_tests_is_bounded_and_not_shell - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty tool-call identity
7 failed, 1767 passed, 1 skipped in 30.62s

## compileall output (last 100 lines)

## pytest output (last 400 lines)
            # B3-C5 second-pass attacker review (Session 58): the request
            # identity is a mandatory binding field. An empty request_id made
            # the request comparison in validate_against_mission vacuous for
            # missions created without one (Mission.create defaults
            # request_id=""), the same vacuity class Session 57 closed for
            # run_id. Fail closed at derivation (after the snapshot
            # classification so the established rejection taxonomy keeps
            # precedence): no MISSION_BOUND proof is ever minted without a
            # live request identity.
            if not str(request_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
            # B3-C5 second-pass attacker review (Session 59): the live
            # execution run identity is a mandatory binding field at the
            # derivation layer itself. Session 57 closed the boundary call
            # sites and Session 58 closed request identity here, but this
            # method still minted a MISSION_BOUND proof with run_id="" for
            # any direct caller, and the run comparisons in verify() (skipped
            # when the caller passes run_id=None) and
            # validate_against_mission (vacuous when both sides are empty)
            # never caught it. Fail closed at the deepest layer, after the
            # snapshot classification so the established rejection taxonomy
            # keeps precedence: no MISSION_BOUND proof is ever minted without
            # a live execution run identity.
            if not str(run_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty execution run identity")
    
            # B3-C5 second-pass attacker review (Session 64): the tool-call
            # identity is the last mandatory binding field of the same
            # vacuity class Sessions 58/59 closed for request/run identity.
            # derive() still minted a MISSION_BOUND proof with
            # tool_call_id="" for any direct caller, and verify() never
            # compared tool_call_id unless the caller supplied one (the
            # registry boundary passes tool_call_id=None), so the binding was
            # carried in the signed payload but enforced nowhere: a captured
            # or resigned proof could execute without ever matching its tool
            # call, and an empty-tool-call proof was structurally valid. Fail
            # closed at the deepest layer, after the snapshot classification
            # so the established rejection taxonomy keeps precedence: no
            # MISSION_BOUND proof is ever minted without a live tool-call
            # identity. OWNER_DIRECT is structurally untouched (its branch
            # never checks tool-call identity, by design).
            if not str(tool_call_id or "").strip():
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty tool-call identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty tool-call identity

security/execution_proof.py:340: ExecutionProofError
___________ test_r1c5_plan_mutation_invalidates_mission_bound_proof ____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_r1c5_plan_mutation_invali0')

    def test_r1c5_plan_mutation_invalidates_mission_bound_proof(tmp_path):
        """CURRENT DEFENSE: an ExecutionAuthorizationProof derived against the
        live mission (status, lifecycle revision, plan fingerprint, scope,
        snapshot hash) validates before execution and is invalidated by a plan
        mutation after derivation (INV-EXEC-2 / TOCTOU bound).
    
        Invariant the R1 fix must preserve: authorization artifacts are bound
        to the exact plan; replanning requires re-authorization.
        """
        runtime = _runtime(tmp_path)
        mission = runtime.create("request", "objective", _plan(("status",)), request_id="req-c5")
        assert mission.status is MissionStatus.READY
        # Session 59: mission-bound proofs are run-bound; give the fixture
        # mission a live run identity and derive against it.
        mission.progress["model_run_id"] = "run-c5"
        snapshot = MissionAuthorizationSnapshot.from_dict(dict(mission.authorization_snapshot))
>       proof = ExecutionAuthorizationProof.derive(
            mission_id=mission.mission_id,
            request_id=mission.request_id,
            tool="status",
            argument=None,
            snapshot=snapshot,
            mission_status=mission.status.value,
            lifecycle_revision=len(mission.transitions),
            plan_hash=mission.plan.fingerprint,
            run_id="run-c5",
            execution_class="MISSION_BOUND",
        )

tests/test_r1_intent_characterization.py:363: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

cls = <class 'security.execution_proof.ExecutionAuthorizationProof'>

    @classmethod
    def derive(cls, *, mission_id: str, request_id: str, tool: str, argument: Any, snapshot: MissionAuthorizationSnapshot | None = None, decision: Any = None, tool_call_id: str = "", run_id: str = "", plan_hash: str = "", scope: Any = None, mission_status: str = "", lifecycle_revision: int = 0, policy_fingerprint: str = "", ttl_seconds: int = PROOF_TTL_SECONDS, at: str | None = None, execution_class: str = "MISSION_BOUND") -> "ExecutionAuthorizationProof":
        """Derive a proof for exactly one execution. Never creates authority.
    
        The execution class is explicit and determines the required bindings:
    
        - MISSION_BOUND: mission identity, request identity, mission lifecycle
          status and revision, the plan fingerprint, the scope fingerprint and
          the typed Owner-minted MissionAuthorizationSnapshot (embedded for
          boundary re-validation) are all mandatory. The AuthorizationDecision
          is bound when one exists.
        - OWNER_DIRECT: the owner-authenticated non-mission execution class
          (chat / task paths). The typed AuthorizationDecision that authorized
          the execution and its request identity are mandatory; the decision
          signature and policy fingerprint are bound canonically.
        """
        klass = str(execution_class)
        if klass not in {item.value for item in ExecutionClass}:
            raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, f"unknown execution class {klass}")
        moment = _parse(at or _now())
        decision_fingerprint = ""
        effective_policy_fingerprint = str(policy_fingerprint or "")
        if decision is not None:
            from security.authorization_context import AuthorizationDecision
            if not isinstance(decision, AuthorizationDecision):
                raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, "execution proof requires a typed AuthorizationDecision")
            if not decision.is_valid_for(tool, argument, request_id):
                raise ExecutionProofError(RejectionCode.PROOF_BINDING_MISMATCH.value, "authorization decision does not match tool, arguments, or request")
            decision_fingerprint = decision.decision_signature
            effective_policy_fingerprint = decision.policy_fingerprint
        if klass == ExecutionClass.MISSION_BOUND.value:
            if not isinstance(snapshot, MissionAuthorizationSnapshot):
                raise ExecutionProofError(RejectionCode.SNAPSHOT_INVALID.value, "mission-bound proof requires a typed MissionAuthorizationSnapshot")
            if not str(mission_id):
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof requires mission identity")
            if not str(mission_status):
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof requires mission lifecycle status")
            if not str(plan_hash or ""):
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof requires the mission plan fingerprint")
            if not snapshot.is_active(at=at):
                raise ExecutionProofError(RejectionCode.SNAPSHOT_EXPIRED.value, "authorization snapshot expired or not active")
            if tool in snapshot.forbidden_actions:
                raise ExecutionProofError(RejectionCode.FORBIDDEN_ACTION.value, f"tool {tool} is forbidden by authorization snapshot")
            if tool not in snapshot.allowed_tools or tool not in snapshot.allowed_actions:
                raise ExecutionProofError(RejectionCode.TOOL_NOT_ALLOWED.value, f"tool {tool} outside authorization snapshot allowlist")
            # B3-C5 second-pass attacker review (Session 58): the request
            # identity is a mandatory binding field. An empty request_id made
            # the request comparison in validate_against_mission vacuous for
            # missions created without one (Mission.create defaults
            # request_id=""), the same vacuity class Session 57 closed for
            # run_id. Fail closed at derivation (after the snapshot
            # classification so the established rejection taxonomy keeps
            # precedence): no MISSION_BOUND proof is ever minted without a
            # live request identity.
            if not str(request_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
            # B3-C5 second-pass attacker review (Session 59): the live
            # execution run identity is a mandatory binding field at the
            # derivation layer itself. Session 57 closed the boundary call
            # sites and Session 58 closed request identity here, but this
            # method still minted a MISSION_BOUND proof with run_id="" for
            # any direct caller, and the run comparisons in verify() (skipped
            # when the caller passes run_id=None) and
            # validate_against_mission (vacuous when both sides are empty)
            # never caught it. Fail closed at the deepest layer, after the
            # snapshot classification so the established rejection taxonomy
            # keeps precedence: no MISSION_BOUND proof is ever minted without
            # a live execution run identity.
            if not str(run_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty execution run identity")
    
            # B3-C5 second-pass attacker review (Session 64): the tool-call
            # identity is the last mandatory binding field of the same
            # vacuity class Sessions 58/59 closed for request/run identity.
            # derive() still minted a MISSION_BOUND proof with
            # tool_call_id="" for any direct caller, and verify() never
            # compared tool_call_id unless the caller supplied one (the
            # registry boundary passes tool_call_id=None), so the binding was
            # carried in the signed payload but enforced nowhere: a captured
            # or resigned proof could execute without ever matching its tool
            # call, and an empty-tool-call proof was structurally valid. Fail
            # closed at the deepest layer, after the snapshot classification
            # so the established rejection taxonomy keeps precedence: no
            # MISSION_BOUND proof is ever minted without a live tool-call
            # identity. OWNER_DIRECT is structurally untouched (its branch
            # never checks tool-call identity, by design).
            if not str(tool_call_id or "").strip():
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty tool-call identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty tool-call identity

security/execution_proof.py:340: ExecutionProofError
_______________ test_owner_direct_branch_structurally_untouched ________________

    def test_owner_direct_branch_structurally_untouched():
        # OWNER_DIRECT derive with no tool_call_id kwarg at all still mints.
>       from runtime_authorization import make_test_decision
E       ImportError: cannot import name 'make_test_decision' from 'runtime_authorization' (/home/runner/work/cybersentinel/cybersentinel/tests/runtime_authorization.py). Did you mean: 'make_test_snapshot'?

tests/test_tool_call_binding_fail_closed.py:128: ImportError
__________ test_validate_against_mission_untouched_for_live_tool_call __________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_validate_against_mission_1')

    def test_validate_against_mission_untouched_for_live_tool_call(tmp_path):
        mission = _mission(_runtime(tmp_path))
        proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission))
        ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, mission)
>       assert ok, (reason, code)
E       AssertionError: ('execution proof belongs to another execution run', 'RUN_MISMATCH')
E       assert False

tests/test_tool_call_binding_fail_closed.py:184: AssertionError
____________________ test_boundary_derive_end_to_end_green _____________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_boundary_derive_end_to_en0')

    def test_boundary_derive_end_to_end_green(tmp_path):
        mission = _mission(_runtime(tmp_path))
>       proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_64")
                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_tool_call_binding_fail_closed.py:189: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

mission = Mission(mission_id='850ab5bb3e9142f2a79da95be3688938', owner_request='request', objective='objective', status=<Mission...overy_events=[], semantic_intent={}, integrity_hash='874e4927a04e45923a6d9f1db6a08c39b0eae9c7450f2dc0d9d10306e53500dd')

    @staticmethod
    def derive(mission: Any, *, tool: str, argument: Any, decision: Any = None, tool_call_id: str = "", plan_hash: str | None = None, scope: Any = None) -> ExecutionAuthorizationProof:
        """Derive the MISSION_BOUND proof for exactly one execution.
    
        All bindings come from the live Mission object and the Owner-minted
        snapshot; none of them can be supplied by model output. B3-C5: the
        live execution run identity (model_run_id / execution_run_id) is
        bound into the proof, so a proof issued for one run can never be
        reused in another run.
        """
        snapshot = MissionAuthorizationSnapshot.from_dict(dict(mission.authorization_snapshot or {}))
        progress = getattr(mission, "progress", None)
        live_run = str((progress.get("model_run_id") if isinstance(progress, dict) else "") or ((progress.get("execution_run_id") if isinstance(progress, dict) else "")) or "")
        # B3-C5 second-pass attacker review (Session 57): fail closed at the
        # generation side of the cross-run contract. An empty run binding
        # makes the run comparison in validate_against_mission vacuous
        # (both sides empty), so no MISSION_BOUND proof may ever be minted
        # without a live execution run identity.
        if not live_run.strip():
>           raise ExecutionProofError(
                RejectionCode.PROOF_INCOMPLETE.value,
                "mission-bound proof derivation requires a live execution run identity (model_run_id or execution_run_id)",
            )
E           security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a live execution run identity (model_run_id or execution_run_id)

security/execution_boundary.py:54: ExecutionProofError
________________ test_tool_call_binding_proof_layer_drift_guard ________________

    def test_tool_call_binding_proof_layer_drift_guard():
        src = inspect.getsource(ep_module)
        # Both anchors exist exactly once.
        assert src.count("mission-bound proof derivation requires a non-empty tool-call identity") == 1
        assert src.count("mission-bound proof is missing its tool-call identity") == 1
        # The S58/S59 anchors are still present exactly once (no regressions).
        assert src.count("requires a non-empty execution run identity") == 1
>       assert src.count("is missing its execution run identity") == 1
E       assert 2 == 1
E        +  where 2 = <built-in method count of str object at 0x630d4cb6fd00>('is missing its execution run identity')
E        +    where <built-in method count of str object at 0x630d4cb6fd00> = 'from __future__ import annotations\n\n"""Proof-carrying execution boundary.\n\nAn ExecutionAuthorizationProof is DERI...\n    "canonical_execution_fingerprint",\n    "canonical_mission_plan_identity",\n    "classify_snapshot_reason",\n]\n'.count

tests/test_tool_call_binding_fail_closed.py:202: AssertionError
_______________ test_run_project_tests_is_bounded_and_not_shell ________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_run_project_tests_is_boun0')

    def test_run_project_tests_is_bounded_and_not_shell(tmp_path):
        # The registry no longer mints a compatibility authorization snapshot: a
        # governed workspace, a real Owner mission authorization snapshot and an
        # execution proof derived from that snapshot are required. Argument
        # escape ("../") is rejected even with its own correctly-derived proof,
        # because the proof binds the exact arguments and cannot widen them.
        from datetime import datetime, timedelta, timezone
    
        from security.execution_proof import ExecutionAuthorizationProof
        from security.mission_authorization import MissionAuthorizationSnapshot
        from workspace import Workspace
    
        now = datetime.now(timezone.utc)
        snapshot = MissionAuthorizationSnapshot.create(
            owner_identity="owner-proof",
            mission_id="m1",
            target_identity="target-1",
            scope=["workspace"],
            allowed_actions=["run_project_tests"],
            forbidden_actions=[],
            allowed_tools=["run_project_tests"],
            time_window={"timezone": "UTC"},
            max_duration=600,
            rate_limits={"run_project_tests": 1},
            network_boundary={"allowed": []},
            data_boundary={"allowed": ["target-1"]},
            credential_boundary={"allowed": []},
            workspace_boundary={"root": str(tmp_path)},
            policy_version="policy-v1",
            owner_approval="approval",
            created_at=now.isoformat(),
            expires_at=(now + timedelta(minutes=10)).isoformat(),
        )
        workspace = Workspace(tmp_path, authorization_snapshot=snapshot)
>       proof = ExecutionAuthorizationProof.derive(mission_id="m1", request_id="req-1", tool="run_project_tests", argument=".", snapshot=snapshot, run_id="run-1", plan_hash="test-plan", mission_status="READY", lifecycle_revision=0)
                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_v45_adversarial.py:98: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

cls = <class 'security.execution_proof.ExecutionAuthorizationProof'>

    @classmethod
    def derive(cls, *, mission_id: str, request_id: str, tool: str, argument: Any, snapshot: MissionAuthorizationSnapshot | None = None, decision: Any = None, tool_call_id: str = "", run_id: str = "", plan_hash: str = "", scope: Any = None, mission_status: str = "", lifecycle_revision: int = 0, policy_fingerprint: str = "", ttl_seconds: int = PROOF_TTL_SECONDS, at: str | None = None, execution_class: str = "MISSION_BOUND") -> "ExecutionAuthorizationProof":
        """Derive a proof for exactly one execution. Never creates authority.
    
        The execution class is explicit and determines the required bindings:
    
        - MISSION_BOUND: mission identity, request identity, mission lifecycle
          status and revision, the plan fingerprint, the scope fingerprint and
          the typed Owner-minted MissionAuthorizationSnapshot (embedded for
          boundary re-validation) are all mandatory. The AuthorizationDecision
          is bound when one exists.
        - OWNER_DIRECT: the owner-authenticated non-mission execution class
          (chat / task paths). The typed AuthorizationDecision that authorized
          the execution and its request identity are mandatory; the decision
          signature and policy fingerprint are bound canonically.
        """
        klass = str(execution_class)
        if klass not in {item.value for item in ExecutionClass}:
            raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, f"unknown execution class {klass}")
        moment = _parse(at or _now())
        decision_fingerprint = ""
        effective_policy_fingerprint = str(policy_fingerprint or "")
        if decision is not None:
            from security.authorization_context import AuthorizationDecision
            if not isinstance(decision, AuthorizationDecision):
                raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, "execution proof requires a typed AuthorizationDecision")
            if not decision.is_valid_for(tool, argument, request_id):
                raise ExecutionProofError(RejectionCode.PROOF_BINDING_MISMATCH.value, "authorization decision does not match tool, arguments, or request")
            decision_fingerprint = decision.decision_signature
            effective_policy_fingerprint = decision.policy_fingerprint
        if klass == ExecutionClass.MISSION_BOUND.value:
            if not isinstance(snapshot, MissionAuthorizationSnapshot):
                raise ExecutionProofError(RejectionCode.SNAPSHOT_INVALID.value, "mission-bound proof requires a typed MissionAuthorizationSnapshot")
            if not str(mission_id):
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof requires mission identity")
            if not str(mission_status):
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof requires mission lifecycle status")
            if not str(plan_hash or ""):
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof requires the mission plan fingerprint")
            if not snapshot.is_active(at=at):
                raise ExecutionProofError(RejectionCode.SNAPSHOT_EXPIRED.value, "authorization snapshot expired or not active")
            if tool in snapshot.forbidden_actions:
                raise ExecutionProofError(RejectionCode.FORBIDDEN_ACTION.value, f"tool {tool} is forbidden by authorization snapshot")
            if tool not in snapshot.allowed_tools or tool not in snapshot.allowed_actions:
                raise ExecutionProofError(RejectionCode.TOOL_NOT_ALLOWED.value, f"tool {tool} outside authorization snapshot allowlist")
            # B3-C5 second-pass attacker review (Session 58): the request
            # identity is a mandatory binding field. An empty request_id made
            # the request comparison in validate_against_mission vacuous for
            # missions created without one (Mission.create defaults
            # request_id=""), the same vacuity class Session 57 closed for
            # run_id. Fail closed at derivation (after the snapshot
            # classification so the established rejection taxonomy keeps
            # precedence): no MISSION_BOUND proof is ever minted without a
            # live request identity.
            if not str(request_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
            # B3-C5 second-pass attacker review (Session 59): the live
            # execution run identity is a mandatory binding field at the
            # derivation layer itself. Session 57 closed the boundary call
            # sites and Session 58 closed request identity here, but this
            # method still minted a MISSION_BOUND proof with run_id="" for
            # any direct caller, and the run comparisons in verify() (skipped
            # when the caller passes run_id=None) and
            # validate_against_mission (vacuous when both sides are empty)
            # never caught it. Fail closed at the deepest layer, after the
            # snapshot classification so the established rejection taxonomy
            # keeps precedence: no MISSION_BOUND proof is ever minted without
            # a live execution run identity.
            if not str(run_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty execution run identity")
    
            # B3-C5 second-pass attacker review (Session 64): the tool-call
            # identity is the last mandatory binding field of the same
            # vacuity class Sessions 58/59 closed for request/run identity.
            # derive() still minted a MISSION_BOUND proof with
            # tool_call_id="" for any direct caller, and verify() never
            # compared tool_call_id unless the caller supplied one (the
            # registry boundary passes tool_call_id=None), so the binding was
            # carried in the signed payload but enforced nowhere: a captured
            # or resigned proof could execute without ever matching its tool
            # call, and an empty-tool-call proof was structurally valid. Fail
            # closed at the deepest layer, after the snapshot classification
            # so the established rejection taxonomy keeps precedence: no
            # MISSION_BOUND proof is ever minted without a live tool-call
            # identity. OWNER_DIRECT is structurally untouched (its branch
            # never checks tool-call identity, by design).
            if not str(tool_call_id or "").strip():
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty tool-call identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty tool-call identity

security/execution_proof.py:340: ExecutionProofError
=========================== short test summary info ============================
FAILED tests/test_governed_execution.py::test_run_project_tests_uses_workspace_and_persists_evidence - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty tool-call identity
FAILED tests/test_r1_intent_characterization.py::test_r1c5_plan_mutation_invalidates_mission_bound_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_call_binding_fail_closed.py::test_owner_direct_branch_structurally_untouched - ImportError: cannot import name 'make_test_decision' from 'runtime_authorization' (/home/runner/work/cybersentinel/cybersentinel/tests/runtime_authorization.py). Did you mean: 'make_test_snapshot'?
FAILED tests/test_tool_call_binding_fail_closed.py::test_validate_against_mission_untouched_for_live_tool_call - AssertionError: ('execution proof belongs to another execution run', 'RUN_MISMATCH')
assert False
FAILED tests/test_tool_call_binding_fail_closed.py::test_boundary_derive_end_to_end_green - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a live execution run identity (model_run_id or execution_run_id)
FAILED tests/test_tool_call_binding_fail_closed.py::test_tool_call_binding_proof_layer_drift_guard - assert 2 == 1
 +  where 2 = <built-in method count of str object at 0x630d4cb6fd00>('is missing its execution run identity')
 +    where <built-in method count of str object at 0x630d4cb6fd00> = 'from __future__ import annotations\n\n"""Proof-carrying execution boundary.\n\nAn ExecutionAuthorizationProof is DERI...\n    "canonical_execution_fingerprint",\n    "canonical_mission_plan_identity",\n    "classify_snapshot_reason",\n]\n'.count
FAILED tests/test_v45_adversarial.py::test_run_project_tests_is_bounded_and_not_shell - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty tool-call identity
7 failed, 1767 passed, 1 skipped in 30.62s
