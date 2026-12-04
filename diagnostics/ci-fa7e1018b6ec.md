# CI run fa7e1018b6ec
result: FAILURE

## pytest failed
    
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
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity

security/execution_proof.py:292: ExecutionProofError
_________________ test_boundary_derive_still_end_to_end_green __________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_boundary_derive_still_end0')

    def test_boundary_derive_still_end_to_end_green(tmp_path):
        mission = _mission(_runtime(tmp_path))
        mission.progress["model_run_id"] = "run-live"
>       proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_derive_run_binding_fail_closed.py:100: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
security/execution_boundary.py:58: in derive
    return ExecutionAuthorizationProof.derive(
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
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity

security/execution_proof.py:292: ExecutionProofError
______________ test_validate_rejects_proof_when_live_run_changes _______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_validate_rejects_proof_wh0')

    def test_validate_rejects_proof_when_live_run_changes(tmp_path):
        mission = _mission(_runtime(tmp_path))
        mission.progress["model_run_id"] = "run-A"
>       proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission, run_id="run-A"))
                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_derive_run_binding_fail_closed.py:109: 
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
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity

security/execution_proof.py:292: ExecutionProofError
_____________ test_validate_no_longer_vacuous_when_live_run_empty ______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_validate_no_longer_vacuou0')

    def test_validate_no_longer_vacuous_when_live_run_empty(tmp_path):
        mission = _mission(_runtime(tmp_path))
        mission.progress["model_run_id"] = "run-A"
>       proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission, run_id="run-A"))
                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_derive_run_binding_fail_closed.py:120: 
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
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity

security/execution_proof.py:292: ExecutionProofError
___________________ test_branch_separation_request_then_run ____________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_branch_separation_request0')

    def test_branch_separation_request_then_run(tmp_path):
        mission = _mission(_runtime(tmp_path))
        kwargs = _derive_kwargs(mission)
        # The run check lives only in the MISSION_BOUND branch and runs after
        # the request check: a proof missing BOTH identities fails on the
        # request identity first (Session 58 precedence preserved).
        stripped = {**kwargs, "request_id": "", "run_id": ""}
        with pytest.raises(ExecutionProofError, match="request identity") as exc:
            ExecutionAuthorizationProof.derive(**stripped)
        assert "execution run identity" not in exc.value.reason
        # And with a live request but no run, the new run guard fires.
        with pytest.raises(ExecutionProofError, match="execution run identity") as exc2:
>           ExecutionAuthorizationProof.derive(**{**kwargs, "run_id": ""})

tests/test_derive_run_binding_fail_closed.py:142: 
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
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity

security/execution_proof.py:292: ExecutionProofError

During handling of the above exception, another exception occurred:

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_branch_separation_request0')

    def test_branch_separation_request_then_run(tmp_path):
        mission = _mission(_runtime(tmp_path))
        kwargs = _derive_kwargs(mission)
        # The run check lives only in the MISSION_BOUND branch and runs after
        # the request check: a proof missing BOTH identities fails on the
        # request identity first (Session 58 precedence preserved).
        stripped = {**kwargs, "request_id": "", "run_id": ""}
        with pytest.raises(ExecutionProofError, match="request identity") as exc:
            ExecutionAuthorizationProof.derive(**stripped)
        assert "execution run identity" not in exc.value.reason
        # And with a live request but no run, the new run guard fires.
>       with pytest.raises(ExecutionProofError, match="execution run identity") as exc2:
             ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       AssertionError: Regex pattern did not match.
E        Regex: 'execution run identity'
E        Input: 'PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity'

tests/test_derive_run_binding_fail_closed.py:141: AssertionError
=========================== short test summary info ============================
FAILED tests/test_b3_c5_run_binding.py::test_legacy_proof_dict_without_run_id_deserializes_with_empty_run - AssertionError: assert (False is False and 'PROOF_INVALID' == 'PROOF_INCOMPLETE'
  
  - PROOF_INCOMPLETE
  + PROOF_INVALID)
FAILED tests/test_derive_run_binding_fail_closed.py::test_derive_rejects_empty_run_identity - AssertionError: assert 'execution run identity' in 'mission-bound proof derivation requires a non-empty request identity'
 +  where 'mission-bound proof derivation requires a non-empty request identity' = ExecutionProofError('PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity').reason
 +    where ExecutionProofError('PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity') = <ExceptionInfo ExecutionProofError('PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity') tblen=2>.value
FAILED tests/test_derive_run_binding_fail_closed.py::test_derive_accepts_live_run_identity_and_binds_it - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_derive_run_binding_fail_closed.py::test_boundary_derive_still_end_to_end_green - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_derive_run_binding_fail_closed.py::test_validate_rejects_proof_when_live_run_changes - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_derive_run_binding_fail_closed.py::test_validate_no_longer_vacuous_when_live_run_empty - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_derive_run_binding_fail_closed.py::test_branch_separation_request_then_run - AssertionError: Regex pattern did not match.
 Regex: 'execution run identity'
 Input: 'PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity'
7 failed, 1717 passed, 1 skipped in 35.67s

## compileall output (last 100 lines)

## pytest output (last 400 lines)
    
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
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity

security/execution_proof.py:292: ExecutionProofError
_________________ test_boundary_derive_still_end_to_end_green __________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_boundary_derive_still_end0')

    def test_boundary_derive_still_end_to_end_green(tmp_path):
        mission = _mission(_runtime(tmp_path))
        mission.progress["model_run_id"] = "run-live"
>       proof = MissionExecutionBoundary.derive(mission, tool="status", argument=None, tool_call_id="call_x")
                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_derive_run_binding_fail_closed.py:100: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
security/execution_boundary.py:58: in derive
    return ExecutionAuthorizationProof.derive(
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
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity

security/execution_proof.py:292: ExecutionProofError
______________ test_validate_rejects_proof_when_live_run_changes _______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_validate_rejects_proof_wh0')

    def test_validate_rejects_proof_when_live_run_changes(tmp_path):
        mission = _mission(_runtime(tmp_path))
        mission.progress["model_run_id"] = "run-A"
>       proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission, run_id="run-A"))
                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_derive_run_binding_fail_closed.py:109: 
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
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity

security/execution_proof.py:292: ExecutionProofError
_____________ test_validate_no_longer_vacuous_when_live_run_empty ______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_validate_no_longer_vacuou0')

    def test_validate_no_longer_vacuous_when_live_run_empty(tmp_path):
        mission = _mission(_runtime(tmp_path))
        mission.progress["model_run_id"] = "run-A"
>       proof = ExecutionAuthorizationProof.derive(**_derive_kwargs(mission, run_id="run-A"))
                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_derive_run_binding_fail_closed.py:120: 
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
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity

security/execution_proof.py:292: ExecutionProofError
___________________ test_branch_separation_request_then_run ____________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_branch_separation_request0')

    def test_branch_separation_request_then_run(tmp_path):
        mission = _mission(_runtime(tmp_path))
        kwargs = _derive_kwargs(mission)
        # The run check lives only in the MISSION_BOUND branch and runs after
        # the request check: a proof missing BOTH identities fails on the
        # request identity first (Session 58 precedence preserved).
        stripped = {**kwargs, "request_id": "", "run_id": ""}
        with pytest.raises(ExecutionProofError, match="request identity") as exc:
            ExecutionAuthorizationProof.derive(**stripped)
        assert "execution run identity" not in exc.value.reason
        # And with a live request but no run, the new run guard fires.
        with pytest.raises(ExecutionProofError, match="execution run identity") as exc2:
>           ExecutionAuthorizationProof.derive(**{**kwargs, "run_id": ""})

tests/test_derive_run_binding_fail_closed.py:142: 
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
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity

security/execution_proof.py:292: ExecutionProofError

During handling of the above exception, another exception occurred:

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_branch_separation_request0')

    def test_branch_separation_request_then_run(tmp_path):
        mission = _mission(_runtime(tmp_path))
        kwargs = _derive_kwargs(mission)
        # The run check lives only in the MISSION_BOUND branch and runs after
        # the request check: a proof missing BOTH identities fails on the
        # request identity first (Session 58 precedence preserved).
        stripped = {**kwargs, "request_id": "", "run_id": ""}
        with pytest.raises(ExecutionProofError, match="request identity") as exc:
            ExecutionAuthorizationProof.derive(**stripped)
        assert "execution run identity" not in exc.value.reason
        # And with a live request but no run, the new run guard fires.
>       with pytest.raises(ExecutionProofError, match="execution run identity") as exc2:
             ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       AssertionError: Regex pattern did not match.
E        Regex: 'execution run identity'
E        Input: 'PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity'

tests/test_derive_run_binding_fail_closed.py:141: AssertionError
=========================== short test summary info ============================
FAILED tests/test_b3_c5_run_binding.py::test_legacy_proof_dict_without_run_id_deserializes_with_empty_run - AssertionError: assert (False is False and 'PROOF_INVALID' == 'PROOF_INCOMPLETE'
  
  - PROOF_INCOMPLETE
  + PROOF_INVALID)
FAILED tests/test_derive_run_binding_fail_closed.py::test_derive_rejects_empty_run_identity - AssertionError: assert 'execution run identity' in 'mission-bound proof derivation requires a non-empty request identity'
 +  where 'mission-bound proof derivation requires a non-empty request identity' = ExecutionProofError('PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity').reason
 +    where ExecutionProofError('PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity') = <ExceptionInfo ExecutionProofError('PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity') tblen=2>.value
FAILED tests/test_derive_run_binding_fail_closed.py::test_derive_accepts_live_run_identity_and_binds_it - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_derive_run_binding_fail_closed.py::test_boundary_derive_still_end_to_end_green - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_derive_run_binding_fail_closed.py::test_validate_rejects_proof_when_live_run_changes - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_derive_run_binding_fail_closed.py::test_validate_no_longer_vacuous_when_live_run_empty - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_derive_run_binding_fail_closed.py::test_branch_separation_request_then_run - AssertionError: Regex pattern did not match.
 Regex: 'execution run identity'
 Input: 'PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity'
7 failed, 1717 passed, 1 skipped in 35.67s
