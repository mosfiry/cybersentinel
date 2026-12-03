# CI run f7f25ea032ce
result: FAILURE

## pytest failed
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
___________ test_registry_boundary_rejects_foreign_and_forged_proofs ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_registry_boundary_rejects0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7489a80b2e40>

    def test_registry_boundary_rejects_foreign_and_forged_proofs(tmp_path, monkeypatch):
        import tools.registry
    
        monkeypatch.setitem(tools.registry.REGISTRY, "status", ToolSpec("status", "test probe", "read", True, None, lambda _a: {"ok": True}))
        runtime = _runtime(tmp_path)
        mission_a = _mission(runtime)
        mission_b = _mission(runtime, action="search")
>       proof_a = _proof(mission_a)
                  ^^^^^^^^^^^^^^^^^

tests/test_execution_proof_boundary.py:370: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_execution_proof_boundary.py:85: in _proof
    return ExecutionAuthorizationProof.derive(**kwargs)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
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
_______ test_execution_class_mismatch_mission_proof_in_owner_direct_call _______

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_execution_class_mismatch_1')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7489a812c210>

    def test_execution_class_mismatch_mission_proof_in_owner_direct_call(tmp_path, monkeypatch):
        import tools.registry
    
        monkeypatch.setitem(tools.registry.REGISTRY, "status", ToolSpec("status", "test probe", "read", True, None, lambda _a: {"ok": True}))
        runtime = _runtime(tmp_path)
        mission = _mission(runtime)
>       mission_proof = _proof(mission)
                        ^^^^^^^^^^^^^^^

tests/test_execution_proof_boundary.py:504: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_execution_proof_boundary.py:85: in _proof
    return ExecutionAuthorizationProof.derive(**kwargs)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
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
______________ test_embedded_snapshot_identity_tamper_is_rejected ______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_embedded_snapshot_identit0')

    def test_embedded_snapshot_identity_tamper_is_rejected(tmp_path):
        runtime = _runtime(tmp_path)
        mission = _mission(runtime)
>       proof = _proof(mission)
                ^^^^^^^^^^^^^^^

tests/test_execution_proof_boundary.py:559: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_execution_proof_boundary.py:85: in _proof
    return ExecutionAuthorizationProof.derive(**kwargs)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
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
___________ test_cancelled_and_terminal_status_proofs_cannot_execute ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_cancelled_and_terminal_st0')

    def test_cancelled_and_terminal_status_proofs_cannot_execute(tmp_path):
        runtime = _runtime(tmp_path)
        mission = _mission(runtime)
        for terminal in ("CANCELLED", "GOAL_COMPLETED", "RECOVERY_REQUIRED", "FAILED_RETRY_EXHAUSTED"):
>           proof = _proof(mission, mission_status=terminal)
                    ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_execution_proof_boundary.py:571: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_execution_proof_boundary.py:85: in _proof
    return ExecutionAuthorizationProof.derive(**kwargs)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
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
=========================== short test summary info ============================
FAILED tests/test_b3_c5_canonical_slice_binding.py::test_slice_proof_binds_canonical_plan_identity_and_run - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_canonical_slice_binding.py::test_slice_stale_plan_binding_rejected_after_replan - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_run_binding.py::test_run_id_is_bound_in_schema_serialization_and_signature - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_run_binding.py::test_legacy_proof_dict_without_run_id_deserializes_with_empty_run - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_run_binding.py::test_verify_rejects_cross_run_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_run_binding.py::test_registry_rejects_cross_run_proof_before_handler - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_run_binding.py::test_validate_against_mission_rejects_cross_run_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_expired_mission_proof_rejected_at_registry_without_handler - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_modified_argument_rejected_at_registry_without_handler - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_tampered_serialized_proof_field_is_invalid - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_from_dict_unknown_field_is_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_mission_bound_path_unaffected_by_owner_direct_tightening - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_proof_bindings_reject_tool_argument_mission_and_request_substitution - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_expired_proof_is_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_forged_and_tampered_proofs_are_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_plan_mutation_invalidates_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_scope_mutation_invalidates_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_lifecycle_transition_invalidates_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_cancelled_and_recovery_missions_invalidate_normal_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_snapshot_rotation_invalidates_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_proof_from_another_mission_is_rejected_at_validation - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_unicode_argument_binding_round_trip - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_registry_boundary_rejects_foreign_and_forged_proofs - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_execution_class_mismatch_mission_proof_in_owner_direct_call - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_embedded_snapshot_identity_tamper_is_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_cancelled_and_terminal_status_proofs_cannot_execute - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
26 failed, 1690 passed, 1 skipped in 34.37s

## compileall output (last 100 lines)

## pytest output (last 400 lines)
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
___________ test_registry_boundary_rejects_foreign_and_forged_proofs ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_registry_boundary_rejects0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7489a80b2e40>

    def test_registry_boundary_rejects_foreign_and_forged_proofs(tmp_path, monkeypatch):
        import tools.registry
    
        monkeypatch.setitem(tools.registry.REGISTRY, "status", ToolSpec("status", "test probe", "read", True, None, lambda _a: {"ok": True}))
        runtime = _runtime(tmp_path)
        mission_a = _mission(runtime)
        mission_b = _mission(runtime, action="search")
>       proof_a = _proof(mission_a)
                  ^^^^^^^^^^^^^^^^^

tests/test_execution_proof_boundary.py:370: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_execution_proof_boundary.py:85: in _proof
    return ExecutionAuthorizationProof.derive(**kwargs)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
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
_______ test_execution_class_mismatch_mission_proof_in_owner_direct_call _______

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_execution_class_mismatch_1')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7489a812c210>

    def test_execution_class_mismatch_mission_proof_in_owner_direct_call(tmp_path, monkeypatch):
        import tools.registry
    
        monkeypatch.setitem(tools.registry.REGISTRY, "status", ToolSpec("status", "test probe", "read", True, None, lambda _a: {"ok": True}))
        runtime = _runtime(tmp_path)
        mission = _mission(runtime)
>       mission_proof = _proof(mission)
                        ^^^^^^^^^^^^^^^

tests/test_execution_proof_boundary.py:504: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_execution_proof_boundary.py:85: in _proof
    return ExecutionAuthorizationProof.derive(**kwargs)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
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
______________ test_embedded_snapshot_identity_tamper_is_rejected ______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_embedded_snapshot_identit0')

    def test_embedded_snapshot_identity_tamper_is_rejected(tmp_path):
        runtime = _runtime(tmp_path)
        mission = _mission(runtime)
>       proof = _proof(mission)
                ^^^^^^^^^^^^^^^

tests/test_execution_proof_boundary.py:559: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_execution_proof_boundary.py:85: in _proof
    return ExecutionAuthorizationProof.derive(**kwargs)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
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
___________ test_cancelled_and_terminal_status_proofs_cannot_execute ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_cancelled_and_terminal_st0')

    def test_cancelled_and_terminal_status_proofs_cannot_execute(tmp_path):
        runtime = _runtime(tmp_path)
        mission = _mission(runtime)
        for terminal in ("CANCELLED", "GOAL_COMPLETED", "RECOVERY_REQUIRED", "FAILED_RETRY_EXHAUSTED"):
>           proof = _proof(mission, mission_status=terminal)
                    ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_execution_proof_boundary.py:571: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_execution_proof_boundary.py:85: in _proof
    return ExecutionAuthorizationProof.derive(**kwargs)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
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
=========================== short test summary info ============================
FAILED tests/test_b3_c5_canonical_slice_binding.py::test_slice_proof_binds_canonical_plan_identity_and_run - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_canonical_slice_binding.py::test_slice_stale_plan_binding_rejected_after_replan - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_run_binding.py::test_run_id_is_bound_in_schema_serialization_and_signature - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_run_binding.py::test_legacy_proof_dict_without_run_id_deserializes_with_empty_run - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_run_binding.py::test_verify_rejects_cross_run_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_run_binding.py::test_registry_rejects_cross_run_proof_before_handler - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_run_binding.py::test_validate_against_mission_rejects_cross_run_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_expired_mission_proof_rejected_at_registry_without_handler - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_modified_argument_rejected_at_registry_without_handler - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_tampered_serialized_proof_field_is_invalid - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_from_dict_unknown_field_is_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_b3_c5_second_pass_attacker_review.py::test_mission_bound_path_unaffected_by_owner_direct_tightening - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_proof_bindings_reject_tool_argument_mission_and_request_substitution - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_expired_proof_is_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_forged_and_tampered_proofs_are_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_plan_mutation_invalidates_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_scope_mutation_invalidates_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_lifecycle_transition_invalidates_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_cancelled_and_recovery_missions_invalidate_normal_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_snapshot_rotation_invalidates_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_proof_from_another_mission_is_rejected_at_validation - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_unicode_argument_binding_round_trip - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_registry_boundary_rejects_foreign_and_forged_proofs - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_execution_class_mismatch_mission_proof_in_owner_direct_call - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_embedded_snapshot_identity_tamper_is_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
FAILED tests/test_execution_proof_boundary.py::test_cancelled_and_terminal_status_proofs_cannot_execute - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty request identity
26 failed, 1690 passed, 1 skipped in 34.37s
