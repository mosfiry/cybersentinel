# CI run e9d0b4aaba45
result: FAILURE

## pytest failed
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
            # identity. (Session 66 extends the same completeness contract to
            # the OWNER_DIRECT class.)
            if not str(tool_call_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty tool-call identity")
            snapshot_hash = snapshot.authorization_hash
            snapshot_version = int(snapshot.version)
            embedded = snapshot.to_dict()
            expiry = _parse(snapshot.expires_at)
            bounded = moment + timedelta(seconds=max(1, min(int(ttl_seconds), MAX_PROOF_VALIDITY_SECONDS)))
            expires_at = (expiry if expiry <= bounded else bounded).isoformat()
            proof_status = str(mission_status)
            proof_revision = int(lifecycle_revision)
            proof_run = str(run_id or "")
        else:
            if snapshot is not None:
                raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, "owner-direct proof must not carry a mission authorization snapshot")
            if decision is None:
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof requires the typed AuthorizationDecision that authorized the execution")
            if not str(request_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof requires the request identity")
            # B3-C5 second-pass attacker review (Session 66): the tool-call
            # identity is a mandatory binding field for the owner-direct class
            # too. The previous default (tool_call_id="") minted an owner-direct
            # proof whose tool-call binding was signed but verified nowhere:
            # verify() enforced completeness for MISSION_BOUND only and the
            # registry boundary passes tool_call_id=None, so the comparison
            # never ran at the gate -- the same vacuity class Session 64 closed
            # for MISSION_BOUND. Fail closed at the deepest layer, after the
            # decision binding so the established rejection taxonomy keeps
            # precedence: no owner-direct proof is ever minted without a live
            # tool-call identity.
            if not str(tool_call_id or "").strip():
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof derivation requires a non-empty tool-call identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity

security/execution_proof.py:369: ExecutionProofError
____ test_stage_c_every_rejected_request_never_invokes_handler_nor_registry ____

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_stage_c_every_rejected_re0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7a41f5f61ef0>

    def test_stage_c_every_rejected_request_never_invokes_handler_nor_registry(tmp_path, monkeypatch):
        counter = _patch_handler(monkeypatch)
        real_execute = tools.registry.execute
        execute_calls: list[str] = []
    
        def spy(name, argument=None, **kwargs):
            execute_calls.append(name)
            return real_execute(name, argument, **kwargs)
    
        monkeypatch.setattr(tools.registry, "execute", spy)
>       scenarios = _rejection_scenarios(tmp_path)
                    ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_tool_adapter_stage_c.py:1297: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_tool_adapter_stage_c.py:1281: in _rejection_scenarios
    proof_od, _decision = _owner_direct_proof_and_decision(tmp_path)
                          ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_tool_adapter_stage_c.py:763: in _owner_direct_proof_and_decision
    proof = ExecutionAuthorizationProof.derive(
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
            # identity. (Session 66 extends the same completeness contract to
            # the OWNER_DIRECT class.)
            if not str(tool_call_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty tool-call identity")
            snapshot_hash = snapshot.authorization_hash
            snapshot_version = int(snapshot.version)
            embedded = snapshot.to_dict()
            expiry = _parse(snapshot.expires_at)
            bounded = moment + timedelta(seconds=max(1, min(int(ttl_seconds), MAX_PROOF_VALIDITY_SECONDS)))
            expires_at = (expiry if expiry <= bounded else bounded).isoformat()
            proof_status = str(mission_status)
            proof_revision = int(lifecycle_revision)
            proof_run = str(run_id or "")
        else:
            if snapshot is not None:
                raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, "owner-direct proof must not carry a mission authorization snapshot")
            if decision is None:
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof requires the typed AuthorizationDecision that authorized the execution")
            if not str(request_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof requires the request identity")
            # B3-C5 second-pass attacker review (Session 66): the tool-call
            # identity is a mandatory binding field for the owner-direct class
            # too. The previous default (tool_call_id="") minted an owner-direct
            # proof whose tool-call binding was signed but verified nowhere:
            # verify() enforced completeness for MISSION_BOUND only and the
            # registry boundary passes tool_call_id=None, so the comparison
            # never ran at the gate -- the same vacuity class Session 64 closed
            # for MISSION_BOUND. Fail closed at the deepest layer, after the
            # decision binding so the established rejection taxonomy keeps
            # precedence: no owner-direct proof is ever minted without a live
            # tool-call identity.
            if not str(tool_call_id or "").strip():
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof derivation requires a non-empty tool-call identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity

security/execution_proof.py:369: ExecutionProofError
_______________ test_owner_direct_branch_structurally_untouched ________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_owner_direct_branch_struc0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7a41f5fd7cb0>

    def test_owner_direct_branch_structurally_untouched(tmp_path, monkeypatch):
        # OWNER_DIRECT derive with no tool_call_id kwarg at all still mints.
        decision = _owner_decision(tmp_path, monkeypatch)
        assert decision.allowed and decision.decision is not None
>       proof = ExecutionAuthorizationProof.derive(
            execution_class="OWNER_DIRECT", mission_id="", tool="status", argument=None,
            decision=decision.decision, request_id="req-direct",
        )

tests/test_tool_call_binding_fail_closed.py:141: 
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
            # identity. (Session 66 extends the same completeness contract to
            # the OWNER_DIRECT class.)
            if not str(tool_call_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty tool-call identity")
            snapshot_hash = snapshot.authorization_hash
            snapshot_version = int(snapshot.version)
            embedded = snapshot.to_dict()
            expiry = _parse(snapshot.expires_at)
            bounded = moment + timedelta(seconds=max(1, min(int(ttl_seconds), MAX_PROOF_VALIDITY_SECONDS)))
            expires_at = (expiry if expiry <= bounded else bounded).isoformat()
            proof_status = str(mission_status)
            proof_revision = int(lifecycle_revision)
            proof_run = str(run_id or "")
        else:
            if snapshot is not None:
                raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, "owner-direct proof must not carry a mission authorization snapshot")
            if decision is None:
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof requires the typed AuthorizationDecision that authorized the execution")
            if not str(request_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof requires the request identity")
            # B3-C5 second-pass attacker review (Session 66): the tool-call
            # identity is a mandatory binding field for the owner-direct class
            # too. The previous default (tool_call_id="") minted an owner-direct
            # proof whose tool-call binding was signed but verified nowhere:
            # verify() enforced completeness for MISSION_BOUND only and the
            # registry boundary passes tool_call_id=None, so the comparison
            # never ran at the gate -- the same vacuity class Session 64 closed
            # for MISSION_BOUND. Fail closed at the deepest layer, after the
            # decision binding so the established rejection taxonomy keeps
            # precedence: no owner-direct proof is ever minted without a live
            # tool-call identity.
            if not str(tool_call_id or "").strip():
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof derivation requires a non-empty tool-call identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity

security/execution_proof.py:369: ExecutionProofError
=========================== short test summary info ============================
FAILED tests/test_execution_class_precedence_fail_closed.py::test_owner_direct_happy_path_without_mission_kwargs_unchanged - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_execution_class_precedence_fail_closed.py::test_downgrade_via_class_label_with_mission_snapshot_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_execution_class_precedence_fail_closed.py::test_downgrade_via_mission_id_kwarg_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_execution_class_precedence_fail_closed.py::test_downgrade_via_workspace_kwarg_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_execution_class_precedence_fail_closed.py::test_unknown_class_label_without_mission_kwargs_still_class_mismatches - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_execution_proof_boundary.py::test_execution_class_mismatch_owner_direct_proof_in_mission_bound_call - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_execution_proof_boundary.py::test_registry_binds_proof_to_the_supplied_authorization_decision - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_owner_direct_scope_binding_fail_closed.py::test_owner_direct_scope_bound_proof_executes_with_its_own_scope - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_owner_direct_scope_binding_fail_closed.py::test_owner_direct_scope_replay_with_substituted_scope_is_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_owner_direct_scope_binding_fail_closed.py::test_owner_direct_proof_with_scope_cannot_execute_without_scope - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_owner_direct_scope_binding_fail_closed.py::test_owner_direct_proof_without_scope_cannot_acquire_scope_at_execution - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_owner_direct_scope_binding_fail_closed.py::test_resigned_proof_with_forged_empty_scope_binding_is_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_owner_direct_scope_binding_fail_closed.py::test_owner_direct_unscoped_execution_path_still_works - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_owner_direct_scope_binding_fail_closed.py::test_scope_rejection_precedes_handler_and_decision_binding_still_enforced - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_owner_direct_tool_call_binding_fail_closed.py::test_derive_rejects_whitespace_request_id - AssertionError: assert 'PROOF_BINDING_MISMATCH' == 'PROOF_INCOMPLETE'
  
  - PROOF_INCOMPLETE
  + PROOF_BINDING_MISMATCH
FAILED tests/test_owner_direct_tool_call_binding_fail_closed.py::test_owner_direct_tool_call_binding_drift_guard - assert 'if not str(request_id or "").strip():' in '")\n            # B3-C5 second-pass attacker review (Session 66): the tool-call\n            # identity is a mandator...f.execution_binding_hash.encode("utf-8"), hashlib.sha256).hexdigest())\n        return proof\n\n    @classmethod\n    '
FAILED tests/test_proof_window_cap_fail_closed.py::test_derive_clamps_inflated_ttl_for_owner_direct - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_r1_intent_characterization.py::test_r1c6_tampered_proof_signature_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_r1_intent_characterization.py::test_r1c6_foreign_decision_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_r1_intent_characterization.py::test_r1c8_run_project_tests_fails_closed_without_governed_mission - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_r1_intent_characterization.py::test_r1c8_execution_class_confusion_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_security_integrity_adversarial.py::test_authorization_decision_is_bound_to_request_identity - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter.py::test_stage_b_owner_direct_execution_allowed - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter.py::test_stage_b_owner_direct_without_decision_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter.py::test_stage_b_owner_direct_with_mission_binding_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter.py::test_stage_b_owner_direct_with_unbound_decision_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter.py::test_stage_b_class_confusion_proof_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter.py::test_stage_b_every_rejected_request_never_invokes_handler_nor_registry - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_class_confusion_owner_direct_proof_on_mission_bound_request - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_owner_direct_execution_allowed - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_owner_direct_without_decision_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_owner_direct_with_mission_binding_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_owner_direct_with_unbound_decision_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_every_rejected_request_never_invokes_handler_nor_registry - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_call_binding_fail_closed.py::test_owner_direct_branch_structurally_untouched - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
35 failed, 1761 passed, 1 skipped in 34.18s

## compileall output (last 100 lines)

## pytest output (last 400 lines)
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
            # identity. (Session 66 extends the same completeness contract to
            # the OWNER_DIRECT class.)
            if not str(tool_call_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty tool-call identity")
            snapshot_hash = snapshot.authorization_hash
            snapshot_version = int(snapshot.version)
            embedded = snapshot.to_dict()
            expiry = _parse(snapshot.expires_at)
            bounded = moment + timedelta(seconds=max(1, min(int(ttl_seconds), MAX_PROOF_VALIDITY_SECONDS)))
            expires_at = (expiry if expiry <= bounded else bounded).isoformat()
            proof_status = str(mission_status)
            proof_revision = int(lifecycle_revision)
            proof_run = str(run_id or "")
        else:
            if snapshot is not None:
                raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, "owner-direct proof must not carry a mission authorization snapshot")
            if decision is None:
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof requires the typed AuthorizationDecision that authorized the execution")
            if not str(request_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof requires the request identity")
            # B3-C5 second-pass attacker review (Session 66): the tool-call
            # identity is a mandatory binding field for the owner-direct class
            # too. The previous default (tool_call_id="") minted an owner-direct
            # proof whose tool-call binding was signed but verified nowhere:
            # verify() enforced completeness for MISSION_BOUND only and the
            # registry boundary passes tool_call_id=None, so the comparison
            # never ran at the gate -- the same vacuity class Session 64 closed
            # for MISSION_BOUND. Fail closed at the deepest layer, after the
            # decision binding so the established rejection taxonomy keeps
            # precedence: no owner-direct proof is ever minted without a live
            # tool-call identity.
            if not str(tool_call_id or "").strip():
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof derivation requires a non-empty tool-call identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity

security/execution_proof.py:369: ExecutionProofError
____ test_stage_c_every_rejected_request_never_invokes_handler_nor_registry ____

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_stage_c_every_rejected_re0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7a41f5f61ef0>

    def test_stage_c_every_rejected_request_never_invokes_handler_nor_registry(tmp_path, monkeypatch):
        counter = _patch_handler(monkeypatch)
        real_execute = tools.registry.execute
        execute_calls: list[str] = []
    
        def spy(name, argument=None, **kwargs):
            execute_calls.append(name)
            return real_execute(name, argument, **kwargs)
    
        monkeypatch.setattr(tools.registry, "execute", spy)
>       scenarios = _rejection_scenarios(tmp_path)
                    ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_tool_adapter_stage_c.py:1297: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_tool_adapter_stage_c.py:1281: in _rejection_scenarios
    proof_od, _decision = _owner_direct_proof_and_decision(tmp_path)
                          ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_tool_adapter_stage_c.py:763: in _owner_direct_proof_and_decision
    proof = ExecutionAuthorizationProof.derive(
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
            # identity. (Session 66 extends the same completeness contract to
            # the OWNER_DIRECT class.)
            if not str(tool_call_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty tool-call identity")
            snapshot_hash = snapshot.authorization_hash
            snapshot_version = int(snapshot.version)
            embedded = snapshot.to_dict()
            expiry = _parse(snapshot.expires_at)
            bounded = moment + timedelta(seconds=max(1, min(int(ttl_seconds), MAX_PROOF_VALIDITY_SECONDS)))
            expires_at = (expiry if expiry <= bounded else bounded).isoformat()
            proof_status = str(mission_status)
            proof_revision = int(lifecycle_revision)
            proof_run = str(run_id or "")
        else:
            if snapshot is not None:
                raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, "owner-direct proof must not carry a mission authorization snapshot")
            if decision is None:
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof requires the typed AuthorizationDecision that authorized the execution")
            if not str(request_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof requires the request identity")
            # B3-C5 second-pass attacker review (Session 66): the tool-call
            # identity is a mandatory binding field for the owner-direct class
            # too. The previous default (tool_call_id="") minted an owner-direct
            # proof whose tool-call binding was signed but verified nowhere:
            # verify() enforced completeness for MISSION_BOUND only and the
            # registry boundary passes tool_call_id=None, so the comparison
            # never ran at the gate -- the same vacuity class Session 64 closed
            # for MISSION_BOUND. Fail closed at the deepest layer, after the
            # decision binding so the established rejection taxonomy keeps
            # precedence: no owner-direct proof is ever minted without a live
            # tool-call identity.
            if not str(tool_call_id or "").strip():
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof derivation requires a non-empty tool-call identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity

security/execution_proof.py:369: ExecutionProofError
_______________ test_owner_direct_branch_structurally_untouched ________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_owner_direct_branch_struc0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7a41f5fd7cb0>

    def test_owner_direct_branch_structurally_untouched(tmp_path, monkeypatch):
        # OWNER_DIRECT derive with no tool_call_id kwarg at all still mints.
        decision = _owner_decision(tmp_path, monkeypatch)
        assert decision.allowed and decision.decision is not None
>       proof = ExecutionAuthorizationProof.derive(
            execution_class="OWNER_DIRECT", mission_id="", tool="status", argument=None,
            decision=decision.decision, request_id="req-direct",
        )

tests/test_tool_call_binding_fail_closed.py:141: 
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
            # identity. (Session 66 extends the same completeness contract to
            # the OWNER_DIRECT class.)
            if not str(tool_call_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty tool-call identity")
            snapshot_hash = snapshot.authorization_hash
            snapshot_version = int(snapshot.version)
            embedded = snapshot.to_dict()
            expiry = _parse(snapshot.expires_at)
            bounded = moment + timedelta(seconds=max(1, min(int(ttl_seconds), MAX_PROOF_VALIDITY_SECONDS)))
            expires_at = (expiry if expiry <= bounded else bounded).isoformat()
            proof_status = str(mission_status)
            proof_revision = int(lifecycle_revision)
            proof_run = str(run_id or "")
        else:
            if snapshot is not None:
                raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, "owner-direct proof must not carry a mission authorization snapshot")
            if decision is None:
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof requires the typed AuthorizationDecision that authorized the execution")
            if not str(request_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof requires the request identity")
            # B3-C5 second-pass attacker review (Session 66): the tool-call
            # identity is a mandatory binding field for the owner-direct class
            # too. The previous default (tool_call_id="") minted an owner-direct
            # proof whose tool-call binding was signed but verified nowhere:
            # verify() enforced completeness for MISSION_BOUND only and the
            # registry boundary passes tool_call_id=None, so the comparison
            # never ran at the gate -- the same vacuity class Session 64 closed
            # for MISSION_BOUND. Fail closed at the deepest layer, after the
            # decision binding so the established rejection taxonomy keeps
            # precedence: no owner-direct proof is ever minted without a live
            # tool-call identity.
            if not str(tool_call_id or "").strip():
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof derivation requires a non-empty tool-call identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity

security/execution_proof.py:369: ExecutionProofError
=========================== short test summary info ============================
FAILED tests/test_execution_class_precedence_fail_closed.py::test_owner_direct_happy_path_without_mission_kwargs_unchanged - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_execution_class_precedence_fail_closed.py::test_downgrade_via_class_label_with_mission_snapshot_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_execution_class_precedence_fail_closed.py::test_downgrade_via_mission_id_kwarg_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_execution_class_precedence_fail_closed.py::test_downgrade_via_workspace_kwarg_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_execution_class_precedence_fail_closed.py::test_unknown_class_label_without_mission_kwargs_still_class_mismatches - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_execution_proof_boundary.py::test_execution_class_mismatch_owner_direct_proof_in_mission_bound_call - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_execution_proof_boundary.py::test_registry_binds_proof_to_the_supplied_authorization_decision - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_owner_direct_scope_binding_fail_closed.py::test_owner_direct_scope_bound_proof_executes_with_its_own_scope - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_owner_direct_scope_binding_fail_closed.py::test_owner_direct_scope_replay_with_substituted_scope_is_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_owner_direct_scope_binding_fail_closed.py::test_owner_direct_proof_with_scope_cannot_execute_without_scope - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_owner_direct_scope_binding_fail_closed.py::test_owner_direct_proof_without_scope_cannot_acquire_scope_at_execution - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_owner_direct_scope_binding_fail_closed.py::test_resigned_proof_with_forged_empty_scope_binding_is_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_owner_direct_scope_binding_fail_closed.py::test_owner_direct_unscoped_execution_path_still_works - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_owner_direct_scope_binding_fail_closed.py::test_scope_rejection_precedes_handler_and_decision_binding_still_enforced - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_owner_direct_tool_call_binding_fail_closed.py::test_derive_rejects_whitespace_request_id - AssertionError: assert 'PROOF_BINDING_MISMATCH' == 'PROOF_INCOMPLETE'
  
  - PROOF_INCOMPLETE
  + PROOF_BINDING_MISMATCH
FAILED tests/test_owner_direct_tool_call_binding_fail_closed.py::test_owner_direct_tool_call_binding_drift_guard - assert 'if not str(request_id or "").strip():' in '")\n            # B3-C5 second-pass attacker review (Session 66): the tool-call\n            # identity is a mandator...f.execution_binding_hash.encode("utf-8"), hashlib.sha256).hexdigest())\n        return proof\n\n    @classmethod\n    '
FAILED tests/test_proof_window_cap_fail_closed.py::test_derive_clamps_inflated_ttl_for_owner_direct - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_r1_intent_characterization.py::test_r1c6_tampered_proof_signature_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_r1_intent_characterization.py::test_r1c6_foreign_decision_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_r1_intent_characterization.py::test_r1c8_run_project_tests_fails_closed_without_governed_mission - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_r1_intent_characterization.py::test_r1c8_execution_class_confusion_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_security_integrity_adversarial.py::test_authorization_decision_is_bound_to_request_identity - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter.py::test_stage_b_owner_direct_execution_allowed - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter.py::test_stage_b_owner_direct_without_decision_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter.py::test_stage_b_owner_direct_with_mission_binding_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter.py::test_stage_b_owner_direct_with_unbound_decision_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter.py::test_stage_b_class_confusion_proof_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter.py::test_stage_b_every_rejected_request_never_invokes_handler_nor_registry - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_class_confusion_owner_direct_proof_on_mission_bound_request - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_owner_direct_execution_allowed - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_owner_direct_without_decision_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_owner_direct_with_mission_binding_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_owner_direct_with_unbound_decision_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_every_rejected_request_never_invokes_handler_nor_registry - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
FAILED tests/test_tool_call_binding_fail_closed.py::test_owner_direct_branch_structurally_untouched - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: owner-direct proof derivation requires a non-empty tool-call identity
35 failed, 1761 passed, 1 skipped in 34.18s
