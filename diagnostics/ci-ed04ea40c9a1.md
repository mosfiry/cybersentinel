# CI run ed04ea40c9a1
result: FAILURE

## pytest failed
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
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty execution run identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity

security/execution_proof.py:306: ExecutionProofError
____ test_stage_c_every_rejected_request_never_invokes_handler_nor_registry ____

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_stage_c_every_rejected_re0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7c8651ebe890>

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

tests/test_tool_adapter_stage_c.py:1289: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_tool_adapter_stage_c.py:1217: in _rejection_scenarios
    scenarios.append(("widening-argument", LOCAL_PROCESS_INFO_ADAPTER, _request(mission, _proof(mission), argument="ps aux")))
                                                                                         ^^^^^^^^^^^^^^^
tests/test_tool_adapter_stage_c.py:100: in _proof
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
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty execution run identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity

security/execution_proof.py:306: ExecutionProofError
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
>       proof = ExecutionAuthorizationProof.derive(mission_id="m1", request_id="req-1", tool="run_project_tests", argument=".", snapshot=snapshot, plan_hash="test-plan", mission_status="READY", lifecycle_revision=0)
                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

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
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty execution run identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity

security/execution_proof.py:306: ExecutionProofError
=========================== short test summary info ============================
FAILED tests/test_b3_c4b_execution_plan_runtime.py::test_c4b_inv13_resume_cannot_widen_and_slice_proof_fails_closed - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_b3_c5_run_binding.py::test_legacy_proof_dict_without_run_id_deserializes_with_empty_run - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_b3_c5_run_binding.py::test_validate_against_mission_rejects_cross_run_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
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
FAILED tests/test_execution_proof_boundary.py::test_proof_bindings_reject_tool_argument_mission_and_request_substitution - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_expired_proof_is_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_forged_and_tampered_proofs_are_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_plan_mutation_invalidates_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_scope_mutation_invalidates_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_lifecycle_transition_invalidates_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_cancelled_and_recovery_missions_invalidate_normal_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_snapshot_rotation_invalidates_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_proof_from_another_mission_is_rejected_at_validation - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_unicode_argument_binding_round_trip - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_registry_boundary_rejects_foreign_and_forged_proofs - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_execution_class_mismatch_mission_proof_in_owner_direct_call - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_embedded_snapshot_identity_tamper_is_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_cancelled_and_terminal_status_proofs_cannot_execute - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_governed_execution.py::test_run_project_tests_uses_workspace_and_persists_evidence - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_r1_intent_characterization.py::test_r1c5_plan_mutation_invalidates_mission_bound_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_real_handler_integration - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_evidence_record_is_structured_and_bound - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_result_envelope_separates_raw_normalized_evidence_error - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_normalization_is_deterministic - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_output_cannot_forge_envelope_metadata_or_provenance - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_malformed_argument_rejected_before_execution - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_unsupported_argument_type_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_forged_execution_class_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_missing_binary_fails_closed_with_no_fallback - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_wrong_tool_binding_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_argument_mismatch_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_wrong_mission_binding_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_wrong_request_binding_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_invalid_plan_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_stale_plan_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_forged_proof_signature_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_stale_expired_proof_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_dry_run_never_executes - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_execution_failure_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_timeout_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_normalization_failure_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_authority_shaped_output_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_evidence_failure_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_cleanup_runs_exactly_once_on_every_path[success] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_cleanup_runs_exactly_once_on_every_path[execution_failure] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_cleanup_runs_exactly_once_on_every_path[normalization_failure] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_cleanup_runs_exactly_once_on_every_path[evidence_failure] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_cleanup_runs_exactly_once_on_every_path[timeout] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_cleanup_failure_on_success_is_not_silent - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_cleanup_failure_does_not_mask_primary_error - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_every_rejected_request_never_invokes_handler_nor_registry - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_real_handler_integration - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_evidence_record_is_structured_and_bound - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_result_envelope_separates_raw_normalized_evidence_error - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_normalization_is_deterministic - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_output_cannot_forge_envelope_metadata_or_provenance - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_deterministic_shape_is_enforced - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_any_argument_is_widening_and_rejected[ps aux] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_any_argument_is_widening_and_rejected[--no-headers] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_any_argument_is_widening_and_rejected[1] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_any_argument_is_widening_and_rejected[argument3] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_any_argument_is_widening_and_rejected[123] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_any_argument_is_widening_and_rejected[True] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_forged_execution_class_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_missing_mission_object_rejected_for_mission_bound - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_proof_for_other_tool_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_proof_for_system_info_rejected_by_process_adapter - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_forged_proof_signature_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_expired_proof_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_proof_from_another_mission_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_proof_from_another_request_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_stale_plan_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_forged_plan_hash_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_stale_snapshot_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_stale_lifecycle_revision_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_dry_run_never_executes - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_dry_run_fails_closed_when_binary_missing - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_missing_ps_binary_fails_closed_with_no_fallback - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_execution_failure_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_timeout_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_normalization_failure_on_bad_shape_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_normalization_failure_on_count_mismatch_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_normalization_failure_on_non_dict_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_evidence_failure_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_cleanup_runs_exactly_once_on_every_path[success] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_cleanup_runs_exactly_once_on_every_path[execution_failure] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_cleanup_runs_exactly_once_on_every_path[normalization_failure] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_cleanup_runs_exactly_once_on_every_path[evidence_failure] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_cleanup_runs_exactly_once_on_every_path[timeout] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_cleanup_failure_on_success_is_not_silent - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_cleanup_failure_does_not_mask_primary_error - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_cleanup_runs_on_dry_run_and_rejections - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[owner] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[owner_token] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[authorization] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[permission] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[scope] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[policy] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[proof] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[proof_signature] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[plan_hash] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[plan_fingerprint] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[execution_plan] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[execution_class] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[budget] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[credential] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[token] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_adapter_cannot_reach_the_handler_without_the_registry - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_registry_failure_surfaces_as_classified_execution_failure - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_registry_permission_error_surfaces_as_authorization_rejection - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_boundary_3_registered_is_not_authorized_for_this_mission - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_boundary_4_authorized_is_not_proof_valid - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_boundary_5_valid_proof_is_not_execution_after_changes - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_every_rejected_request_never_invokes_handler_nor_registry - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_v45_adversarial.py::test_run_project_tests_is_bounded_and_not_shell - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
120 failed, 1604 passed, 1 skipped in 30.42s

## compileall output (last 100 lines)

## pytest output (last 400 lines)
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
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty execution run identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity

security/execution_proof.py:306: ExecutionProofError
____ test_stage_c_every_rejected_request_never_invokes_handler_nor_registry ____

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_stage_c_every_rejected_re0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7c8651ebe890>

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

tests/test_tool_adapter_stage_c.py:1289: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_tool_adapter_stage_c.py:1217: in _rejection_scenarios
    scenarios.append(("widening-argument", LOCAL_PROCESS_INFO_ADAPTER, _request(mission, _proof(mission), argument="ps aux")))
                                                                                         ^^^^^^^^^^^^^^^
tests/test_tool_adapter_stage_c.py:100: in _proof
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
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty execution run identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity

security/execution_proof.py:306: ExecutionProofError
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
>       proof = ExecutionAuthorizationProof.derive(mission_id="m1", request_id="req-1", tool="run_project_tests", argument=".", snapshot=snapshot, plan_hash="test-plan", mission_status="READY", lifecycle_revision=0)
                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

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
>               raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty execution run identity")
E               security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity

security/execution_proof.py:306: ExecutionProofError
=========================== short test summary info ============================
FAILED tests/test_b3_c4b_execution_plan_runtime.py::test_c4b_inv13_resume_cannot_widen_and_slice_proof_fails_closed - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_b3_c5_run_binding.py::test_legacy_proof_dict_without_run_id_deserializes_with_empty_run - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_b3_c5_run_binding.py::test_validate_against_mission_rejects_cross_run_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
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
FAILED tests/test_execution_proof_boundary.py::test_proof_bindings_reject_tool_argument_mission_and_request_substitution - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_expired_proof_is_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_forged_and_tampered_proofs_are_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_plan_mutation_invalidates_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_scope_mutation_invalidates_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_lifecycle_transition_invalidates_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_cancelled_and_recovery_missions_invalidate_normal_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_snapshot_rotation_invalidates_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_proof_from_another_mission_is_rejected_at_validation - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_unicode_argument_binding_round_trip - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_registry_boundary_rejects_foreign_and_forged_proofs - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_execution_class_mismatch_mission_proof_in_owner_direct_call - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_embedded_snapshot_identity_tamper_is_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_execution_proof_boundary.py::test_cancelled_and_terminal_status_proofs_cannot_execute - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_governed_execution.py::test_run_project_tests_uses_workspace_and_persists_evidence - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_r1_intent_characterization.py::test_r1c5_plan_mutation_invalidates_mission_bound_proof - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_real_handler_integration - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_evidence_record_is_structured_and_bound - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_result_envelope_separates_raw_normalized_evidence_error - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_normalization_is_deterministic - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_output_cannot_forge_envelope_metadata_or_provenance - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_malformed_argument_rejected_before_execution - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_unsupported_argument_type_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_forged_execution_class_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_missing_binary_fails_closed_with_no_fallback - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_wrong_tool_binding_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_argument_mismatch_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_wrong_mission_binding_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_wrong_request_binding_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_invalid_plan_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_stale_plan_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_forged_proof_signature_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_stale_expired_proof_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_dry_run_never_executes - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_execution_failure_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_timeout_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_normalization_failure_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_authority_shaped_output_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_evidence_failure_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_cleanup_runs_exactly_once_on_every_path[success] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_cleanup_runs_exactly_once_on_every_path[execution_failure] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_cleanup_runs_exactly_once_on_every_path[normalization_failure] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_cleanup_runs_exactly_once_on_every_path[evidence_failure] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_cleanup_runs_exactly_once_on_every_path[timeout] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_cleanup_failure_on_success_is_not_silent - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_cleanup_failure_does_not_mask_primary_error - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter.py::test_stage_b_every_rejected_request_never_invokes_handler_nor_registry - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_real_handler_integration - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_evidence_record_is_structured_and_bound - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_result_envelope_separates_raw_normalized_evidence_error - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_normalization_is_deterministic - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_output_cannot_forge_envelope_metadata_or_provenance - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_deterministic_shape_is_enforced - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_any_argument_is_widening_and_rejected[ps aux] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_any_argument_is_widening_and_rejected[--no-headers] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_any_argument_is_widening_and_rejected[1] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_any_argument_is_widening_and_rejected[argument3] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_any_argument_is_widening_and_rejected[123] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_any_argument_is_widening_and_rejected[True] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_forged_execution_class_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_missing_mission_object_rejected_for_mission_bound - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_proof_for_other_tool_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_proof_for_system_info_rejected_by_process_adapter - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_forged_proof_signature_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_expired_proof_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_proof_from_another_mission_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_proof_from_another_request_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_stale_plan_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_forged_plan_hash_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_stale_snapshot_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_stale_lifecycle_revision_rejected - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_dry_run_never_executes - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_dry_run_fails_closed_when_binary_missing - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_missing_ps_binary_fails_closed_with_no_fallback - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_execution_failure_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_timeout_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_normalization_failure_on_bad_shape_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_normalization_failure_on_count_mismatch_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_normalization_failure_on_non_dict_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_evidence_failure_classified - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_cleanup_runs_exactly_once_on_every_path[success] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_cleanup_runs_exactly_once_on_every_path[execution_failure] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_cleanup_runs_exactly_once_on_every_path[normalization_failure] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_cleanup_runs_exactly_once_on_every_path[evidence_failure] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_cleanup_runs_exactly_once_on_every_path[timeout] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_cleanup_failure_on_success_is_not_silent - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_cleanup_failure_does_not_mask_primary_error - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_cleanup_runs_on_dry_run_and_rejections - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[owner] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[owner_token] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[authorization] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[permission] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[scope] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[policy] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[proof] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[proof_signature] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[plan_hash] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[plan_fingerprint] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[execution_plan] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[execution_class] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[budget] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[credential] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_authority_shaped_output_rejected[token] - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_adapter_cannot_reach_the_handler_without_the_registry - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_registry_failure_surfaces_as_classified_execution_failure - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_registry_permission_error_surfaces_as_authorization_rejection - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_boundary_3_registered_is_not_authorized_for_this_mission - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_boundary_4_authorized_is_not_proof_valid - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_boundary_5_valid_proof_is_not_execution_after_changes - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_every_rejected_request_never_invokes_handler_nor_registry - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
FAILED tests/test_v45_adversarial.py::test_run_project_tests_is_bounded_and_not_shell - security.execution_proof.ExecutionProofError: PROOF_INCOMPLETE: mission-bound proof derivation requires a non-empty execution run identity
120 failed, 1604 passed, 1 skipped in 30.42s
