# CI run be1e5d6dd81b
result: FAILURE

## pytest failed
........................................................................ [  3%]
........................................................................ [  7%]
........................................................................ [ 11%]
.....................................................................FFF [ 14%]
..F..................................................................... [ 18%]
........................................................................ [ 22%]
........................................................................ [ 26%]
........................................................................ [ 29%]
........................................................................ [ 33%]
........................................................................ [ 37%]
........................................................................ [ 41%]
........................................................................ [ 44%]
........................................................................ [ 48%]
........................................................................ [ 52%]
........................................................................ [ 56%]
........................................................................ [ 59%]
........................................................................ [ 63%]
........................................................................ [ 67%]
........................................................s.F.........F... [ 71%]
.......................F...........................s.................... [ 74%]
........................................................................ [ 78%]
........................................................................ [ 82%]
........................................................................ [ 86%]
....................................FF.F................................ [ 89%]
........................................................................ [ 93%]
........................................................................ [ 97%]
....................................................                     [100%]
=================================== FAILURES ===================================
_____________ test_forged_fingerprint_only_stored_plan_is_rejected _____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_forged_fingerprint_only_s0')

    def test_forged_fingerprint_only_stored_plan_is_rejected(tmp_path):
        mission, proof = _bound_mission_with_proof(tmp_path)
        mission.progress["execution_plan"] = {"plan_fingerprint": proof.plan_hash}
        ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
        assert not ok
        assert code == RejectionCode.PLAN_MISMATCH.value
>       assert "bound execution plan is invalid" in reason
E       AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'

tests/test_bound_plan_identity_fail_closed.py:133: AssertionError
__________________ test_tampered_action_tool_name_is_rejected __________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_tampered_action_tool_name0')

    def test_tampered_action_tool_name_is_rejected(tmp_path):
        mission, proof = _bound_mission_with_proof(tmp_path)
        stored = dict(mission.progress["execution_plan"])
        stored["actions"] = [dict(stored["actions"][0], tool_name="search")]
        mission.progress["execution_plan"] = stored
        ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
        assert not ok
        assert code == RejectionCode.PLAN_MISMATCH.value
>       assert "bound execution plan is invalid" in reason
E       AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'

tests/test_bound_plan_identity_fail_closed.py:144: AssertionError
_________________ test_tampered_action_arguments_are_rejected __________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_tampered_action_arguments0')

    def test_tampered_action_arguments_are_rejected(tmp_path):
        mission, proof = _bound_mission_with_proof(tmp_path)
        stored = dict(mission.progress["execution_plan"])
        # Classification B note: tampering arguments_fingerprint alone is
        # self-healing by construction (ActionIntent recomputes the canonical
        # fingerprint from the arguments, so the stored mutation is ignored and
        # the plan reconstructs unchanged). The real tamper is mutating the
        # arguments themselves: the recomputed fingerprint then diverges from
        # the stored plan_fingerprint and reconstruction fails closed.
        stored["actions"] = [dict(stored["actions"][0], arguments={"query": "evil"})]
        mission.progress["execution_plan"] = stored
        ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
        assert not ok
        assert code == RejectionCode.PLAN_MISMATCH.value
>       assert "bound execution plan is invalid" in reason
E       AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'

tests/test_bound_plan_identity_fail_closed.py:161: AssertionError
____________ test_signed_proof_of_forged_binding_is_still_rejected _____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_signed_proof_of_forged_bi0')

    def test_signed_proof_of_forged_binding_is_still_rejected(tmp_path):
        """A resigned proof bound to a fingerprint-only stored stub fails closed."""
        mission, proof = _bound_mission_with_proof(tmp_path)
        forged_fingerprint = proof.plan_hash
        mission.progress["execution_plan"] = {"plan_fingerprint": forged_fingerprint}
        forged = _resign(dataclasses.replace(proof, plan_hash=forged_fingerprint))
        ok, reason, code = MissionExecutionBoundary.validate(forged, mission)
        assert not ok
        assert code == RejectionCode.PLAN_MISMATCH.value
>       assert "bound execution plan is invalid" in reason
E       AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'

tests/test_bound_plan_identity_fail_closed.py:193: AssertionError
____________________ test_proof_layer_plan_gate_drift_guard ____________________

    def test_proof_layer_plan_gate_drift_guard():
        """Drift guard: the fail-closed contract lives in the proof layer, the
        boundary supplies the verified identity, and the proof layer never
        imports the canonical layer (module level)."""
        src = inspect.getsource(ep_module)
        assert "if plan_identity is None:" in src
        assert "not verified by the canonical boundary" in src
        assert "Session 80 (B3-H2)" in src
        assert "from security.execution_plan_runtime" not in src
        ebsrc = inspect.getsource(eb_module)
        assert "plan_identity=verified_plan_identity" in ebsrc
        assert "Session 80 (B3-H2)" in ebsrc
        eprsrc = inspect.getsource(epr_module)
>       assert eprsrc.count("return verified_mission_plan_identity(mission)") >= 2
E       assert 1 >= 2
E        +  where 1 = <built-in method count of str object at 0x55b79631c7d0>('return verified_mission_plan_identity(mission)')
E        +    where <built-in method count of str object at 0x55b79631c7d0> = 'from __future__ import annotations\n\n"""B3-C4B: canonical ExecutionPlan runtime integration.\n\nThis module is the s...nPlanError, ActionIntentError, TaskIntentError, OwnerBudgetError, ValueError, PermissionError):\n        return None\n'.count

tests/test_proof_layer_plan_identity_verified_not_trusted.py:280: AssertionError
______________ test_valid_default_window_still_passes_both_gates _______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_valid_default_window_stil0')

    def test_valid_default_window_still_passes_both_gates(tmp_path):
        mission = _mission(_runtime(tmp_path))
        proof = _derive(mission)
        ok_v, reason_v, _ = ExecutionAuthorizationProof.verify(
            proof, name="status", argument=None,
            mission_id=mission.mission_id, request_id=mission.request_id,
            run_id=str(mission.progress["model_run_id"]),
        )
        assert ok_v, reason_v
        ok, reason, _ = ExecutionAuthorizationProof.validate_against_mission(proof, mission)
>       assert ok, reason
E       AssertionError: mission plan identity was not verified by the canonical boundary
E       assert False

tests/test_proof_window_cap_fail_closed.py:241: AssertionError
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
        proof = ExecutionAuthorizationProof.derive(
            mission_id=mission.mission_id,
            request_id=mission.request_id,
            tool="status",
            argument=None,
            snapshot=snapshot,
            mission_status=mission.status.value,
            lifecycle_revision=len(mission.transitions),
            plan_hash=mission.plan.fingerprint,
            run_id="run-c5",
            tool_call_id="call-r1c5",
            execution_class="MISSION_BOUND",
        )
        ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, mission)
>       assert ok is True, (reason, code)
E       AssertionError: ('mission plan identity was not verified by the canonical boundary', 'PLAN_MISMATCH')
E       assert False is True

tests/test_r1_intent_characterization.py:377: AssertionError
______ test_unregistered_tool_in_stored_plan_is_rejected_at_the_boundary _______

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_unregistered_tool_in_stor0')

    def test_unregistered_tool_in_stored_plan_is_rejected_at_the_boundary(tmp_path):
        mission, proof = _bound_mission_with_proof(tmp_path)
        _tamper_tool(mission)
        ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
        assert not ok
        assert code == RejectionCode.PLAN_MISMATCH.value
>       assert "bound execution plan is invalid" in reason
E       AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'

tests/test_stored_plan_registered_containment_fail_closed.py:143: AssertionError
_________ test_registered_containment_precedes_fingerprint_comparison __________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_registered_containment_pr0')

    def test_registered_containment_precedes_fingerprint_comparison(tmp_path):
        """The inventory check fires before the stored fingerprints are compared."""
        mission, proof = _bound_mission_with_proof(tmp_path)
        stored = _tamper_tool(mission)
        # Strip the stored mission binding as well: the registered containment
        # rejection must still be classified first.
        stored["mission_fingerprint"] = ""
        mission.progress["execution_plan"] = stored
        ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
        assert not ok
        assert code == RejectionCode.PLAN_MISMATCH.value
>       assert "registered tool inventory" in reason
E       AssertionError: assert 'registered tool inventory' in 'mission plan changed after proof derivation'

tests/test_stored_plan_registered_containment_fail_closed.py:159: AssertionError
_ test_unregistered_tool_inside_snapshot_allowlist_still_rejected_at_the_boundary _

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_unregistered_tool_inside_0')

    def test_unregistered_tool_inside_snapshot_allowlist_still_rejected_at_the_boundary(tmp_path):
        """Even a compat snapshot allowlisting the legacy name does not save it.
    
        Classification B (CI a9da959366d8, 1 failed/1897): the snapshot layer is
        itself fail-closed on unregistered names -- mutating the live snapshot to
        allowlist "write" is classified SNAPSHOT_INVALID by the proof gate
        BEFORE the plan reconstruction runs. Both classifications are fail-closed
        and pre-execution; the plan-layer inventory rejection itself is proven
        deterministically by the boundary and entry-gate tests above with the
        honest snapshot left untouched.
        """
        mission, proof = _bound_mission_with_proof(tmp_path)
        snapshot = dict(mission.authorization_snapshot or {})
        snapshot["allowed_tools"] = sorted(set(snapshot.get("allowed_tools") or ()) | {UNREGISTERED_TOOL})
        if "allowed_actions" in snapshot:
            snapshot["allowed_actions"] = sorted(set(snapshot["allowed_actions"]) | {UNREGISTERED_TOOL})
        mission.authorization_snapshot = snapshot
        _tamper_tool(mission)
        ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
        assert not ok
        assert code in (
            RejectionCode.SNAPSHOT_INVALID.value,
            RejectionCode.PLAN_MISMATCH.value,
        )
        if code == RejectionCode.PLAN_MISMATCH.value:
>           assert "registered tool inventory" in reason
E           AssertionError: assert 'registered tool inventory' in 'mission plan changed after proof derivation'

tests/test_stored_plan_registered_containment_fail_closed.py:196: AssertionError
=========================== short test summary info ============================
FAILED tests/test_bound_plan_identity_fail_closed.py::test_forged_fingerprint_only_stored_plan_is_rejected - AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'
FAILED tests/test_bound_plan_identity_fail_closed.py::test_tampered_action_tool_name_is_rejected - AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'
FAILED tests/test_bound_plan_identity_fail_closed.py::test_tampered_action_arguments_are_rejected - AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'
FAILED tests/test_bound_plan_identity_fail_closed.py::test_signed_proof_of_forged_binding_is_still_rejected - AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'
FAILED tests/test_proof_layer_plan_identity_verified_not_trusted.py::test_proof_layer_plan_gate_drift_guard - assert 1 >= 2
 +  where 1 = <built-in method count of str object at 0x55b79631c7d0>('return verified_mission_plan_identity(mission)')
 +    where <built-in method count of str object at 0x55b79631c7d0> = 'from __future__ import annotations\n\n"""B3-C4B: canonical ExecutionPlan runtime integration.\n\nThis module is the s...nPlanError, ActionIntentError, TaskIntentError, OwnerBudgetError, ValueError, PermissionError):\n        return None\n'.count
FAILED tests/test_proof_window_cap_fail_closed.py::test_valid_default_window_still_passes_both_gates - AssertionError: mission plan identity was not verified by the canonical boundary
assert False
FAILED tests/test_r1_intent_characterization.py::test_r1c5_plan_mutation_invalidates_mission_bound_proof - AssertionError: ('mission plan identity was not verified by the canonical boundary', 'PLAN_MISMATCH')
assert False is True
FAILED tests/test_stored_plan_registered_containment_fail_closed.py::test_unregistered_tool_in_stored_plan_is_rejected_at_the_boundary - AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'
FAILED tests/test_stored_plan_registered_containment_fail_closed.py::test_registered_containment_precedes_fingerprint_comparison - AssertionError: assert 'registered tool inventory' in 'mission plan changed after proof derivation'
FAILED tests/test_stored_plan_registered_containment_fail_closed.py::test_unregistered_tool_inside_snapshot_allowlist_still_rejected_at_the_boundary - AssertionError: assert 'registered tool inventory' in 'mission plan changed after proof derivation'
10 failed, 1912 passed, 2 skipped in 38.91s

## compileall output (last 100 lines)

## pytest output (last 400 lines)
........................................................................ [  3%]
........................................................................ [  7%]
........................................................................ [ 11%]
.....................................................................FFF [ 14%]
..F..................................................................... [ 18%]
........................................................................ [ 22%]
........................................................................ [ 26%]
........................................................................ [ 29%]
........................................................................ [ 33%]
........................................................................ [ 37%]
........................................................................ [ 41%]
........................................................................ [ 44%]
........................................................................ [ 48%]
........................................................................ [ 52%]
........................................................................ [ 56%]
........................................................................ [ 59%]
........................................................................ [ 63%]
........................................................................ [ 67%]
........................................................s.F.........F... [ 71%]
.......................F...........................s.................... [ 74%]
........................................................................ [ 78%]
........................................................................ [ 82%]
........................................................................ [ 86%]
....................................FF.F................................ [ 89%]
........................................................................ [ 93%]
........................................................................ [ 97%]
....................................................                     [100%]
=================================== FAILURES ===================================
_____________ test_forged_fingerprint_only_stored_plan_is_rejected _____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_forged_fingerprint_only_s0')

    def test_forged_fingerprint_only_stored_plan_is_rejected(tmp_path):
        mission, proof = _bound_mission_with_proof(tmp_path)
        mission.progress["execution_plan"] = {"plan_fingerprint": proof.plan_hash}
        ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
        assert not ok
        assert code == RejectionCode.PLAN_MISMATCH.value
>       assert "bound execution plan is invalid" in reason
E       AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'

tests/test_bound_plan_identity_fail_closed.py:133: AssertionError
__________________ test_tampered_action_tool_name_is_rejected __________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_tampered_action_tool_name0')

    def test_tampered_action_tool_name_is_rejected(tmp_path):
        mission, proof = _bound_mission_with_proof(tmp_path)
        stored = dict(mission.progress["execution_plan"])
        stored["actions"] = [dict(stored["actions"][0], tool_name="search")]
        mission.progress["execution_plan"] = stored
        ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
        assert not ok
        assert code == RejectionCode.PLAN_MISMATCH.value
>       assert "bound execution plan is invalid" in reason
E       AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'

tests/test_bound_plan_identity_fail_closed.py:144: AssertionError
_________________ test_tampered_action_arguments_are_rejected __________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_tampered_action_arguments0')

    def test_tampered_action_arguments_are_rejected(tmp_path):
        mission, proof = _bound_mission_with_proof(tmp_path)
        stored = dict(mission.progress["execution_plan"])
        # Classification B note: tampering arguments_fingerprint alone is
        # self-healing by construction (ActionIntent recomputes the canonical
        # fingerprint from the arguments, so the stored mutation is ignored and
        # the plan reconstructs unchanged). The real tamper is mutating the
        # arguments themselves: the recomputed fingerprint then diverges from
        # the stored plan_fingerprint and reconstruction fails closed.
        stored["actions"] = [dict(stored["actions"][0], arguments={"query": "evil"})]
        mission.progress["execution_plan"] = stored
        ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
        assert not ok
        assert code == RejectionCode.PLAN_MISMATCH.value
>       assert "bound execution plan is invalid" in reason
E       AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'

tests/test_bound_plan_identity_fail_closed.py:161: AssertionError
____________ test_signed_proof_of_forged_binding_is_still_rejected _____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_signed_proof_of_forged_bi0')

    def test_signed_proof_of_forged_binding_is_still_rejected(tmp_path):
        """A resigned proof bound to a fingerprint-only stored stub fails closed."""
        mission, proof = _bound_mission_with_proof(tmp_path)
        forged_fingerprint = proof.plan_hash
        mission.progress["execution_plan"] = {"plan_fingerprint": forged_fingerprint}
        forged = _resign(dataclasses.replace(proof, plan_hash=forged_fingerprint))
        ok, reason, code = MissionExecutionBoundary.validate(forged, mission)
        assert not ok
        assert code == RejectionCode.PLAN_MISMATCH.value
>       assert "bound execution plan is invalid" in reason
E       AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'

tests/test_bound_plan_identity_fail_closed.py:193: AssertionError
____________________ test_proof_layer_plan_gate_drift_guard ____________________

    def test_proof_layer_plan_gate_drift_guard():
        """Drift guard: the fail-closed contract lives in the proof layer, the
        boundary supplies the verified identity, and the proof layer never
        imports the canonical layer (module level)."""
        src = inspect.getsource(ep_module)
        assert "if plan_identity is None:" in src
        assert "not verified by the canonical boundary" in src
        assert "Session 80 (B3-H2)" in src
        assert "from security.execution_plan_runtime" not in src
        ebsrc = inspect.getsource(eb_module)
        assert "plan_identity=verified_plan_identity" in ebsrc
        assert "Session 80 (B3-H2)" in ebsrc
        eprsrc = inspect.getsource(epr_module)
>       assert eprsrc.count("return verified_mission_plan_identity(mission)") >= 2
E       assert 1 >= 2
E        +  where 1 = <built-in method count of str object at 0x55b79631c7d0>('return verified_mission_plan_identity(mission)')
E        +    where <built-in method count of str object at 0x55b79631c7d0> = 'from __future__ import annotations\n\n"""B3-C4B: canonical ExecutionPlan runtime integration.\n\nThis module is the s...nPlanError, ActionIntentError, TaskIntentError, OwnerBudgetError, ValueError, PermissionError):\n        return None\n'.count

tests/test_proof_layer_plan_identity_verified_not_trusted.py:280: AssertionError
______________ test_valid_default_window_still_passes_both_gates _______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_valid_default_window_stil0')

    def test_valid_default_window_still_passes_both_gates(tmp_path):
        mission = _mission(_runtime(tmp_path))
        proof = _derive(mission)
        ok_v, reason_v, _ = ExecutionAuthorizationProof.verify(
            proof, name="status", argument=None,
            mission_id=mission.mission_id, request_id=mission.request_id,
            run_id=str(mission.progress["model_run_id"]),
        )
        assert ok_v, reason_v
        ok, reason, _ = ExecutionAuthorizationProof.validate_against_mission(proof, mission)
>       assert ok, reason
E       AssertionError: mission plan identity was not verified by the canonical boundary
E       assert False

tests/test_proof_window_cap_fail_closed.py:241: AssertionError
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
        proof = ExecutionAuthorizationProof.derive(
            mission_id=mission.mission_id,
            request_id=mission.request_id,
            tool="status",
            argument=None,
            snapshot=snapshot,
            mission_status=mission.status.value,
            lifecycle_revision=len(mission.transitions),
            plan_hash=mission.plan.fingerprint,
            run_id="run-c5",
            tool_call_id="call-r1c5",
            execution_class="MISSION_BOUND",
        )
        ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, mission)
>       assert ok is True, (reason, code)
E       AssertionError: ('mission plan identity was not verified by the canonical boundary', 'PLAN_MISMATCH')
E       assert False is True

tests/test_r1_intent_characterization.py:377: AssertionError
______ test_unregistered_tool_in_stored_plan_is_rejected_at_the_boundary _______

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_unregistered_tool_in_stor0')

    def test_unregistered_tool_in_stored_plan_is_rejected_at_the_boundary(tmp_path):
        mission, proof = _bound_mission_with_proof(tmp_path)
        _tamper_tool(mission)
        ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
        assert not ok
        assert code == RejectionCode.PLAN_MISMATCH.value
>       assert "bound execution plan is invalid" in reason
E       AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'

tests/test_stored_plan_registered_containment_fail_closed.py:143: AssertionError
_________ test_registered_containment_precedes_fingerprint_comparison __________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_registered_containment_pr0')

    def test_registered_containment_precedes_fingerprint_comparison(tmp_path):
        """The inventory check fires before the stored fingerprints are compared."""
        mission, proof = _bound_mission_with_proof(tmp_path)
        stored = _tamper_tool(mission)
        # Strip the stored mission binding as well: the registered containment
        # rejection must still be classified first.
        stored["mission_fingerprint"] = ""
        mission.progress["execution_plan"] = stored
        ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
        assert not ok
        assert code == RejectionCode.PLAN_MISMATCH.value
>       assert "registered tool inventory" in reason
E       AssertionError: assert 'registered tool inventory' in 'mission plan changed after proof derivation'

tests/test_stored_plan_registered_containment_fail_closed.py:159: AssertionError
_ test_unregistered_tool_inside_snapshot_allowlist_still_rejected_at_the_boundary _

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_unregistered_tool_inside_0')

    def test_unregistered_tool_inside_snapshot_allowlist_still_rejected_at_the_boundary(tmp_path):
        """Even a compat snapshot allowlisting the legacy name does not save it.
    
        Classification B (CI a9da959366d8, 1 failed/1897): the snapshot layer is
        itself fail-closed on unregistered names -- mutating the live snapshot to
        allowlist "write" is classified SNAPSHOT_INVALID by the proof gate
        BEFORE the plan reconstruction runs. Both classifications are fail-closed
        and pre-execution; the plan-layer inventory rejection itself is proven
        deterministically by the boundary and entry-gate tests above with the
        honest snapshot left untouched.
        """
        mission, proof = _bound_mission_with_proof(tmp_path)
        snapshot = dict(mission.authorization_snapshot or {})
        snapshot["allowed_tools"] = sorted(set(snapshot.get("allowed_tools") or ()) | {UNREGISTERED_TOOL})
        if "allowed_actions" in snapshot:
            snapshot["allowed_actions"] = sorted(set(snapshot["allowed_actions"]) | {UNREGISTERED_TOOL})
        mission.authorization_snapshot = snapshot
        _tamper_tool(mission)
        ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
        assert not ok
        assert code in (
            RejectionCode.SNAPSHOT_INVALID.value,
            RejectionCode.PLAN_MISMATCH.value,
        )
        if code == RejectionCode.PLAN_MISMATCH.value:
>           assert "registered tool inventory" in reason
E           AssertionError: assert 'registered tool inventory' in 'mission plan changed after proof derivation'

tests/test_stored_plan_registered_containment_fail_closed.py:196: AssertionError
=========================== short test summary info ============================
FAILED tests/test_bound_plan_identity_fail_closed.py::test_forged_fingerprint_only_stored_plan_is_rejected - AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'
FAILED tests/test_bound_plan_identity_fail_closed.py::test_tampered_action_tool_name_is_rejected - AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'
FAILED tests/test_bound_plan_identity_fail_closed.py::test_tampered_action_arguments_are_rejected - AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'
FAILED tests/test_bound_plan_identity_fail_closed.py::test_signed_proof_of_forged_binding_is_still_rejected - AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'
FAILED tests/test_proof_layer_plan_identity_verified_not_trusted.py::test_proof_layer_plan_gate_drift_guard - assert 1 >= 2
 +  where 1 = <built-in method count of str object at 0x55b79631c7d0>('return verified_mission_plan_identity(mission)')
 +    where <built-in method count of str object at 0x55b79631c7d0> = 'from __future__ import annotations\n\n"""B3-C4B: canonical ExecutionPlan runtime integration.\n\nThis module is the s...nPlanError, ActionIntentError, TaskIntentError, OwnerBudgetError, ValueError, PermissionError):\n        return None\n'.count
FAILED tests/test_proof_window_cap_fail_closed.py::test_valid_default_window_still_passes_both_gates - AssertionError: mission plan identity was not verified by the canonical boundary
assert False
FAILED tests/test_r1_intent_characterization.py::test_r1c5_plan_mutation_invalidates_mission_bound_proof - AssertionError: ('mission plan identity was not verified by the canonical boundary', 'PLAN_MISMATCH')
assert False is True
FAILED tests/test_stored_plan_registered_containment_fail_closed.py::test_unregistered_tool_in_stored_plan_is_rejected_at_the_boundary - AssertionError: assert 'bound execution plan is invalid' in 'mission plan changed after proof derivation'
FAILED tests/test_stored_plan_registered_containment_fail_closed.py::test_registered_containment_precedes_fingerprint_comparison - AssertionError: assert 'registered tool inventory' in 'mission plan changed after proof derivation'
FAILED tests/test_stored_plan_registered_containment_fail_closed.py::test_unregistered_tool_inside_snapshot_allowlist_still_rejected_at_the_boundary - AssertionError: assert 'registered tool inventory' in 'mission plan changed after proof derivation'
10 failed, 1912 passed, 2 skipped in 38.91s
