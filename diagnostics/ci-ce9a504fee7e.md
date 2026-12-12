# CI run ce9a504fee7e
result: FAILURE

## pytest failed
........................................................................ [  3%]
........................................................................ [  7%]
........................................................................ [ 11%]
........................................................................ [ 15%]
........................................................................ [ 19%]
........................................................................ [ 23%]
........................................................................ [ 27%]
........................................................................ [ 31%]
........................................................................ [ 35%]
........................................................................ [ 39%]
........................................................................ [ 43%]
........................................................................ [ 47%]
........................................................................ [ 51%]
................F.FFFF.................................................. [ 55%]
........................................................................ [ 59%]
........................................................................ [ 63%]
........................................................................ [ 67%]
........................................................................ [ 71%]
...................................s.................................... [ 75%]
........................................................................ [ 79%]
........................................................................ [ 83%]
........................................................................ [ 87%]
........................................................................ [ 91%]
........................................................................ [ 95%]
........................................................................ [ 99%]
.................                                                        [100%]
=================================== FAILURES ===================================
________________ test_proof_for_call_a_rejected_at_live_call_b _________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_proof_for_call_a_rejected0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x751447d23230>

    def test_proof_for_call_a_rejected_at_live_call_b(tmp_path, monkeypatch):
        """The core adversarial case: a correctly signed owner-direct proof minted
        for tool call A cannot execute at live tool call B (handler_calls == 0)."""
        calls = []
        _register_status(monkeypatch, calls)
        decision = _owner_decision(tmp_path, monkeypatch)
        proof = _derive(decision, tool_call_id="req-live:call-A")
        with pytest.raises(PermissionError) as excinfo:
            registry_execute(
                "status",
                None,
                authorization_decision=decision.decision,
                request_id="req-live",
                execution_proof=proof,
                tool_call_id="req-live:call-B",
            )
>       assert excinfo.value.code == RejectionCode.PROOF_BINDING_MISMATCH.value
               ^^^^^^^^^^^^^^^^^^
E       AttributeError: 'PermissionError' object has no attribute 'code'

tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py:87: AttributeError
_____________ test_empty_live_identity_cannot_match_a_bound_proof ______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_empty_live_identity_canno0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x751447d21b70>

    def test_empty_live_identity_cannot_match_a_bound_proof(tmp_path, monkeypatch):
        """An empty or whitespace live identity never satisfies a proof bound to a
        real tool call: the comparison runs and rejects (handler_calls == 0)."""
        calls = []
        _register_status(monkeypatch, calls)
        decision = _owner_decision(tmp_path, monkeypatch)
        proof = _derive(decision, tool_call_id="req-live:call-A")
        for live in ("", "   "):
            with pytest.raises(PermissionError) as excinfo:
                registry_execute(
                    "status",
                    None,
                    authorization_decision=decision.decision,
                    request_id="req-live",
                    execution_proof=proof,
                    tool_call_id=live,
                )
>           assert excinfo.value.code == RejectionCode.PROOF_BINDING_MISMATCH.value
                   ^^^^^^^^^^^^^^^^^^
E           AttributeError: 'PermissionError' object has no attribute 'code'

tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py:128: AttributeError
_______ test_stripped_proof_identity_rejected_even_without_live_identity _______

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_stripped_proof_identity_r0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x751447de92b0>

    def test_stripped_proof_identity_rejected_even_without_live_identity(tmp_path, monkeypatch):
        """Session 66 completeness is preserved at the gate: a resigned proof whose
        tool-call identity was stripped is rejected (PROOF_INCOMPLETE) even when
        the caller supplies no live identity (the comparison would be skipped)."""
        calls = []
        _register_status(monkeypatch, calls)
        decision = _owner_decision(tmp_path, monkeypatch)
        proof = _derive(decision, tool_call_id="req-live:call-A")
        stripped = dataclasses.replace(proof, tool_call_id="")
        binding = hashlib.sha256(
            json.dumps(stripped._binding_payload(), ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        ).hexdigest()
        object.__setattr__(stripped, "execution_binding_hash", binding)
        object.__setattr__(stripped, "proof_signature", hmac.new(_DECISION_SECRET, binding.encode("utf-8"), hashlib.sha256).hexdigest())
        with pytest.raises(PermissionError) as excinfo:
            registry_execute(
                "status",
                None,
                authorization_decision=decision.decision,
                request_id="req-live",
                execution_proof=stripped,
            )
>       assert excinfo.value.code == RejectionCode.PROOF_INCOMPLETE.value
               ^^^^^^^^^^^^^^^^^^
E       AttributeError: 'PermissionError' object has no attribute 'code'

tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py:154: AttributeError
_____________ test_cross_call_replay_with_stolen_decision_rejected _____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_cross_call_replay_with_st0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x751448325010>

    def test_cross_call_replay_with_stolen_decision_rejected(tmp_path, monkeypatch):
        """A second owner authenticated for the SAME tool under a DIFFERENT request
        cannot replay call A's proof: request binding classifies before the live
        tool-call comparison (handler_calls == 0)."""
        calls = []
        _register_status(monkeypatch, calls)
        decision_a = _owner_decision(tmp_path, monkeypatch, request_id="req-A")
>       proof = _derive(decision_a, tool_call_id="req-A:call-A")
                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py:165: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py:62: in _derive
    return OwnerDirectBoundary.derive(
security/execution_boundary.py:101: in derive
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
>               raise ExecutionProofError(RejectionCode.PROOF_BINDING_MISMATCH.value, "authorization decision does not match tool, arguments, or request")
E               security.execution_proof.ExecutionProofError: PROOF_BINDING_MISMATCH: authorization decision does not match tool, arguments, or request

security/execution_proof.py:280: ExecutionProofError
__________ test_expired_proof_precedence_over_live_identity_mismatch ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_expired_proof_precedence_0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7514473c7a80>

    def test_expired_proof_precedence_over_live_identity_mismatch(tmp_path, monkeypatch):
        """The established taxonomy keeps precedence: expiry classifies before the
        live tool-call comparison (handler_calls == 0)."""
        calls = []
        _register_status(monkeypatch, calls)
        decision = _owner_decision(tmp_path, monkeypatch)
        proof = _derive(decision, tool_call_id="req-live:call-A")
        expired = dataclasses.replace(
            proof,
            created_at=(datetime.now(timezone.utc) - timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
            expires_at=(datetime.now(timezone.utc) - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        )
        binding = hashlib.sha256(
            json.dumps(expired._binding_payload(), ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        ).hexdigest()
        object.__setattr__(expired, "execution_binding_hash", binding)
        object.__setattr__(expired, "proof_signature", hmac.new(_DECISION_SECRET, binding.encode("utf-8"), hashlib.sha256).hexdigest())
        with pytest.raises(PermissionError) as excinfo:
            registry_execute(
                "status",
                None,
                authorization_decision=decision.decision,
                request_id="req-live",
                execution_proof=expired,
                tool_call_id="req-live:call-B",
            )
>       assert excinfo.value.code == RejectionCode.PROOF_EXPIRED.value
               ^^^^^^^^^^^^^^^^^^
E       AttributeError: 'PermissionError' object has no attribute 'code'

tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py:207: AttributeError
=========================== short test summary info ============================
FAILED tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py::test_proof_for_call_a_rejected_at_live_call_b - AttributeError: 'PermissionError' object has no attribute 'code'
FAILED tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py::test_empty_live_identity_cannot_match_a_bound_proof - AttributeError: 'PermissionError' object has no attribute 'code'
FAILED tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py::test_stripped_proof_identity_rejected_even_without_live_identity - AttributeError: 'PermissionError' object has no attribute 'code'
FAILED tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py::test_cross_call_replay_with_stolen_decision_rejected - security.execution_proof.ExecutionProofError: PROOF_BINDING_MISMATCH: authorization decision does not match tool, arguments, or request
FAILED tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py::test_expired_proof_precedence_over_live_identity_mismatch - AttributeError: 'PermissionError' object has no attribute 'code'
5 failed, 1811 passed, 1 skipped in 33.08s

## compileall output (last 100 lines)

## pytest output (last 400 lines)
........................................................................ [  3%]
........................................................................ [  7%]
........................................................................ [ 11%]
........................................................................ [ 15%]
........................................................................ [ 19%]
........................................................................ [ 23%]
........................................................................ [ 27%]
........................................................................ [ 31%]
........................................................................ [ 35%]
........................................................................ [ 39%]
........................................................................ [ 43%]
........................................................................ [ 47%]
........................................................................ [ 51%]
................F.FFFF.................................................. [ 55%]
........................................................................ [ 59%]
........................................................................ [ 63%]
........................................................................ [ 67%]
........................................................................ [ 71%]
...................................s.................................... [ 75%]
........................................................................ [ 79%]
........................................................................ [ 83%]
........................................................................ [ 87%]
........................................................................ [ 91%]
........................................................................ [ 95%]
........................................................................ [ 99%]
.................                                                        [100%]
=================================== FAILURES ===================================
________________ test_proof_for_call_a_rejected_at_live_call_b _________________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_proof_for_call_a_rejected0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x751447d23230>

    def test_proof_for_call_a_rejected_at_live_call_b(tmp_path, monkeypatch):
        """The core adversarial case: a correctly signed owner-direct proof minted
        for tool call A cannot execute at live tool call B (handler_calls == 0)."""
        calls = []
        _register_status(monkeypatch, calls)
        decision = _owner_decision(tmp_path, monkeypatch)
        proof = _derive(decision, tool_call_id="req-live:call-A")
        with pytest.raises(PermissionError) as excinfo:
            registry_execute(
                "status",
                None,
                authorization_decision=decision.decision,
                request_id="req-live",
                execution_proof=proof,
                tool_call_id="req-live:call-B",
            )
>       assert excinfo.value.code == RejectionCode.PROOF_BINDING_MISMATCH.value
               ^^^^^^^^^^^^^^^^^^
E       AttributeError: 'PermissionError' object has no attribute 'code'

tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py:87: AttributeError
_____________ test_empty_live_identity_cannot_match_a_bound_proof ______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_empty_live_identity_canno0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x751447d21b70>

    def test_empty_live_identity_cannot_match_a_bound_proof(tmp_path, monkeypatch):
        """An empty or whitespace live identity never satisfies a proof bound to a
        real tool call: the comparison runs and rejects (handler_calls == 0)."""
        calls = []
        _register_status(monkeypatch, calls)
        decision = _owner_decision(tmp_path, monkeypatch)
        proof = _derive(decision, tool_call_id="req-live:call-A")
        for live in ("", "   "):
            with pytest.raises(PermissionError) as excinfo:
                registry_execute(
                    "status",
                    None,
                    authorization_decision=decision.decision,
                    request_id="req-live",
                    execution_proof=proof,
                    tool_call_id=live,
                )
>           assert excinfo.value.code == RejectionCode.PROOF_BINDING_MISMATCH.value
                   ^^^^^^^^^^^^^^^^^^
E           AttributeError: 'PermissionError' object has no attribute 'code'

tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py:128: AttributeError
_______ test_stripped_proof_identity_rejected_even_without_live_identity _______

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_stripped_proof_identity_r0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x751447de92b0>

    def test_stripped_proof_identity_rejected_even_without_live_identity(tmp_path, monkeypatch):
        """Session 66 completeness is preserved at the gate: a resigned proof whose
        tool-call identity was stripped is rejected (PROOF_INCOMPLETE) even when
        the caller supplies no live identity (the comparison would be skipped)."""
        calls = []
        _register_status(monkeypatch, calls)
        decision = _owner_decision(tmp_path, monkeypatch)
        proof = _derive(decision, tool_call_id="req-live:call-A")
        stripped = dataclasses.replace(proof, tool_call_id="")
        binding = hashlib.sha256(
            json.dumps(stripped._binding_payload(), ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        ).hexdigest()
        object.__setattr__(stripped, "execution_binding_hash", binding)
        object.__setattr__(stripped, "proof_signature", hmac.new(_DECISION_SECRET, binding.encode("utf-8"), hashlib.sha256).hexdigest())
        with pytest.raises(PermissionError) as excinfo:
            registry_execute(
                "status",
                None,
                authorization_decision=decision.decision,
                request_id="req-live",
                execution_proof=stripped,
            )
>       assert excinfo.value.code == RejectionCode.PROOF_INCOMPLETE.value
               ^^^^^^^^^^^^^^^^^^
E       AttributeError: 'PermissionError' object has no attribute 'code'

tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py:154: AttributeError
_____________ test_cross_call_replay_with_stolen_decision_rejected _____________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_cross_call_replay_with_st0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x751448325010>

    def test_cross_call_replay_with_stolen_decision_rejected(tmp_path, monkeypatch):
        """A second owner authenticated for the SAME tool under a DIFFERENT request
        cannot replay call A's proof: request binding classifies before the live
        tool-call comparison (handler_calls == 0)."""
        calls = []
        _register_status(monkeypatch, calls)
        decision_a = _owner_decision(tmp_path, monkeypatch, request_id="req-A")
>       proof = _derive(decision_a, tool_call_id="req-A:call-A")
                ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py:165: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py:62: in _derive
    return OwnerDirectBoundary.derive(
security/execution_boundary.py:101: in derive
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
>               raise ExecutionProofError(RejectionCode.PROOF_BINDING_MISMATCH.value, "authorization decision does not match tool, arguments, or request")
E               security.execution_proof.ExecutionProofError: PROOF_BINDING_MISMATCH: authorization decision does not match tool, arguments, or request

security/execution_proof.py:280: ExecutionProofError
__________ test_expired_proof_precedence_over_live_identity_mismatch ___________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_expired_proof_precedence_0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7514473c7a80>

    def test_expired_proof_precedence_over_live_identity_mismatch(tmp_path, monkeypatch):
        """The established taxonomy keeps precedence: expiry classifies before the
        live tool-call comparison (handler_calls == 0)."""
        calls = []
        _register_status(monkeypatch, calls)
        decision = _owner_decision(tmp_path, monkeypatch)
        proof = _derive(decision, tool_call_id="req-live:call-A")
        expired = dataclasses.replace(
            proof,
            created_at=(datetime.now(timezone.utc) - timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
            expires_at=(datetime.now(timezone.utc) - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        )
        binding = hashlib.sha256(
            json.dumps(expired._binding_payload(), ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        ).hexdigest()
        object.__setattr__(expired, "execution_binding_hash", binding)
        object.__setattr__(expired, "proof_signature", hmac.new(_DECISION_SECRET, binding.encode("utf-8"), hashlib.sha256).hexdigest())
        with pytest.raises(PermissionError) as excinfo:
            registry_execute(
                "status",
                None,
                authorization_decision=decision.decision,
                request_id="req-live",
                execution_proof=expired,
                tool_call_id="req-live:call-B",
            )
>       assert excinfo.value.code == RejectionCode.PROOF_EXPIRED.value
               ^^^^^^^^^^^^^^^^^^
E       AttributeError: 'PermissionError' object has no attribute 'code'

tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py:207: AttributeError
=========================== short test summary info ============================
FAILED tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py::test_proof_for_call_a_rejected_at_live_call_b - AttributeError: 'PermissionError' object has no attribute 'code'
FAILED tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py::test_empty_live_identity_cannot_match_a_bound_proof - AttributeError: 'PermissionError' object has no attribute 'code'
FAILED tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py::test_stripped_proof_identity_rejected_even_without_live_identity - AttributeError: 'PermissionError' object has no attribute 'code'
FAILED tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py::test_cross_call_replay_with_stolen_decision_rejected - security.execution_proof.ExecutionProofError: PROOF_BINDING_MISMATCH: authorization decision does not match tool, arguments, or request
FAILED tests/test_owner_direct_tool_call_identity_live_gate_fail_closed.py::test_expired_proof_precedence_over_live_identity_mismatch - AttributeError: 'PermissionError' object has no attribute 'code'
5 failed, 1811 passed, 1 skipped in 33.08s
