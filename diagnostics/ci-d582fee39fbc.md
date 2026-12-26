# CI run d582fee39fbc
result: FAILURE

## pytest failed
........................................................................ [  3%]
.........................................F.............................. [  7%]
........................................................................ [ 10%]
........................................................................ [ 14%]
........................................................................ [ 18%]
........................................................................ [ 21%]
........................................................................ [ 25%]
........................................................................ [ 28%]
........................................................................ [ 32%]
........................................................................ [ 36%]
........................................................................ [ 39%]
........................................................................ [ 43%]
........................................................................ [ 46%]
........................................................................ [ 50%]
........................................................................ [ 54%]
........................................................................ [ 57%]
........................................................................ [ 61%]
........................................................................ [ 64%]
........................................................................ [ 68%]
....................................s................................... [ 72%]
...............................s........................................ [ 75%]
........................................................................ [ 79%]
........................................................................ [ 83%]
........................................................................ [ 86%]
........................................................................ [ 90%]
........................................................................ [ 93%]
........................................................................ [ 97%]
...................................................                      [100%]
=================================== FAILURES ===================================
_____________________ test_identifier_keys_still_accepted ______________________

isolated_auth_dbs = PosixPath('/tmp/pytest-of-runner/pytest-0/test_identifier_keys_still_acc0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7f82489953b0>

    def test_identifier_keys_still_accepted(isolated_auth_dbs, monkeypatch):
        provider = FinalProvider()
        monkeypatch.setattr(chat_mod.RUNTIME, "router", ModelRouter([provider]))
>       result = chat_mod.chat(_chat_payload({"scope_context": {"target_id": "local-workspace", "url": "https://example.com"}}), owner_session_token="valid-owner")
                 ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_api_chat_client_authority_inputs_fail_closed.py:106: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
api/chat.py:169: in chat
    mission = core.resume_mission(str(payload["mission_id"]), owner_session_token=owner_session_token) if payload.get("mission_id") else core.run_owner_mission(
agent/agent_core.py:328: in run_owner_mission
    _verify_scope_identity(scope_context, resolved_scope_snapshot)
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

scope_context = {'target_id': 'local-workspace', 'url': 'https://example.com'}
snapshot = None

    def _verify_scope_identity(scope_context: dict[str, Any] | None, snapshot: Any) -> None:
        """Fail-closed verification of client scope identifiers before persistence.
    
        B3-H3/H4 (Session 85, Finding D closure): the client scope_snapshot
        persistence surface. The client scope_context (already narrowed to the
        identifier allowlist by the API firewall) used to be persisted verbatim as
        mission.scope_snapshot and became the execution scope context and the
        target-identity source without any verification against Owner scope
        state. Persistence is a trust boundary: scope identifiers are persisted
        only when verified here against the resolved Owner snapshot, and
        execution-shaped identifiers that cannot be verified (url, method,
        redirect_chain, program_id without a resolvable snapshot) are rejected
        fail-closed BEFORE the plan call, the mission, its authorization
        snapshot, or any proof can exist. The registry scope resolver stays the
        deep-defense re-check at execution time.
        """
        if scope_context is None:
            return
        if snapshot is None:
            unverifiable = sorted(key for key in _SCOPE_IDENTITY_EXECUTION_KEYS if scope_context.get(key) is not None)
            if unverifiable:
>               raise PermissionError("scope_context execution identifiers require a resolvable Owner scope snapshot: " + ", ".join(unverifiable))
E               PermissionError: scope_context execution identifiers require a resolvable Owner scope snapshot: url

agent/agent_core.py:65: PermissionError
=========================== short test summary info ============================
FAILED tests/test_api_chat_client_authority_inputs_fail_closed.py::test_identifier_keys_still_accepted - PermissionError: scope_context execution identifiers require a resolvable Owner scope snapshot: url
1 failed, 1992 passed, 2 skipped in 38.06s

## compileall output (last 100 lines)

## pytest output (last 400 lines)
........................................................................ [  3%]
.........................................F.............................. [  7%]
........................................................................ [ 10%]
........................................................................ [ 14%]
........................................................................ [ 18%]
........................................................................ [ 21%]
........................................................................ [ 25%]
........................................................................ [ 28%]
........................................................................ [ 32%]
........................................................................ [ 36%]
........................................................................ [ 39%]
........................................................................ [ 43%]
........................................................................ [ 46%]
........................................................................ [ 50%]
........................................................................ [ 54%]
........................................................................ [ 57%]
........................................................................ [ 61%]
........................................................................ [ 64%]
........................................................................ [ 68%]
....................................s................................... [ 72%]
...............................s........................................ [ 75%]
........................................................................ [ 79%]
........................................................................ [ 83%]
........................................................................ [ 86%]
........................................................................ [ 90%]
........................................................................ [ 93%]
........................................................................ [ 97%]
...................................................                      [100%]
=================================== FAILURES ===================================
_____________________ test_identifier_keys_still_accepted ______________________

isolated_auth_dbs = PosixPath('/tmp/pytest-of-runner/pytest-0/test_identifier_keys_still_acc0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7f82489953b0>

    def test_identifier_keys_still_accepted(isolated_auth_dbs, monkeypatch):
        provider = FinalProvider()
        monkeypatch.setattr(chat_mod.RUNTIME, "router", ModelRouter([provider]))
>       result = chat_mod.chat(_chat_payload({"scope_context": {"target_id": "local-workspace", "url": "https://example.com"}}), owner_session_token="valid-owner")
                 ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

tests/test_api_chat_client_authority_inputs_fail_closed.py:106: 
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 
api/chat.py:169: in chat
    mission = core.resume_mission(str(payload["mission_id"]), owner_session_token=owner_session_token) if payload.get("mission_id") else core.run_owner_mission(
agent/agent_core.py:328: in run_owner_mission
    _verify_scope_identity(scope_context, resolved_scope_snapshot)
_ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ 

scope_context = {'target_id': 'local-workspace', 'url': 'https://example.com'}
snapshot = None

    def _verify_scope_identity(scope_context: dict[str, Any] | None, snapshot: Any) -> None:
        """Fail-closed verification of client scope identifiers before persistence.
    
        B3-H3/H4 (Session 85, Finding D closure): the client scope_snapshot
        persistence surface. The client scope_context (already narrowed to the
        identifier allowlist by the API firewall) used to be persisted verbatim as
        mission.scope_snapshot and became the execution scope context and the
        target-identity source without any verification against Owner scope
        state. Persistence is a trust boundary: scope identifiers are persisted
        only when verified here against the resolved Owner snapshot, and
        execution-shaped identifiers that cannot be verified (url, method,
        redirect_chain, program_id without a resolvable snapshot) are rejected
        fail-closed BEFORE the plan call, the mission, its authorization
        snapshot, or any proof can exist. The registry scope resolver stays the
        deep-defense re-check at execution time.
        """
        if scope_context is None:
            return
        if snapshot is None:
            unverifiable = sorted(key for key in _SCOPE_IDENTITY_EXECUTION_KEYS if scope_context.get(key) is not None)
            if unverifiable:
>               raise PermissionError("scope_context execution identifiers require a resolvable Owner scope snapshot: " + ", ".join(unverifiable))
E               PermissionError: scope_context execution identifiers require a resolvable Owner scope snapshot: url

agent/agent_core.py:65: PermissionError
=========================== short test summary info ============================
FAILED tests/test_api_chat_client_authority_inputs_fail_closed.py::test_identifier_keys_still_accepted - PermissionError: scope_context execution identifiers require a resolvable Owner scope snapshot: url
1 failed, 1992 passed, 2 skipped in 38.06s
