# CI run bc205aaaabc3
result: FAILURE

## pytest failed
........................................................................ [  3%]
........................................................................ [  7%]
........................................................................ [ 11%]
........................................................................ [ 15%]
...FF................................................................... [ 19%]
........................................................................ [ 23%]
........................................................................ [ 26%]
........................................................................ [ 30%]
........................................................................ [ 34%]
........................................................................ [ 38%]
........................................................................ [ 42%]
........................................................................ [ 46%]
........................................................................ [ 50%]
........................................................................ [ 53%]
........................................................................ [ 57%]
........................................................................ [ 61%]
........................................................................ [ 65%]
........................................................................ [ 69%]
........................................................................ [ 73%]
...s.................................................................... [ 77%]
........................................................................ [ 80%]
........................................................................ [ 84%]
........................................................................ [ 88%]
........................................................................ [ 92%]
........................................................................ [ 96%]
....................................................................     [100%]
=================================== FAILURES ===================================
_________ test_adapter_forged_fingerprint_only_stored_plan_is_rejected _________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_adapter_forged_fingerprin0')

    def test_adapter_forged_fingerprint_only_stored_plan_is_rejected(tmp_path):
        mission, proof = _bound_mission_with_proof(tmp_path)
        mission.progress["execution_plan"] = {"plan_fingerprint": proof.plan_hash}
        adapter = ToolAdapter()
>       with pytest.raises(ToolAdapterError) as excinfo:
             ^^^^^^
E       NameError: name 'pytest' is not defined

tests/test_bound_plan_identity_fail_closed.py:288: NameError
_____________ test_adapter_tampered_action_arguments_are_rejected ______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_adapter_tampered_action_a0')

    def test_adapter_tampered_action_arguments_are_rejected(tmp_path):
        mission, proof = _bound_mission_with_proof(tmp_path)
        stored = dict(mission.progress["execution_plan"])
        stored["actions"] = [dict(stored["actions"][0], arguments={"query": "evil"})]
        mission.progress["execution_plan"] = stored
        adapter = ToolAdapter()
>       with pytest.raises(ToolAdapterError) as excinfo:
             ^^^^^^
E       NameError: name 'pytest' is not defined

tests/test_bound_plan_identity_fail_closed.py:301: NameError
=========================== short test summary info ============================
FAILED tests/test_bound_plan_identity_fail_closed.py::test_adapter_forged_fingerprint_only_stored_plan_is_rejected - NameError: name 'pytest' is not defined
FAILED tests/test_bound_plan_identity_fail_closed.py::test_adapter_tampered_action_arguments_are_rejected - NameError: name 'pytest' is not defined
2 failed, 1865 passed, 1 skipped in 35.15s

## compileall output (last 100 lines)

## pytest output (last 400 lines)
........................................................................ [  3%]
........................................................................ [  7%]
........................................................................ [ 11%]
........................................................................ [ 15%]
...FF................................................................... [ 19%]
........................................................................ [ 23%]
........................................................................ [ 26%]
........................................................................ [ 30%]
........................................................................ [ 34%]
........................................................................ [ 38%]
........................................................................ [ 42%]
........................................................................ [ 46%]
........................................................................ [ 50%]
........................................................................ [ 53%]
........................................................................ [ 57%]
........................................................................ [ 61%]
........................................................................ [ 65%]
........................................................................ [ 69%]
........................................................................ [ 73%]
...s.................................................................... [ 77%]
........................................................................ [ 80%]
........................................................................ [ 84%]
........................................................................ [ 88%]
........................................................................ [ 92%]
........................................................................ [ 96%]
....................................................................     [100%]
=================================== FAILURES ===================================
_________ test_adapter_forged_fingerprint_only_stored_plan_is_rejected _________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_adapter_forged_fingerprin0')

    def test_adapter_forged_fingerprint_only_stored_plan_is_rejected(tmp_path):
        mission, proof = _bound_mission_with_proof(tmp_path)
        mission.progress["execution_plan"] = {"plan_fingerprint": proof.plan_hash}
        adapter = ToolAdapter()
>       with pytest.raises(ToolAdapterError) as excinfo:
             ^^^^^^
E       NameError: name 'pytest' is not defined

tests/test_bound_plan_identity_fail_closed.py:288: NameError
_____________ test_adapter_tampered_action_arguments_are_rejected ______________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_adapter_tampered_action_a0')

    def test_adapter_tampered_action_arguments_are_rejected(tmp_path):
        mission, proof = _bound_mission_with_proof(tmp_path)
        stored = dict(mission.progress["execution_plan"])
        stored["actions"] = [dict(stored["actions"][0], arguments={"query": "evil"})]
        mission.progress["execution_plan"] = stored
        adapter = ToolAdapter()
>       with pytest.raises(ToolAdapterError) as excinfo:
             ^^^^^^
E       NameError: name 'pytest' is not defined

tests/test_bound_plan_identity_fail_closed.py:301: NameError
=========================== short test summary info ============================
FAILED tests/test_bound_plan_identity_fail_closed.py::test_adapter_forged_fingerprint_only_stored_plan_is_rejected - NameError: name 'pytest' is not defined
FAILED tests/test_bound_plan_identity_fail_closed.py::test_adapter_tampered_action_arguments_are_rejected - NameError: name 'pytest' is not defined
2 failed, 1865 passed, 1 skipped in 35.15s
