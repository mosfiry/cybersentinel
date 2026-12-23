# CI run cdd18adc65fc
result: FAILURE

## pytest failed
........................................................................ [  3%]
........................................................................ [  7%]
........................................................................ [ 11%]
........................................................................ [ 14%]
....................................FF.FFFFFF........................... [ 18%]
........................................................................ [ 22%]
........................................................................ [ 25%]
........................................................................ [ 29%]
........................................................................ [ 33%]
........................................................................ [ 36%]
........................................................................ [ 40%]
........................................................................ [ 44%]
........................................................................ [ 48%]
........................................................................ [ 51%]
........................................................................ [ 55%]
........................................................................ [ 59%]
........................................................................ [ 62%]
........................................................................ [ 66%]
........................................................................ [ 70%]
..........s............................................................. [ 73%]
.....s.................................................................. [ 77%]
........................................................................ [ 81%]
........................................................................ [ 84%]
........................................................................ [ 88%]
........................................................................ [ 92%]
........................................................................ [ 96%]
........................................................................ [ 99%]
......                                                                   [100%]
=================================== FAILURES ===================================
_____ test_client_completion_criteria_rejected_before_parsing_and_mission ______

    def test_client_completion_criteria_rejected_before_parsing_and_mission():
        service, _ = None, None
        service = RecordingService()
>       with pytest.raises(PermissionError):
             ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       Failed: DID NOT RAISE <class 'PermissionError'>

tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py:50: Failed
___________ test_client_completion_criteria_empty_list_also_rejected ___________

    def test_client_completion_criteria_empty_list_also_rejected():
        service = RecordingService()
>       with pytest.raises(PermissionError):
             ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       Failed: DID NOT RAISE <class 'PermissionError'>

tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py:61: Failed
______ test_client_boundary_keys_rejected_before_mission[workspace_root] _______

key = 'workspace_root'

    @pytest.mark.parametrize("key", ["workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope"])
    def test_client_boundary_keys_rejected_before_mission(key):
        service = RecordingService()
        payload = _plan_payload()
        payload["scope_context"] = {key: "https://evil.example" if key == "scope" else "/"}
        with pytest.raises(PermissionError):
            bridge._handle_client_plan_mission(
                payload,
                mission_service=service,
                snapshot_factory=bridge.Handler._mission_snapshot_factory,
            )
>       assert service.calls == 0
E       assert [] == 0
E        +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd055c56fd0>.calls

tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py:93: AssertionError
_____ test_client_boundary_keys_rejected_before_mission[allowed_networks] ______

key = 'allowed_networks'

    @pytest.mark.parametrize("key", ["workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope"])
    def test_client_boundary_keys_rejected_before_mission(key):
        service = RecordingService()
        payload = _plan_payload()
        payload["scope_context"] = {key: "https://evil.example" if key == "scope" else "/"}
        with pytest.raises(PermissionError):
            bridge._handle_client_plan_mission(
                payload,
                mission_service=service,
                snapshot_factory=bridge.Handler._mission_snapshot_factory,
            )
>       assert service.calls == 0
E       assert [] == 0
E        +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd055c56d70>.calls

tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py:93: AssertionError
____ test_client_boundary_keys_rejected_before_mission[allowed_credentials] ____

key = 'allowed_credentials'

    @pytest.mark.parametrize("key", ["workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope"])
    def test_client_boundary_keys_rejected_before_mission(key):
        service = RecordingService()
        payload = _plan_payload()
        payload["scope_context"] = {key: "https://evil.example" if key == "scope" else "/"}
        with pytest.raises(PermissionError):
            bridge._handle_client_plan_mission(
                payload,
                mission_service=service,
                snapshot_factory=bridge.Handler._mission_snapshot_factory,
            )
>       assert service.calls == 0
E       assert [] == 0
E        +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd055c67650>.calls

tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py:93: AssertionError
_____ test_client_boundary_keys_rejected_before_mission[forbidden_actions] _____

key = 'forbidden_actions'

    @pytest.mark.parametrize("key", ["workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope"])
    def test_client_boundary_keys_rejected_before_mission(key):
        service = RecordingService()
        payload = _plan_payload()
        payload["scope_context"] = {key: "https://evil.example" if key == "scope" else "/"}
        with pytest.raises(PermissionError):
            bridge._handle_client_plan_mission(
                payload,
                mission_service=service,
                snapshot_factory=bridge.Handler._mission_snapshot_factory,
            )
>       assert service.calls == 0
E       assert [] == 0
E        +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd0551f1bf0>.calls

tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py:93: AssertionError
___________ test_client_boundary_keys_rejected_before_mission[scope] ___________

key = 'scope'

    @pytest.mark.parametrize("key", ["workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope"])
    def test_client_boundary_keys_rejected_before_mission(key):
        service = RecordingService()
        payload = _plan_payload()
        payload["scope_context"] = {key: "https://evil.example" if key == "scope" else "/"}
        with pytest.raises(PermissionError):
            bridge._handle_client_plan_mission(
                payload,
                mission_service=service,
                snapshot_factory=bridge.Handler._mission_snapshot_factory,
            )
>       assert service.calls == 0
E       assert [] == 0
E        +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd0551f2030>.calls

tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py:93: AssertionError
_____________________ test_non_dict_scope_context_rejected _____________________

    def test_non_dict_scope_context_rejected():
        service = RecordingService()
        payload = _plan_payload()
        payload["scope_context"] = "http://evil"
        with pytest.raises(PermissionError):
            bridge._handle_client_plan_mission(
                payload,
                mission_service=service,
                snapshot_factory=bridge.Handler._mission_snapshot_factory,
            )
>       assert service.calls == 0
E       assert [] == 0
E        +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd0552dcb50>.calls

tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py:106: AssertionError
=========================== short test summary info ============================
FAILED tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py::test_client_completion_criteria_rejected_before_parsing_and_mission - Failed: DID NOT RAISE <class 'PermissionError'>
FAILED tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py::test_client_completion_criteria_empty_list_also_rejected - Failed: DID NOT RAISE <class 'PermissionError'>
FAILED tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py::test_client_boundary_keys_rejected_before_mission[workspace_root] - assert [] == 0
 +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd055c56fd0>.calls
FAILED tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py::test_client_boundary_keys_rejected_before_mission[allowed_networks] - assert [] == 0
 +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd055c56d70>.calls
FAILED tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py::test_client_boundary_keys_rejected_before_mission[allowed_credentials] - assert [] == 0
 +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd055c67650>.calls
FAILED tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py::test_client_boundary_keys_rejected_before_mission[forbidden_actions] - assert [] == 0
 +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd0551f1bf0>.calls
FAILED tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py::test_client_boundary_keys_rejected_before_mission[scope] - assert [] == 0
 +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd0551f2030>.calls
FAILED tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py::test_non_dict_scope_context_rejected - assert [] == 0
 +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd0552dcb50>.calls
8 failed, 1940 passed, 2 skipped in 36.16s

## compileall output (last 100 lines)

## pytest output (last 400 lines)
........................................................................ [  3%]
........................................................................ [  7%]
........................................................................ [ 11%]
........................................................................ [ 14%]
....................................FF.FFFFFF........................... [ 18%]
........................................................................ [ 22%]
........................................................................ [ 25%]
........................................................................ [ 29%]
........................................................................ [ 33%]
........................................................................ [ 36%]
........................................................................ [ 40%]
........................................................................ [ 44%]
........................................................................ [ 48%]
........................................................................ [ 51%]
........................................................................ [ 55%]
........................................................................ [ 59%]
........................................................................ [ 62%]
........................................................................ [ 66%]
........................................................................ [ 70%]
..........s............................................................. [ 73%]
.....s.................................................................. [ 77%]
........................................................................ [ 81%]
........................................................................ [ 84%]
........................................................................ [ 88%]
........................................................................ [ 92%]
........................................................................ [ 96%]
........................................................................ [ 99%]
......                                                                   [100%]
=================================== FAILURES ===================================
_____ test_client_completion_criteria_rejected_before_parsing_and_mission ______

    def test_client_completion_criteria_rejected_before_parsing_and_mission():
        service, _ = None, None
        service = RecordingService()
>       with pytest.raises(PermissionError):
             ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       Failed: DID NOT RAISE <class 'PermissionError'>

tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py:50: Failed
___________ test_client_completion_criteria_empty_list_also_rejected ___________

    def test_client_completion_criteria_empty_list_also_rejected():
        service = RecordingService()
>       with pytest.raises(PermissionError):
             ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
E       Failed: DID NOT RAISE <class 'PermissionError'>

tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py:61: Failed
______ test_client_boundary_keys_rejected_before_mission[workspace_root] _______

key = 'workspace_root'

    @pytest.mark.parametrize("key", ["workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope"])
    def test_client_boundary_keys_rejected_before_mission(key):
        service = RecordingService()
        payload = _plan_payload()
        payload["scope_context"] = {key: "https://evil.example" if key == "scope" else "/"}
        with pytest.raises(PermissionError):
            bridge._handle_client_plan_mission(
                payload,
                mission_service=service,
                snapshot_factory=bridge.Handler._mission_snapshot_factory,
            )
>       assert service.calls == 0
E       assert [] == 0
E        +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd055c56fd0>.calls

tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py:93: AssertionError
_____ test_client_boundary_keys_rejected_before_mission[allowed_networks] ______

key = 'allowed_networks'

    @pytest.mark.parametrize("key", ["workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope"])
    def test_client_boundary_keys_rejected_before_mission(key):
        service = RecordingService()
        payload = _plan_payload()
        payload["scope_context"] = {key: "https://evil.example" if key == "scope" else "/"}
        with pytest.raises(PermissionError):
            bridge._handle_client_plan_mission(
                payload,
                mission_service=service,
                snapshot_factory=bridge.Handler._mission_snapshot_factory,
            )
>       assert service.calls == 0
E       assert [] == 0
E        +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd055c56d70>.calls

tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py:93: AssertionError
____ test_client_boundary_keys_rejected_before_mission[allowed_credentials] ____

key = 'allowed_credentials'

    @pytest.mark.parametrize("key", ["workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope"])
    def test_client_boundary_keys_rejected_before_mission(key):
        service = RecordingService()
        payload = _plan_payload()
        payload["scope_context"] = {key: "https://evil.example" if key == "scope" else "/"}
        with pytest.raises(PermissionError):
            bridge._handle_client_plan_mission(
                payload,
                mission_service=service,
                snapshot_factory=bridge.Handler._mission_snapshot_factory,
            )
>       assert service.calls == 0
E       assert [] == 0
E        +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd055c67650>.calls

tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py:93: AssertionError
_____ test_client_boundary_keys_rejected_before_mission[forbidden_actions] _____

key = 'forbidden_actions'

    @pytest.mark.parametrize("key", ["workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope"])
    def test_client_boundary_keys_rejected_before_mission(key):
        service = RecordingService()
        payload = _plan_payload()
        payload["scope_context"] = {key: "https://evil.example" if key == "scope" else "/"}
        with pytest.raises(PermissionError):
            bridge._handle_client_plan_mission(
                payload,
                mission_service=service,
                snapshot_factory=bridge.Handler._mission_snapshot_factory,
            )
>       assert service.calls == 0
E       assert [] == 0
E        +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd0551f1bf0>.calls

tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py:93: AssertionError
___________ test_client_boundary_keys_rejected_before_mission[scope] ___________

key = 'scope'

    @pytest.mark.parametrize("key", ["workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope"])
    def test_client_boundary_keys_rejected_before_mission(key):
        service = RecordingService()
        payload = _plan_payload()
        payload["scope_context"] = {key: "https://evil.example" if key == "scope" else "/"}
        with pytest.raises(PermissionError):
            bridge._handle_client_plan_mission(
                payload,
                mission_service=service,
                snapshot_factory=bridge.Handler._mission_snapshot_factory,
            )
>       assert service.calls == 0
E       assert [] == 0
E        +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd0551f2030>.calls

tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py:93: AssertionError
_____________________ test_non_dict_scope_context_rejected _____________________

    def test_non_dict_scope_context_rejected():
        service = RecordingService()
        payload = _plan_payload()
        payload["scope_context"] = "http://evil"
        with pytest.raises(PermissionError):
            bridge._handle_client_plan_mission(
                payload,
                mission_service=service,
                snapshot_factory=bridge.Handler._mission_snapshot_factory,
            )
>       assert service.calls == 0
E       assert [] == 0
E        +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd0552dcb50>.calls

tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py:106: AssertionError
=========================== short test summary info ============================
FAILED tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py::test_client_completion_criteria_rejected_before_parsing_and_mission - Failed: DID NOT RAISE <class 'PermissionError'>
FAILED tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py::test_client_completion_criteria_empty_list_also_rejected - Failed: DID NOT RAISE <class 'PermissionError'>
FAILED tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py::test_client_boundary_keys_rejected_before_mission[workspace_root] - assert [] == 0
 +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd055c56fd0>.calls
FAILED tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py::test_client_boundary_keys_rejected_before_mission[allowed_networks] - assert [] == 0
 +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd055c56d70>.calls
FAILED tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py::test_client_boundary_keys_rejected_before_mission[allowed_credentials] - assert [] == 0
 +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd055c67650>.calls
FAILED tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py::test_client_boundary_keys_rejected_before_mission[forbidden_actions] - assert [] == 0
 +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd0551f1bf0>.calls
FAILED tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py::test_client_boundary_keys_rejected_before_mission[scope] - assert [] == 0
 +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd0551f2030>.calls
FAILED tests/test_bridge_mission_creation_client_authority_inputs_fail_closed.py::test_non_dict_scope_context_rejected - assert [] == 0
 +  where [] = <test_bridge_mission_creation_client_authority_inputs_fail_closed.RecordingService object at 0x7fd0552dcb50>.calls
8 failed, 1940 passed, 2 skipped in 36.16s
