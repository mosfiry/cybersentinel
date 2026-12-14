# CI run ee54a6afe81e
result: FAILURE

## compileall failed (exit 1)
*** Error compiling './agent/agent_core.py'...
  File "./agent/agent_core.py", line 233
    proof_ok, proof_reason, proof_code = MissionExecutionBoundary.validate(proof, mission)
    ^^^^^^^^
SyntaxError: expected 'except' or 'finally' block

## pytest failed (exit 2)
lcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/python.py:498: in importtestmodule
    mod = import_path(
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/pathlib.py:587: in import_path
    importlib.import_module(module_name)
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<frozen importlib._bootstrap>:1404: in _gcd_import
    ???
<frozen importlib._bootstrap>:1369: in _find_and_load
    ???
<frozen importlib._bootstrap>:1340: in _find_and_load_unlocked
    ???
<frozen importlib._bootstrap>:935: in _load_unlocked
    ???
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/assertion/rewrite.py:186: in exec_module
    exec(co, module.__dict__)
tests/test_message0003_auth.py:10: in <module>
    import api.chat as chat_mod
api/chat.py:9: in <module>
    from agent.mission_task_adapter import MissionTaskAdapter
agent/mission_task_adapter.py:5: in <module>
    from .agent_core import AgentCore
E     File "/home/runner/work/cybersentinel/cybersentinel/agent/agent_core.py", line 233
E       proof_ok, proof_reason, proof_code = MissionExecutionBoundary.validate(proof, mission)
E       ^^^^^^^^
E   SyntaxError: expected 'except' or 'finally' block
_____________ ERROR collecting tests/test_owner_auth_hardening.py ______________
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/python.py:498: in importtestmodule
    mod = import_path(
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/pathlib.py:587: in import_path
    importlib.import_module(module_name)
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<frozen importlib._bootstrap>:1404: in _gcd_import
    ???
<frozen importlib._bootstrap>:1369: in _find_and_load
    ???
<frozen importlib._bootstrap>:1340: in _find_and_load_unlocked
    ???
<frozen importlib._bootstrap>:935: in _load_unlocked
    ???
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/assertion/rewrite.py:186: in exec_module
    exec(co, module.__dict__)
tests/test_owner_auth_hardening.py:31: in <module>
    import bridge
bridge.py:23: in <module>
    from api.chat import chat, get_session, sse, stream, task_stream, create_task, resume_task, pause_task, cancel_task
api/chat.py:9: in <module>
    from agent.mission_task_adapter import MissionTaskAdapter
agent/mission_task_adapter.py:5: in <module>
    from .agent_core import AgentCore
E     File "/home/runner/work/cybersentinel/cybersentinel/agent/agent_core.py", line 233
E       proof_ok, proof_reason, proof_code = MissionExecutionBoundary.validate(proof, mission)
E       ^^^^^^^^
E   SyntaxError: expected 'except' or 'finally' block
__________ ERROR collecting tests/test_owner_budget_authorization.py ___________
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/python.py:498: in importtestmodule
    mod = import_path(
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/pathlib.py:587: in import_path
    importlib.import_module(module_name)
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<frozen importlib._bootstrap>:1404: in _gcd_import
    ???
<frozen importlib._bootstrap>:1369: in _find_and_load
    ???
<frozen importlib._bootstrap>:1340: in _find_and_load_unlocked
    ???
<frozen importlib._bootstrap>:935: in _load_unlocked
    ???
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/assertion/rewrite.py:186: in exec_module
    exec(co, module.__dict__)
tests/test_owner_budget_authorization.py:18: in <module>
    from agent.agent_core import AgentCore
E     File "/home/runner/work/cybersentinel/cybersentinel/agent/agent_core.py", line 233
E       proof_ok, proof_reason, proof_code = MissionExecutionBoundary.validate(proof, mission)
E       ^^^^^^^^
E   SyntaxError: expected 'except' or 'finally' block
_____________ ERROR collecting tests/test_owner_live_path_auth.py ______________
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/python.py:498: in importtestmodule
    mod = import_path(
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/pathlib.py:587: in import_path
    importlib.import_module(module_name)
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<frozen importlib._bootstrap>:1404: in _gcd_import
    ???
<frozen importlib._bootstrap>:1369: in _find_and_load
    ???
<frozen importlib._bootstrap>:1340: in _find_and_load_unlocked
    ???
<frozen importlib._bootstrap>:935: in _load_unlocked
    ???
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/assertion/rewrite.py:186: in exec_module
    exec(co, module.__dict__)
tests/test_owner_live_path_auth.py:10: in <module>
    import bridge
bridge.py:23: in <module>
    from api.chat import chat, get_session, sse, stream, task_stream, create_task, resume_task, pause_task, cancel_task
api/chat.py:9: in <module>
    from agent.mission_task_adapter import MissionTaskAdapter
agent/mission_task_adapter.py:5: in <module>
    from .agent_core import AgentCore
E     File "/home/runner/work/cybersentinel/cybersentinel/agent/agent_core.py", line 233
E       proof_ok, proof_reason, proof_code = MissionExecutionBoundary.validate(proof, mission)
E       ^^^^^^^^
E   SyntaxError: expected 'except' or 'finally' block
____________ ERROR collecting tests/test_owner_mission_path_auth.py ____________
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/python.py:498: in importtestmodule
    mod = import_path(
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/pathlib.py:587: in import_path
    importlib.import_module(module_name)
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<frozen importlib._bootstrap>:1404: in _gcd_import
    ???
<frozen importlib._bootstrap>:1369: in _find_and_load
    ???
<frozen importlib._bootstrap>:1340: in _find_and_load_unlocked
    ???
<frozen importlib._bootstrap>:935: in _load_unlocked
    ???
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/assertion/rewrite.py:186: in exec_module
    exec(co, module.__dict__)
tests/test_owner_mission_path_auth.py:18: in <module>
    import bridge
bridge.py:23: in <module>
    from api.chat import chat, get_session, sse, stream, task_stream, create_task, resume_task, pause_task, cancel_task
api/chat.py:9: in <module>
    from agent.mission_task_adapter import MissionTaskAdapter
agent/mission_task_adapter.py:5: in <module>
    from .agent_core import AgentCore
E     File "/home/runner/work/cybersentinel/cybersentinel/agent/agent_core.py", line 233
E       proof_ok, proof_reason, proof_code = MissionExecutionBoundary.validate(proof, mission)
E       ^^^^^^^^
E   SyntaxError: expected 'except' or 'finally' block
____________ ERROR collecting tests/test_phase21_canonical_paths.py ____________
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/python.py:498: in importtestmodule
    mod = import_path(
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/pathlib.py:587: in import_path
    importlib.import_module(module_name)
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<frozen importlib._bootstrap>:1404: in _gcd_import
    ???
<frozen importlib._bootstrap>:1369: in _find_and_load
    ???
<frozen importlib._bootstrap>:1340: in _find_and_load_unlocked
    ???
<frozen importlib._bootstrap>:935: in _load_unlocked
    ???
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/assertion/rewrite.py:186: in exec_module
    exec(co, module.__dict__)
tests/test_phase21_canonical_paths.py:5: in <module>
    import api.chat as chat_api
api/chat.py:9: in <module>
    from agent.mission_task_adapter import MissionTaskAdapter
agent/mission_task_adapter.py:5: in <module>
    from .agent_core import AgentCore
E     File "/home/runner/work/cybersentinel/cybersentinel/agent/agent_core.py", line 233
E       proof_ok, proof_reason, proof_code = MissionExecutionBoundary.validate(proof, mission)
E       ^^^^^^^^
E   SyntaxError: expected 'except' or 'finally' block
_________ ERROR collecting tests/test_phase21_restart_authorization.py _________
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/python.py:498: in importtestmodule
    mod = import_path(
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/pathlib.py:587: in import_path
    importlib.import_module(module_name)
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<frozen importlib._bootstrap>:1404: in _gcd_import
    ???
<frozen importlib._bootstrap>:1369: in _find_and_load
    ???
<frozen importlib._bootstrap>:1340: in _find_and_load_unlocked
    ???
<frozen importlib._bootstrap>:935: in _load_unlocked
    ???
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/assertion/rewrite.py:186: in exec_module
    exec(co, module.__dict__)
tests/test_phase21_restart_authorization.py:10: in <module>
    from agent.agent_core import AgentCore
E     File "/home/runner/work/cybersentinel/cybersentinel/agent/agent_core.py", line 233
E       proof_ok, proof_reason, proof_code = MissionExecutionBoundary.validate(proof, mission)
E       ^^^^^^^^
E   SyntaxError: expected 'except' or 'finally' block
______________ ERROR collecting tests/test_public_web_boundary.py ______________
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/python.py:498: in importtestmodule
    mod = import_path(
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/pathlib.py:587: in import_path
    importlib.import_module(module_name)
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<frozen importlib._bootstrap>:1404: in _gcd_import
    ???
<frozen importlib._bootstrap>:1369: in _find_and_load
    ???
<frozen importlib._bootstrap>:1340: in _find_and_load_unlocked
    ???
<frozen importlib._bootstrap>:935: in _load_unlocked
    ???
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/assertion/rewrite.py:186: in exec_module
    exec(co, module.__dict__)
tests/test_public_web_boundary.py:11: in <module>
    import bridge
bridge.py:23: in <module>
    from api.chat import chat, get_session, sse, stream, task_stream, create_task, resume_task, pause_task, cancel_task
api/chat.py:9: in <module>
    from agent.mission_task_adapter import MissionTaskAdapter
agent/mission_task_adapter.py:5: in <module>
    from .agent_core import AgentCore
E     File "/home/runner/work/cybersentinel/cybersentinel/agent/agent_core.py", line 233
E       proof_ok, proof_reason, proof_code = MissionExecutionBoundary.validate(proof, mission)
E       ^^^^^^^^
E   SyntaxError: expected 'except' or 'finally' block
__________ ERROR collecting tests/test_r1_closure_characterization.py __________
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/python.py:498: in importtestmodule
    mod = import_path(
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/pathlib.py:587: in import_path
    importlib.import_module(module_name)
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<frozen importlib._bootstrap>:1404: in _gcd_import
    ???
<frozen importlib._bootstrap>:1369: in _find_and_load
    ???
<frozen importlib._bootstrap>:1340: in _find_and_load_unlocked
    ???
<frozen importlib._bootstrap>:935: in _load_unlocked
    ???
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/assertion/rewrite.py:186: in exec_module
    exec(co, module.__dict__)
tests/test_r1_closure_characterization.py:20: in <module>
    from agent.agent_core import AgentCore
E     File "/home/runner/work/cybersentinel/cybersentinel/agent/agent_core.py", line 233
E       proof_ok, proof_reason, proof_code = MissionExecutionBoundary.validate(proof, mission)
E       ^^^^^^^^
E   SyntaxError: expected 'except' or 'finally' block
__________ ERROR collecting tests/test_r1_intent_characterization.py ___________
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/python.py:498: in importtestmodule
    mod = import_path(
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/pathlib.py:587: in import_path
    importlib.import_module(module_name)
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<frozen importlib._bootstrap>:1404: in _gcd_import
    ???
<frozen importlib._bootstrap>:1369: in _find_and_load
    ???
<frozen importlib._bootstrap>:1340: in _find_and_load_unlocked
    ???
<frozen importlib._bootstrap>:935: in _load_unlocked
    ???
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/assertion/rewrite.py:186: in exec_module
    exec(co, module.__dict__)
tests/test_r1_intent_characterization.py:63: in <module>
    from agent.agent_core import AgentCore
E     File "/home/runner/work/cybersentinel/cybersentinel/agent/agent_core.py", line 233
E       proof_ok, proof_reason, proof_code = MissionExecutionBoundary.validate(proof, mission)
E       ^^^^^^^^
E   SyntaxError: expected 'except' or 'finally' block
_______________ ERROR collecting tests/test_r1_intent_engine.py ________________
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/python.py:498: in importtestmodule
    mod = import_path(
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/pathlib.py:587: in import_path
    importlib.import_module(module_name)
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<frozen importlib._bootstrap>:1404: in _gcd_import
    ???
<frozen importlib._bootstrap>:1369: in _find_and_load
    ???
<frozen importlib._bootstrap>:1340: in _find_and_load_unlocked
    ???
<frozen importlib._bootstrap>:935: in _load_unlocked
    ???
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/assertion/rewrite.py:186: in exec_module
    exec(co, module.__dict__)
tests/test_r1_intent_engine.py:23: in <module>
    from agent.agent_core import AgentCore
E     File "/home/runner/work/cybersentinel/cybersentinel/agent/agent_core.py", line 233
E       proof_ok, proof_reason, proof_code = MissionExecutionBoundary.validate(proof, mission)
E       ^^^^^^^^
E   SyntaxError: expected 'except' or 'finally' block
___________ ERROR collecting tests/test_security_characterization.py ___________
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/python.py:498: in importtestmodule
    mod = import_path(
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/pathlib.py:587: in import_path
    importlib.import_module(module_name)
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<frozen importlib._bootstrap>:1404: in _gcd_import
    ???
<frozen importlib._bootstrap>:1369: in _find_and_load
    ???
<frozen importlib._bootstrap>:1340: in _find_and_load_unlocked
    ???
<frozen importlib._bootstrap>:935: in _load_unlocked
    ???
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/assertion/rewrite.py:186: in exec_module
    exec(co, module.__dict__)
tests/test_security_characterization.py:44: in <module>
    from agent.agent_core import AgentCore
E     File "/home/runner/work/cybersentinel/cybersentinel/agent/agent_core.py", line 233
E       proof_ok, proof_reason, proof_code = MissionExecutionBoundary.validate(proof, mission)
E       ^^^^^^^^
E   SyntaxError: expected 'except' or 'finally' block
_______________ ERROR collecting tests/test_v50_owner_session.py _______________
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/python.py:498: in importtestmodule
    mod = import_path(
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/pathlib.py:587: in import_path
    importlib.import_module(module_name)
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
<frozen importlib._bootstrap>:1404: in _gcd_import
    ???
<frozen importlib._bootstrap>:1369: in _find_and_load
    ???
<frozen importlib._bootstrap>:1340: in _find_and_load_unlocked
    ???
<frozen importlib._bootstrap>:935: in _load_unlocked
    ???
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/site-packages/_pytest/assertion/rewrite.py:186: in exec_module
    exec(co, module.__dict__)
tests/test_v50_owner_session.py:7: in <module>
    import api.chat as chat_mod
api/chat.py:9: in <module>
    from agent.mission_task_adapter import MissionTaskAdapter
agent/mission_task_adapter.py:5: in <module>
    from .agent_core import AgentCore
E     File "/home/runner/work/cybersentinel/cybersentinel/agent/agent_core.py", line 233
E       proof_ok, proof_reason, proof_code = MissionExecutionBoundary.validate(proof, mission)
E       ^^^^^^^^
E   SyntaxError: expected 'except' or 'finally' block
=========================== short test summary info ============================
ERROR tests/test_agent_core_integration.py
ERROR tests/test_b3_c5_final_hardening.py
ERROR tests/test_b3_c5_owner_direct_binding.py
ERROR tests/test_b3_execution_plan_characterization.py
ERROR tests/test_b3_intent_ladder_characterization.py
ERROR tests/test_message0003_auth.py
ERROR tests/test_owner_auth_hardening.py
ERROR tests/test_owner_budget_authorization.py
ERROR tests/test_owner_live_path_auth.py
ERROR tests/test_owner_mission_path_auth.py
ERROR tests/test_phase21_canonical_paths.py
ERROR tests/test_phase21_restart_authorization.py
ERROR tests/test_public_web_boundary.py
ERROR tests/test_r1_closure_characterization.py
ERROR tests/test_r1_intent_characterization.py
ERROR tests/test_r1_intent_engine.py
ERROR tests/test_security_characterization.py
ERROR tests/test_v50_owner_session.py
!!!!!!!!!!!!!!!!!!! Interrupted: 18 errors during collection !!!!!!!!!!!!!!!!!!!
18 errors in 4.75s
