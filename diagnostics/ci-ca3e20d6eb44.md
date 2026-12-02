# CI run ca3e20d6eb44
result: FAILURE

## pytest failed

==================================== ERRORS ====================================
____________ ERROR collecting tests/test_agent_core_integration.py _____________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_agent_core_integration.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_agent_core_integration.py:10: in <module>
    from owner_session_testutils import allow_owner_sessions
E   ModuleNotFoundError: No module named 'owner_session_testutils'
______________ ERROR collecting tests/test_governed_execution.py _______________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_governed_execution.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_governed_execution.py:3: in <module>
    from owner_session_testutils import allow_owner_sessions
E   ModuleNotFoundError: No module named 'owner_session_testutils'
_______________ ERROR collecting tests/test_message0003_auth.py ________________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_message0003_auth.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_message0003_auth.py:13: in <module>
    from owner_session_testutils import allow_owner_sessions
E   ModuleNotFoundError: No module named 'owner_session_testutils'
____________ ERROR collecting tests/test_phase21_canonical_paths.py ____________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_phase21_canonical_paths.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_phase21_canonical_paths.py:6: in <module>
    import bridge
bridge.py:21: in <module>
    from security.owner_policy import verify_owner
E   ImportError: cannot import name 'verify_owner' from 'security.owner_policy' (/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py)
________________ ERROR collecting tests/test_phase5e_runtime.py ________________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_phase5e_runtime.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_phase5e_runtime.py:3: in <module>
    from owner_session_testutils import allow_owner_sessions
E   ModuleNotFoundError: No module named 'owner_session_testutils'
____________ ERROR collecting tests/test_phase6c_scope_firewall.py _____________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_phase6c_scope_firewall.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_phase6c_scope_firewall.py:7: in <module>
    from owner_session_testutils import allow_owner_sessions
E   ModuleNotFoundError: No module named 'owner_session_testutils'
_______________ ERROR collecting tests/test_phase6k6_unified.py ________________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_phase6k6_unified.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_phase6k6_unified.py:4: in <module>
    from owner_session_testutils import allow_owner_sessions
E   ModuleNotFoundError: No module named 'owner_session_testutils'
______________ ERROR collecting tests/test_public_web_boundary.py ______________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_public_web_boundary.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_public_web_boundary.py:11: in <module>
    import bridge
bridge.py:21: in <module>
    from security.owner_policy import verify_owner
E   ImportError: cannot import name 'verify_owner' from 'security.owner_policy' (/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py)
________ ERROR collecting tests/test_security_integrity_adversarial.py _________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_security_integrity_adversarial.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_security_integrity_adversarial.py:8: in <module>
    from owner_session_testutils import allow_owner_sessions
E   ModuleNotFoundError: No module named 'owner_session_testutils'
_______________ ERROR collecting tests/test_v50_owner_session.py _______________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_v50_owner_session.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_v50_owner_session.py:7: in <module>
    from security.owner_session import OwnerSessionManager
security/owner_session.py:11: in <module>
    from security.owner_policy import verify_owner
E   ImportError: cannot import name 'verify_owner' from 'security.owner_policy' (/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py)
=========================== short test summary info ============================
ERROR tests/test_agent_core_integration.py
ERROR tests/test_governed_execution.py
ERROR tests/test_message0003_auth.py
ERROR tests/test_phase21_canonical_paths.py
ERROR tests/test_phase5e_runtime.py
ERROR tests/test_phase6c_scope_firewall.py
ERROR tests/test_phase6k6_unified.py
ERROR tests/test_public_web_boundary.py
ERROR tests/test_security_integrity_adversarial.py
ERROR tests/test_v50_owner_session.py
!!!!!!!!!!!!!!!!!!! Interrupted: 10 errors during collection !!!!!!!!!!!!!!!!!!!
10 errors in 2.07s

## compileall output (last 100 lines)

## pytest output (last 400 lines)

==================================== ERRORS ====================================
____________ ERROR collecting tests/test_agent_core_integration.py _____________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_agent_core_integration.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_agent_core_integration.py:10: in <module>
    from owner_session_testutils import allow_owner_sessions
E   ModuleNotFoundError: No module named 'owner_session_testutils'
______________ ERROR collecting tests/test_governed_execution.py _______________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_governed_execution.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_governed_execution.py:3: in <module>
    from owner_session_testutils import allow_owner_sessions
E   ModuleNotFoundError: No module named 'owner_session_testutils'
_______________ ERROR collecting tests/test_message0003_auth.py ________________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_message0003_auth.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_message0003_auth.py:13: in <module>
    from owner_session_testutils import allow_owner_sessions
E   ModuleNotFoundError: No module named 'owner_session_testutils'
____________ ERROR collecting tests/test_phase21_canonical_paths.py ____________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_phase21_canonical_paths.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_phase21_canonical_paths.py:6: in <module>
    import bridge
bridge.py:21: in <module>
    from security.owner_policy import verify_owner
E   ImportError: cannot import name 'verify_owner' from 'security.owner_policy' (/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py)
________________ ERROR collecting tests/test_phase5e_runtime.py ________________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_phase5e_runtime.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_phase5e_runtime.py:3: in <module>
    from owner_session_testutils import allow_owner_sessions
E   ModuleNotFoundError: No module named 'owner_session_testutils'
____________ ERROR collecting tests/test_phase6c_scope_firewall.py _____________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_phase6c_scope_firewall.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_phase6c_scope_firewall.py:7: in <module>
    from owner_session_testutils import allow_owner_sessions
E   ModuleNotFoundError: No module named 'owner_session_testutils'
_______________ ERROR collecting tests/test_phase6k6_unified.py ________________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_phase6k6_unified.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_phase6k6_unified.py:4: in <module>
    from owner_session_testutils import allow_owner_sessions
E   ModuleNotFoundError: No module named 'owner_session_testutils'
______________ ERROR collecting tests/test_public_web_boundary.py ______________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_public_web_boundary.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_public_web_boundary.py:11: in <module>
    import bridge
bridge.py:21: in <module>
    from security.owner_policy import verify_owner
E   ImportError: cannot import name 'verify_owner' from 'security.owner_policy' (/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py)
________ ERROR collecting tests/test_security_integrity_adversarial.py _________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_security_integrity_adversarial.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_security_integrity_adversarial.py:8: in <module>
    from owner_session_testutils import allow_owner_sessions
E   ModuleNotFoundError: No module named 'owner_session_testutils'
_______________ ERROR collecting tests/test_v50_owner_session.py _______________
ImportError while importing test module '/home/runner/work/cybersentinel/cybersentinel/tests/test_v50_owner_session.py'.
Hint: make sure your test modules/packages have valid Python names.
Traceback:
/opt/hostedtoolcache/Python/3.13.18/x64/lib/python3.13/importlib/__init__.py:88: in import_module
    return _bootstrap._gcd_import(name[level:], package, level)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
tests/test_v50_owner_session.py:7: in <module>
    from security.owner_session import OwnerSessionManager
security/owner_session.py:11: in <module>
    from security.owner_policy import verify_owner
E   ImportError: cannot import name 'verify_owner' from 'security.owner_policy' (/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py)
=========================== short test summary info ============================
ERROR tests/test_agent_core_integration.py
ERROR tests/test_governed_execution.py
ERROR tests/test_message0003_auth.py
ERROR tests/test_phase21_canonical_paths.py
ERROR tests/test_phase5e_runtime.py
ERROR tests/test_phase6c_scope_firewall.py
ERROR tests/test_phase6k6_unified.py
ERROR tests/test_public_web_boundary.py
ERROR tests/test_security_integrity_adversarial.py
ERROR tests/test_v50_owner_session.py
!!!!!!!!!!!!!!!!!!! Interrupted: 10 errors during collection !!!!!!!!!!!!!!!!!!!
10 errors in 2.07s
