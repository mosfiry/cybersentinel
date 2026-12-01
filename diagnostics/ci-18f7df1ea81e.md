# CI run 18f7df1ea81e
result: FAILURE

## pytest failed
........................................................................ [  4%]
........................................................................ [  8%]
........................................................................ [ 13%]
........................................................................ [ 17%]
........................................................................ [ 22%]
........................................................................ [ 26%]
........................................................................ [ 31%]
......................................FF................................ [ 35%]
........................................................................ [ 40%]
........................................................................ [ 44%]
........................................................................ [ 49%]
........................................................................ [ 53%]
........................................................................ [ 58%]
........................................................................ [ 62%]
........................................................................ [ 66%]
........................................................................ [ 71%]
.............s.......................................................... [ 75%]
........................................................................ [ 80%]
........................................................................ [ 84%]
........................................................................ [ 89%]
........................................................................ [ 93%]
........................................................................ [ 98%]
............................                                             [100%]
=================================== FAILURES ===================================
_____________ test_no_legacy_auth_symbol_in_any_production_module ______________

    def test_no_legacy_auth_symbol_in_any_production_module():
        violations = []
        for rel, text in _iter_production_python_files():
            lowered = text.lower()
            for symbol in LEGACY_AUTH_SYMBOLS:
                if symbol.lower() in lowered:
                    violations.append("{0}: {1}".format(rel, symbol))
>       assert violations == [], (
            "legacy authentication symbols reappeared in production: " + ", ".join(violations)
        )
E       AssertionError: legacy authentication symbols reappeared in production: agent/agent_core.py: OWNER_TOKEN, agent/agent_core.py: owner_token, agent/agent_core.py: verify_owner, agent/agent_core.py: owner_challenge, agent/loop.py: OWNER_TOKEN, agent/loop.py: owner_token, agent/mission_task_adapter.py: OWNER_TOKEN, agent/mission_task_adapter.py: owner_token, agent/mission_task_adapter.py: owner_challenge, agent/task.py: OWNER_TOKEN, agent/task.py: owner_token, agent/task_manager.py: OWNER_TOKEN, agent/task_manager.py: owner_token, agent/task_runtime.py: OWNER_TOKEN, agent/task_runtime.py: owner_token, agent/task_runtime.py: verify_owner, api/chat.py: OWNER_TOKEN, api/chat.py: owner_token, api/chat.py: verify_owner, api/chat.py: owner_challenge, bridge.py: OWNER_TOKEN, bridge.py: owner_token, bridge.py: verify_owner, bridge.py: owner_challenge, bridge.py: X-CyberSentinel-Owner-Token, core/context.py: OWNER_TOKEN, core/context.py: owner_token, core/engine.py: OWNER_TOKEN, core/engine.py: owner_token, core/engine.py: owner_challenge, security/owner_policy.py: OWNER_TOKEN, security/owner_policy.py: owner_token, security/owner_policy.py: verify_owner, security/owner_policy.py: require_owner_token, security/owner_policy.py: owner_phrase, security/owner_session.py: OWNER_TOKEN, security/owner_session.py: owner_token, security/owner_session.py: verify_owner, security/owner_session.py: owner_challenge, security/scope_store.py: OWNER_TOKEN, security/scope_store.py: owner_token, security/scope_store.py: verify_owner, security/tool_adapter.py: OWNER_TOKEN, security/tool_adapter.py: owner_token
E       assert ['agent/agent...r_token', ...] == []
E         
E         Left contains 44 more items, first extra item: 'agent/agent_core.py: OWNER_TOKEN'
E         
E         Full diff:
E         - []
E         + [
E         +     'agent/agent_core.py: OWNER_TOKEN',
E         +     'agent/agent_core.py: owner_token',
E         +     'agent/agent_core.py: verify_owner',
E         +     'agent/agent_core.py: owner_challenge',
E         +     'agent/loop.py: OWNER_TOKEN',
E         +     'agent/loop.py: owner_token',
E         +     'agent/mission_task_adapter.py: OWNER_TOKEN',
E         +     'agent/mission_task_adapter.py: owner_token',
E         +     'agent/mission_task_adapter.py: owner_challenge',
E         +     'agent/task.py: OWNER_TOKEN',
E         +     'agent/task.py: owner_token',
E         +     'agent/task_manager.py: OWNER_TOKEN',
E         +     'agent/task_manager.py: owner_token',
E         +     'agent/task_runtime.py: OWNER_TOKEN',
E         +     'agent/task_runtime.py: owner_token',
E         +     'agent/task_runtime.py: verify_owner',
E         +     'api/chat.py: OWNER_TOKEN',
E         +     'api/chat.py: owner_token',
E         +     'api/chat.py: verify_owner',
E         +     'api/chat.py: owner_challenge',
E         +     'bridge.py: OWNER_TOKEN',
E         +     'bridge.py: owner_token',
E         +     'bridge.py: verify_owner',
E         +     'bridge.py: owner_challenge',
E         +     'bridge.py: X-CyberSentinel-Owner-Token',
E         +     'core/context.py: OWNER_TOKEN',
E         +     'core/context.py: owner_token',
E         +     'core/engine.py: OWNER_TOKEN',
E         +     'core/engine.py: owner_token',
E         +     'core/engine.py: owner_challenge',
E         +     'security/owner_policy.py: OWNER_TOKEN',
E         +     'security/owner_policy.py: owner_token',
E         +     'security/owner_policy.py: verify_owner',
E         +     'security/owner_policy.py: require_owner_token',
E         +     'security/owner_policy.py: owner_phrase',
E         +     'security/owner_session.py: OWNER_TOKEN',
E         +     'security/owner_session.py: owner_token',
E         +     'security/owner_session.py: verify_owner',
E         +     'security/owner_session.py: owner_challenge',
E         +     'security/scope_store.py: OWNER_TOKEN',
E         +     'security/scope_store.py: owner_token',
E         +     'security/scope_store.py: verify_owner',
E         +     'security/tool_adapter.py: OWNER_TOKEN',
E         +     'security/tool_adapter.py: owner_token',
E         + ]

tests/test_legacy_auth_drift_guard.py:61: AssertionError
___________ test_no_legacy_auth_symbol_in_workflows_or_env_examples ____________

    def test_no_legacy_auth_symbol_in_workflows_or_env_examples():
        violations = []
        for pattern in (".github/workflows/*.yml", ".env.example", ".env.agent.example"):
            for path in sorted(REPO_ROOT.glob(pattern)):
                text = path.read_text(encoding="utf-8", errors="replace").lower()
                for symbol in LEGACY_AUTH_SYMBOLS:
                    if symbol.lower() in text:
                        violations.append("{0}: {1}".format(path.relative_to(REPO_ROOT), symbol))
>       assert violations == []
E       AssertionError: assert ['.github/wor...R_TOKEN', ...] == []
E         
E         Left contains 8 more items, first extra item: '.github/workflows/github-only-poc.yml: OWNER_TOKEN'
E         
E         Full diff:
E         - []
E         + [
E         +     '.github/workflows/github-only-poc.yml: OWNER_TOKEN',
E         +     '.github/workflows/github-only-poc.yml: owner_token',
E         +     '.env.example: OWNER_TOKEN',
E         +     '.env.example: owner_token',
E         +     '.env.example: owner_phrase',
E         +     '.env.agent.example: OWNER_TOKEN',
E         +     '.env.agent.example: owner_token',
E         +     '.env.agent.example: owner_phrase',
E         + ]

tests/test_legacy_auth_drift_guard.py:74: AssertionError
=========================== short test summary info ============================
FAILED tests/test_legacy_auth_drift_guard.py::test_no_legacy_auth_symbol_in_any_production_module - AssertionError: legacy authentication symbols reappeared in production: agent/agent_core.py: OWNER_TOKEN, agent/agent_core.py: owner_token, agent/agent_core.py: verify_owner, agent/agent_core.py: owner_challenge, agent/loop.py: OWNER_TOKEN, agent/loop.py: owner_token, agent/mission_task_adapter.py: OWNER_TOKEN, agent/mission_task_adapter.py: owner_token, agent/mission_task_adapter.py: owner_challenge, agent/task.py: OWNER_TOKEN, agent/task.py: owner_token, agent/task_manager.py: OWNER_TOKEN, agent/task_manager.py: owner_token, agent/task_runtime.py: OWNER_TOKEN, agent/task_runtime.py: owner_token, agent/task_runtime.py: verify_owner, api/chat.py: OWNER_TOKEN, api/chat.py: owner_token, api/chat.py: verify_owner, api/chat.py: owner_challenge, bridge.py: OWNER_TOKEN, bridge.py: owner_token, bridge.py: verify_owner, bridge.py: owner_challenge, bridge.py: X-CyberSentinel-Owner-Token, core/context.py: OWNER_TOKEN, core/context.py: owner_token, core/engine.py: OWNER_TOKEN, core/engine.py: owner_token, core/engine.py: owner_challenge, security/owner_policy.py: OWNER_TOKEN, security/owner_policy.py: owner_token, security/owner_policy.py: verify_owner, security/owner_policy.py: require_owner_token, security/owner_policy.py: owner_phrase, security/owner_session.py: OWNER_TOKEN, security/owner_session.py: owner_token, security/owner_session.py: verify_owner, security/owner_session.py: owner_challenge, security/scope_store.py: OWNER_TOKEN, security/scope_store.py: owner_token, security/scope_store.py: verify_owner, security/tool_adapter.py: OWNER_TOKEN, security/tool_adapter.py: owner_token
assert ['agent/agent...r_token', ...] == []
  
  Left contains 44 more items, first extra item: 'agent/agent_core.py: OWNER_TOKEN'
  
  Full diff:
  - []
  + [
  +     'agent/agent_core.py: OWNER_TOKEN',
  +     'agent/agent_core.py: owner_token',
  +     'agent/agent_core.py: verify_owner',
  +     'agent/agent_core.py: owner_challenge',
  +     'agent/loop.py: OWNER_TOKEN',
  +     'agent/loop.py: owner_token',
  +     'agent/mission_task_adapter.py: OWNER_TOKEN',
  +     'agent/mission_task_adapter.py: owner_token',
  +     'agent/mission_task_adapter.py: owner_challenge',
  +     'agent/task.py: OWNER_TOKEN',
  +     'agent/task.py: owner_token',
  +     'agent/task_manager.py: OWNER_TOKEN',
  +     'agent/task_manager.py: owner_token',
  +     'agent/task_runtime.py: OWNER_TOKEN',
  +     'agent/task_runtime.py: owner_token',
  +     'agent/task_runtime.py: verify_owner',
  +     'api/chat.py: OWNER_TOKEN',
  +     'api/chat.py: owner_token',
  +     'api/chat.py: verify_owner',
  +     'api/chat.py: owner_challenge',
  +     'bridge.py: OWNER_TOKEN',
  +     'bridge.py: owner_token',
  +     'bridge.py: verify_owner',
  +     'bridge.py: owner_challenge',
  +     'bridge.py: X-CyberSentinel-Owner-Token',
  +     'core/context.py: OWNER_TOKEN',
  +     'core/context.py: owner_token',
  +     'core/engine.py: OWNER_TOKEN',
  +     'core/engine.py: owner_token',
  +     'core/engine.py: owner_challenge',
  +     'security/owner_policy.py: OWNER_TOKEN',
  +     'security/owner_policy.py: owner_token',
  +     'security/owner_policy.py: verify_owner',
  +     'security/owner_policy.py: require_owner_token',
  +     'security/owner_policy.py: owner_phrase',
  +     'security/owner_session.py: OWNER_TOKEN',
  +     'security/owner_session.py: owner_token',
  +     'security/owner_session.py: verify_owner',
  +     'security/owner_session.py: owner_challenge',
  +     'security/scope_store.py: OWNER_TOKEN',
  +     'security/scope_store.py: owner_token',
  +     'security/scope_store.py: verify_owner',
  +     'security/tool_adapter.py: OWNER_TOKEN',
  +     'security/tool_adapter.py: owner_token',
  + ]
FAILED tests/test_legacy_auth_drift_guard.py::test_no_legacy_auth_symbol_in_workflows_or_env_examples - AssertionError: assert ['.github/wor...R_TOKEN', ...] == []
  
  Left contains 8 more items, first extra item: '.github/workflows/github-only-poc.yml: OWNER_TOKEN'
  
  Full diff:
  - []
  + [
  +     '.github/workflows/github-only-poc.yml: OWNER_TOKEN',
  +     '.github/workflows/github-only-poc.yml: owner_token',
  +     '.env.example: OWNER_TOKEN',
  +     '.env.example: owner_token',
  +     '.env.example: owner_phrase',
  +     '.env.agent.example: OWNER_TOKEN',
  +     '.env.agent.example: owner_token',
  +     '.env.agent.example: owner_phrase',
  + ]
2 failed, 1609 passed, 1 skipped in 24.18s

## compileall output (last 100 lines)

## pytest output (last 400 lines)
........................................................................ [  4%]
........................................................................ [  8%]
........................................................................ [ 13%]
........................................................................ [ 17%]
........................................................................ [ 22%]
........................................................................ [ 26%]
........................................................................ [ 31%]
......................................FF................................ [ 35%]
........................................................................ [ 40%]
........................................................................ [ 44%]
........................................................................ [ 49%]
........................................................................ [ 53%]
........................................................................ [ 58%]
........................................................................ [ 62%]
........................................................................ [ 66%]
........................................................................ [ 71%]
.............s.......................................................... [ 75%]
........................................................................ [ 80%]
........................................................................ [ 84%]
........................................................................ [ 89%]
........................................................................ [ 93%]
........................................................................ [ 98%]
............................                                             [100%]
=================================== FAILURES ===================================
_____________ test_no_legacy_auth_symbol_in_any_production_module ______________

    def test_no_legacy_auth_symbol_in_any_production_module():
        violations = []
        for rel, text in _iter_production_python_files():
            lowered = text.lower()
            for symbol in LEGACY_AUTH_SYMBOLS:
                if symbol.lower() in lowered:
                    violations.append("{0}: {1}".format(rel, symbol))
>       assert violations == [], (
            "legacy authentication symbols reappeared in production: " + ", ".join(violations)
        )
E       AssertionError: legacy authentication symbols reappeared in production: agent/agent_core.py: OWNER_TOKEN, agent/agent_core.py: owner_token, agent/agent_core.py: verify_owner, agent/agent_core.py: owner_challenge, agent/loop.py: OWNER_TOKEN, agent/loop.py: owner_token, agent/mission_task_adapter.py: OWNER_TOKEN, agent/mission_task_adapter.py: owner_token, agent/mission_task_adapter.py: owner_challenge, agent/task.py: OWNER_TOKEN, agent/task.py: owner_token, agent/task_manager.py: OWNER_TOKEN, agent/task_manager.py: owner_token, agent/task_runtime.py: OWNER_TOKEN, agent/task_runtime.py: owner_token, agent/task_runtime.py: verify_owner, api/chat.py: OWNER_TOKEN, api/chat.py: owner_token, api/chat.py: verify_owner, api/chat.py: owner_challenge, bridge.py: OWNER_TOKEN, bridge.py: owner_token, bridge.py: verify_owner, bridge.py: owner_challenge, bridge.py: X-CyberSentinel-Owner-Token, core/context.py: OWNER_TOKEN, core/context.py: owner_token, core/engine.py: OWNER_TOKEN, core/engine.py: owner_token, core/engine.py: owner_challenge, security/owner_policy.py: OWNER_TOKEN, security/owner_policy.py: owner_token, security/owner_policy.py: verify_owner, security/owner_policy.py: require_owner_token, security/owner_policy.py: owner_phrase, security/owner_session.py: OWNER_TOKEN, security/owner_session.py: owner_token, security/owner_session.py: verify_owner, security/owner_session.py: owner_challenge, security/scope_store.py: OWNER_TOKEN, security/scope_store.py: owner_token, security/scope_store.py: verify_owner, security/tool_adapter.py: OWNER_TOKEN, security/tool_adapter.py: owner_token
E       assert ['agent/agent...r_token', ...] == []
E         
E         Left contains 44 more items, first extra item: 'agent/agent_core.py: OWNER_TOKEN'
E         
E         Full diff:
E         - []
E         + [
E         +     'agent/agent_core.py: OWNER_TOKEN',
E         +     'agent/agent_core.py: owner_token',
E         +     'agent/agent_core.py: verify_owner',
E         +     'agent/agent_core.py: owner_challenge',
E         +     'agent/loop.py: OWNER_TOKEN',
E         +     'agent/loop.py: owner_token',
E         +     'agent/mission_task_adapter.py: OWNER_TOKEN',
E         +     'agent/mission_task_adapter.py: owner_token',
E         +     'agent/mission_task_adapter.py: owner_challenge',
E         +     'agent/task.py: OWNER_TOKEN',
E         +     'agent/task.py: owner_token',
E         +     'agent/task_manager.py: OWNER_TOKEN',
E         +     'agent/task_manager.py: owner_token',
E         +     'agent/task_runtime.py: OWNER_TOKEN',
E         +     'agent/task_runtime.py: owner_token',
E         +     'agent/task_runtime.py: verify_owner',
E         +     'api/chat.py: OWNER_TOKEN',
E         +     'api/chat.py: owner_token',
E         +     'api/chat.py: verify_owner',
E         +     'api/chat.py: owner_challenge',
E         +     'bridge.py: OWNER_TOKEN',
E         +     'bridge.py: owner_token',
E         +     'bridge.py: verify_owner',
E         +     'bridge.py: owner_challenge',
E         +     'bridge.py: X-CyberSentinel-Owner-Token',
E         +     'core/context.py: OWNER_TOKEN',
E         +     'core/context.py: owner_token',
E         +     'core/engine.py: OWNER_TOKEN',
E         +     'core/engine.py: owner_token',
E         +     'core/engine.py: owner_challenge',
E         +     'security/owner_policy.py: OWNER_TOKEN',
E         +     'security/owner_policy.py: owner_token',
E         +     'security/owner_policy.py: verify_owner',
E         +     'security/owner_policy.py: require_owner_token',
E         +     'security/owner_policy.py: owner_phrase',
E         +     'security/owner_session.py: OWNER_TOKEN',
E         +     'security/owner_session.py: owner_token',
E         +     'security/owner_session.py: verify_owner',
E         +     'security/owner_session.py: owner_challenge',
E         +     'security/scope_store.py: OWNER_TOKEN',
E         +     'security/scope_store.py: owner_token',
E         +     'security/scope_store.py: verify_owner',
E         +     'security/tool_adapter.py: OWNER_TOKEN',
E         +     'security/tool_adapter.py: owner_token',
E         + ]

tests/test_legacy_auth_drift_guard.py:61: AssertionError
___________ test_no_legacy_auth_symbol_in_workflows_or_env_examples ____________

    def test_no_legacy_auth_symbol_in_workflows_or_env_examples():
        violations = []
        for pattern in (".github/workflows/*.yml", ".env.example", ".env.agent.example"):
            for path in sorted(REPO_ROOT.glob(pattern)):
                text = path.read_text(encoding="utf-8", errors="replace").lower()
                for symbol in LEGACY_AUTH_SYMBOLS:
                    if symbol.lower() in text:
                        violations.append("{0}: {1}".format(path.relative_to(REPO_ROOT), symbol))
>       assert violations == []
E       AssertionError: assert ['.github/wor...R_TOKEN', ...] == []
E         
E         Left contains 8 more items, first extra item: '.github/workflows/github-only-poc.yml: OWNER_TOKEN'
E         
E         Full diff:
E         - []
E         + [
E         +     '.github/workflows/github-only-poc.yml: OWNER_TOKEN',
E         +     '.github/workflows/github-only-poc.yml: owner_token',
E         +     '.env.example: OWNER_TOKEN',
E         +     '.env.example: owner_token',
E         +     '.env.example: owner_phrase',
E         +     '.env.agent.example: OWNER_TOKEN',
E         +     '.env.agent.example: owner_token',
E         +     '.env.agent.example: owner_phrase',
E         + ]

tests/test_legacy_auth_drift_guard.py:74: AssertionError
=========================== short test summary info ============================
FAILED tests/test_legacy_auth_drift_guard.py::test_no_legacy_auth_symbol_in_any_production_module - AssertionError: legacy authentication symbols reappeared in production: agent/agent_core.py: OWNER_TOKEN, agent/agent_core.py: owner_token, agent/agent_core.py: verify_owner, agent/agent_core.py: owner_challenge, agent/loop.py: OWNER_TOKEN, agent/loop.py: owner_token, agent/mission_task_adapter.py: OWNER_TOKEN, agent/mission_task_adapter.py: owner_token, agent/mission_task_adapter.py: owner_challenge, agent/task.py: OWNER_TOKEN, agent/task.py: owner_token, agent/task_manager.py: OWNER_TOKEN, agent/task_manager.py: owner_token, agent/task_runtime.py: OWNER_TOKEN, agent/task_runtime.py: owner_token, agent/task_runtime.py: verify_owner, api/chat.py: OWNER_TOKEN, api/chat.py: owner_token, api/chat.py: verify_owner, api/chat.py: owner_challenge, bridge.py: OWNER_TOKEN, bridge.py: owner_token, bridge.py: verify_owner, bridge.py: owner_challenge, bridge.py: X-CyberSentinel-Owner-Token, core/context.py: OWNER_TOKEN, core/context.py: owner_token, core/engine.py: OWNER_TOKEN, core/engine.py: owner_token, core/engine.py: owner_challenge, security/owner_policy.py: OWNER_TOKEN, security/owner_policy.py: owner_token, security/owner_policy.py: verify_owner, security/owner_policy.py: require_owner_token, security/owner_policy.py: owner_phrase, security/owner_session.py: OWNER_TOKEN, security/owner_session.py: owner_token, security/owner_session.py: verify_owner, security/owner_session.py: owner_challenge, security/scope_store.py: OWNER_TOKEN, security/scope_store.py: owner_token, security/scope_store.py: verify_owner, security/tool_adapter.py: OWNER_TOKEN, security/tool_adapter.py: owner_token
assert ['agent/agent...r_token', ...] == []
  
  Left contains 44 more items, first extra item: 'agent/agent_core.py: OWNER_TOKEN'
  
  Full diff:
  - []
  + [
  +     'agent/agent_core.py: OWNER_TOKEN',
  +     'agent/agent_core.py: owner_token',
  +     'agent/agent_core.py: verify_owner',
  +     'agent/agent_core.py: owner_challenge',
  +     'agent/loop.py: OWNER_TOKEN',
  +     'agent/loop.py: owner_token',
  +     'agent/mission_task_adapter.py: OWNER_TOKEN',
  +     'agent/mission_task_adapter.py: owner_token',
  +     'agent/mission_task_adapter.py: owner_challenge',
  +     'agent/task.py: OWNER_TOKEN',
  +     'agent/task.py: owner_token',
  +     'agent/task_manager.py: OWNER_TOKEN',
  +     'agent/task_manager.py: owner_token',
  +     'agent/task_runtime.py: OWNER_TOKEN',
  +     'agent/task_runtime.py: owner_token',
  +     'agent/task_runtime.py: verify_owner',
  +     'api/chat.py: OWNER_TOKEN',
  +     'api/chat.py: owner_token',
  +     'api/chat.py: verify_owner',
  +     'api/chat.py: owner_challenge',
  +     'bridge.py: OWNER_TOKEN',
  +     'bridge.py: owner_token',
  +     'bridge.py: verify_owner',
  +     'bridge.py: owner_challenge',
  +     'bridge.py: X-CyberSentinel-Owner-Token',
  +     'core/context.py: OWNER_TOKEN',
  +     'core/context.py: owner_token',
  +     'core/engine.py: OWNER_TOKEN',
  +     'core/engine.py: owner_token',
  +     'core/engine.py: owner_challenge',
  +     'security/owner_policy.py: OWNER_TOKEN',
  +     'security/owner_policy.py: owner_token',
  +     'security/owner_policy.py: verify_owner',
  +     'security/owner_policy.py: require_owner_token',
  +     'security/owner_policy.py: owner_phrase',
  +     'security/owner_session.py: OWNER_TOKEN',
  +     'security/owner_session.py: owner_token',
  +     'security/owner_session.py: verify_owner',
  +     'security/owner_session.py: owner_challenge',
  +     'security/scope_store.py: OWNER_TOKEN',
  +     'security/scope_store.py: owner_token',
  +     'security/scope_store.py: verify_owner',
  +     'security/tool_adapter.py: OWNER_TOKEN',
  +     'security/tool_adapter.py: owner_token',
  + ]
FAILED tests/test_legacy_auth_drift_guard.py::test_no_legacy_auth_symbol_in_workflows_or_env_examples - AssertionError: assert ['.github/wor...R_TOKEN', ...] == []
  
  Left contains 8 more items, first extra item: '.github/workflows/github-only-poc.yml: OWNER_TOKEN'
  
  Full diff:
  - []
  + [
  +     '.github/workflows/github-only-poc.yml: OWNER_TOKEN',
  +     '.github/workflows/github-only-poc.yml: owner_token',
  +     '.env.example: OWNER_TOKEN',
  +     '.env.example: owner_token',
  +     '.env.example: owner_phrase',
  +     '.env.agent.example: OWNER_TOKEN',
  +     '.env.agent.example: owner_token',
  +     '.env.agent.example: owner_phrase',
  + ]
2 failed, 1609 passed, 1 skipped in 24.18s
