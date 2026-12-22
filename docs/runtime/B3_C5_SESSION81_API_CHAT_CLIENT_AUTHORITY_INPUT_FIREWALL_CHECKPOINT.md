# B3-C5 — SESSION 81 checkpoint: api/chat client authority-input firewall (B3-H3/H4, Finding D containment)

- CURRENT_PHASE: B3 - four-layer intent + canonical execution boundary
- CURRENT_UNIT: SESSION 81 (2026-12-22) - client authority-input firewall on the canonical API mission-creation path (api/chat.py -> AgentCore.run_owner_mission; covers the bridge chat route via import)
- CURRENT_STEP: CI GREEN at the battery tree 9fad0d8da1b7 (1934 passed / 2 skipped, compileall clean, marker ci-9fad0d8da1b7.md read directly)
- LAST_COMPLETED_STEP: production commit 3a99e6a85907 (+61/-2 in api/chat.py only) + battery tests/test_api_chat_client_authority_inputs_fail_closed.py (12 tests + source drift guard) + Classification B test fix 9fad0d8da1b7 (drift guard scoped to chat() source)
- LAST_VERIFIED_COMMIT: 9fad0d8da1b7
- TEST_STATUS: 1934 passed / 2 skipped (CI read directly; prior honest FAILURE 1f/1933 was a test-only substring misfire in the drift guard, no production defect)
- CI_STATUS: SUCCESS at 9fad0d8da1b7
- OPEN_ISSUES: 0 blocking. Honest residuals documented for later in-scope units: (1) the compatibility create_task endpoint still forwards the full scope_context into the separately-validated task path (required keys program_id/target_id/scope_snapshot_id/url validated against the Owner-minted scope store; extra keys are inert because the registry only reads identifier keys and binds the full scope fingerprint into the proof scope_hash), (2) the bridge direct mission-creation route remains covered by the S75 canonical-containment battery and deserves an equivalent client-input battery
- INVARIANTS_PROVEN: S57..S67, S69, S72..S80 + S81 (client authority inputs - goal completion criteria and trust boundaries - are rejected fail-closed before any persistence/provider/mission creation on the canonical API chat path; only the narrowing-only Owner declaration and identifier keys pass)
- INVARIANTS_NOT_PROVEN: none new; the two residuals above are documented, not claimed
- FILES_CHANGED: api/chat.py, tests/test_api_chat_client_authority_inputs_fail_closed.py
- NEXT_SESSION_FIRST_ACTION: verify marker ci-<head-sha12> (docs-only above 9fad0d8da1b7 green 1934/2), then continue in-scope B3-C5 hardening (B3-H3/H4 remnants: bridge direct-creation client-input battery and/or explicit identifier allowlist in create_task) per the daily directive. No B3-C6/Phase A/R2; never main directly; no reset/rebase/squash/force-push; never any password in any report.
