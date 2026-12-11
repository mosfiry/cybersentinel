# B3-C5 Session 66 Checkpoint: Owner-Direct Tool-Call Identity Binding Fail-Closed

- REPO: mosfiry/cybersentinel | BRANCH: security/b3-four-layer-intent | SCOPE: B3-C5 hardening (in-scope)
- UNIT (Classification A, production):
  - Commits: 08e5743a5a0e (security/execution_proof.py only, +31/-13).
  - Finding (same vacuity class as S58/59/60/62/64): OWNER_DIRECT tool-call identity was signed but enforced nowhere. derive() minted owner-direct proofs with default tool_call_id="" ; verify() enforced request+tool-call completeness for MISSION_BOUND only; the registry boundary passes tool_call_id=None, so the comparison never ran at the gate.
  - Repair: derive OWNER_DIRECT strips request_id and requires a non-empty tool-call identity; verify() request+tool-call completeness guards are no longer class-restricted (class-specific messages kept; established precedence taxonomy preserved: PROOF_BINDING_MISMATCH and PROOF_EXPIRED still classify before completeness).
  - Production blast radius = zero: live call sites (core/engine.py, agent/task_runtime.py) already pass live tool_call_id.
- BATTERY (Classification B, test-only):
  - e9d0b4aaba45: new tests/test_owner_direct_tool_call_binding_fail_closed.py (11 tests + drift guard: derive/verify anchors, non-class-restricted guards, strip counts).
  - Fixture migration commits (tool_call_id inserted at owner-direct derive call sites): test_proof_window_cap_fail_closed.py, test_r1_intent_characterization.py, test_execution_class_precedence_fail_closed.py, test_execution_proof_boundary.py, test_owner_direct_scope_binding_fail_closed.py, test_security_integrity_adversarial.py, test_tool_adapter.py, test_tool_adapter_stage_c.py.
  - 72bc9c53dd4b: test_tool_call_binding_fail_closed.py S64 contract test updated to the extended completeness contract (test_owner_direct_branch_requires_tool_call_identity) + drift guard extended; battery whitespace-request_id test fixed to preserve the decision-binding precedence (decision minted with the same whitespace request_id) and drift guard made count-based.
- CI EVIDENCE:
  - ci-e9d0b4aaba45.md: FAILURE (expected: fixture migration pending) 35 failed / 1761 passed / 1 skipped.
  - ci-72bc9c53dd4b.md: SUCCESS (binding verdict). docs-only commits after a green marker do not require re-verification.
- BOUNDARIES RESPECTED: no main, no tags/releases, no skips, no deletion of failing tests, fail-closed only, no Windows/LPAC claims.
- STATE: S58 + S59 + S60 + S62 + S63 + S64 + S65 + S66 all PROVEN; Case 15 single-use proof nonce and remaining families PLANNED pending owner decision.
- NEXT_SESSION_FIRST_ACTION: verify marker ci-<head-sha12> (docs-only above 72bc9c53dd4b green), then continue in-scope B3-C5 hardening or the next family with owner approval. No B3-C6/Phase A/R2; no direct main; no reset/rebase/squash/force-push; no secrets in any report.
