# B3-C5 SESSION 61 CHECKPOINT — crafted-proof fail-closed at the proof boundary

- CURRENT_PHASE: Mission 2 / B3-C5 in-scope hardening (Mission 1 owner-password migration CLOSED, merged via PR #20; owner-local bootstrap still the only owner-side step)
- CURRENT_UNIT: SESSION 61 (2026-12-06) crafted-proof fail-closed + TOCTOU proof-window recheck
- CURRENT_STEP: CI verified green at `1a822a8c90c2` (1742 passed / 1 skipped, marker read directly)
- LAST_COMPLETED_STEP: verify()/validate_against_mission() reject crafted typed proofs with malformed timestamps and malformed caller moments as classified PROOF_INVALID; the TOCTOU mission gate re-checks the proof validity window (PROOF_EXPIRED); canonical_mission_plan_identity fails closed (empty identity => PLAN_MISMATCH) for a mission without a bound plan object; battery tests/test_proof_boundary_crafted_fail_closed.py (10 tests + source drift-guard)
- TEST_STATUS: 1742 passed / 1 skipped / 0 failed / 0 errors (baseline 1731 + 11)
- CI_STATUS: SUCCESS at `1a822a8c90c2` (diagnostics/ci-1a822a8c90c2.md read directly; compileall clean)
- OPEN_ISSUES: 0 blocking (Case 15 single-use proof nonce and the PLANNED families await an explicit owner decision)
- INVARIANTS_PROVEN: run binding (S57/S59), request binding (S58), plan binding on the validate side (S60), proof window/structure fail-closed (S61); B3-H2/H3/H4 remain PROVEN per Sessions 52/53; cross-run authorization proof remains PROVEN across derive/verify/validate/serialization/registry
- INVARIANTS_NOT_PROVEN: none new; Case 15 (single-use proof ledger) remains documented N/A pending a durable nonce store and owner approval
- FILES_CHANGED: security/execution_proof.py, tests/test_proof_boundary_crafted_fail_closed.py (new), CHECKPOINT.md (this entry + SESSION 61 record), docs/runtime/B3_C5_SESSION61_CRAFTED_PROOF_FAIL_CLOSED_CHECKPOINT.md (new)
- NEXT_SESSION_FIRST_ACTION: verify marker ci-<head-sha12> at the branch head (docs-only above `1a822a8c90c2`; binding verdict = green at live tree `1a822a8c90c2`), then continue in-scope B3-C5 hardening or the next owner-approved family. No B3-C6 / Phase A / R2; no direct main; no reset/rebase/squash/force-push; no passwords in any report.
