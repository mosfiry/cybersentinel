# B3-C5 SESSION 58 — Request-Identity Derivation Fail-Closed (2026-12-03)

Branch: `security/b3-four-layer-intent` · Mission 2 (B3-C5 in-scope hardening) · CI GREEN at `7defdda48656`

## CURRENT_PHASE
B3 — four-layer intent + canonical execution boundary (B3-C5 in-scope hardening).

## CURRENT_UNIT
SESSION 58 — request-identity binding fail-closed for MISSION_BOUND proofs (same vacuity class Session 57 closed for run_id).

## LAST_COMPLETED_STEP
- Resumed from head `40ac2811c9ed` (diagnostics-only over `e93680e4c96f`); marker `diagnostics/ci-e93680e4c96f.md` = SUCCESS 1707/1 read directly; binding code tree = `8162577924be`.
- Completed Session 57's NEXT_SESSION_FIRST_ACTION (marker verification + independent attacker review of the proof chain).
- Security finding: `Mission.create` defaults `request_id=""`; `ExecutionAuthorizationProof.derive` (MISSION_BOUND) never required a non-empty request identity, and `validate_against_mission` skipped the request comparison whenever the live mission carried no request_id → a request-less mission could mint a proof with a vacuous request binding.
- Closure commit `cb559c8b49e3`:
  - `derive` raises `ExecutionProofError(PROOF_INCOMPLETE)` on missing/empty (even whitespace) request identity (after the snapshot classification so TOOL_NOT_ALLOWED keeps precedence).
  - `validate_against_mission` is strict on both sides: request-less proof ⇒ PROOF_INCOMPLETE; any mismatch (including an empty live request) ⇒ PROOF_BINDING_MISMATCH.
  - `verify` rejects a request-less MISSION_BOUND proof even with an internally consistent binding hash + signature (derivation-regression defense).
  - New battery `tests/test_request_binding_fail_closed.py` (10 tests, incl. a signed request-less proof forged via the in-process secret, and a source drift guard against the removed vacuous skip pattern).
- CI fix commits (test-side migration only, no production semantics weakened): `f7f25ea032ce` (rejection-taxonomy precedence + tool_adapter/stage_c fixtures), `7defdda48656` (B3-C5 proof batteries).
- CI GREEN at `7defdda48656`: `diagnostics/ci-7defdda48656.md` = `result: SUCCESS` with no failure sections (the canonical all-green signature: compileall + full pytest + `git diff --check` + secret scan all passed); ~1717 passed / 1 skipped.
- Second-pass attacker review of the closure: derive is the only mint point and fails closed; `verify` is independent of `derive`; strict two-sided validate adds a stale-request tripwire; OWNER_DIRECT unchanged (already request-bound); mission_runtime serial/parallel gates and the offensive bridge classify the new rejections as typed EXECUTION_REJECTED / typed adapter rejections before any handler (handler_calls == 0 preserved).

## LAST_VERIFIED_COMMIT
`7defdda48656` (CI SUCCESS marker read directly).

## TEST_STATUS
~1717 passed / 1 skipped / 0 failed / 0 errors (full suite in CI; marker read directly).

## CI_STATUS
GREEN at `7defdda48656`. RED incidents during the session were diagnosed and fixed in-session (129-failed test-migration, then 26-failed B3-C5 battery migration). No failures hidden.

## OPEN_ISSUES
0 blocking. Owner decisions still pending (unchanged): Case 15 (single-use proof nonce) and the PLANNED capability families.

## INVARIANTS_PROVEN
- No MISSION_BOUND proof can be minted without a live request identity (derive fail-closed).
- A request-less or request-mismatched proof is rejected at verify() and at validate_against_mission() (both sides strict).
- Established rejection taxonomy precedence preserved (TOOL_NOT_ALLOWED before PROOF_INCOMPLETE in derive).
- All Session 57 run-binding invariants unchanged; H1 invariants unchanged (batteries green).

## INVARIANTS_NOT_PROVEN
- Single-use proof replay nonce (Case 15) still awaits explicit Owner approval.
- Legacy Plan/PlanStep containment and budget filtering hold structurally; no new proof added this session beyond the request-binding battery.

## FILES_CHANGED
- security/execution_proof.py (derive + verify + validate_against_mission)
- tests/test_request_binding_fail_closed.py (new, 10 tests)
- tests/test_tool_adapter.py, tests/test_tool_adapter_stage_c.py (fixtures migrated)
- tests/test_b3_c5_canonical_slice_binding.py, tests/test_b3_c5_run_binding.py, tests/test_b3_c5_second_pass_attacker_review.py, tests/test_execution_proof_boundary.py (fixtures migrated)
- CHECKPOINT.md (SESSION 58 record), docs/runtime/B3_C5_SESSION58_REQUEST_BINDING_FAIL_CLOSED_CHECKPOINT.md (this file)

## NEXT_SESSION_FIRST_ACTION
Verify marker `diagnostics/ci-<head-sha12>.md` at the branch head (docs-only above the green tree `7defdda48656`), then continue in-scope B3-C5 hardening or the next Owner-approved family (Case 15 and PLANNED families still await Owner decision). No B3-C6/Phase A/R2; never main directly; no reset/rebase/squash/force-push; no passwords in any report.
