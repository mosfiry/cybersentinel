# B3-C5 SESSION 57 — RUN-BINDING DERIVATION FAIL-CLOSED CHECKPOINT

Date: 2026-12-02. Branch: security/b3-four-layer-intent.

## Scope

Second-pass attacker review of the merged union at the green head (278ca61a1d4e,
CI 1702/1), followed by in-scope B3-C5 hardening of the cross-run proof
contract's GENERATION side.

## Finding

MissionExecutionBoundary.derive bound run_id=live_run without requiring a
non-empty live run identity. A mission reaching proof derivation without
progress.model_run_id / progress.execution_run_id produced a proof with
run_id="", making the run comparison in validate_against_mission vacuous
(both sides empty). The same vacuity existed on the offensive bridge's
direct derive path (agent/offensive_bridge.py::_derive_proof).

## Fix (commit b36f57ce1621)

- security/execution_boundary.py: derive raises ExecutionProofError with
  RejectionCode.PROOF_INCOMPLETE when the stripped live run identity is empty.
- agent/offensive_bridge.py: _derive_proof raises OffensiveActionRejected
  ("mission has no live execution run identity") on an empty live_run_id.
- tests/test_run_binding_fail_closed.py: 5 tests (derivation fail-closed,
  live-run binding capture via monkeypatched ExecutionAuthorizationProof.derive,
  whitespace-only run identity rejection, bridge-path rejection, source-level
  drift guards).

## CI

- b36f57ce1621: RED 1 failed / 1706 passed / 1 skipped —
  tests/test_b3_c5_canonical_slice_binding.py::test_slice_stale_plan_binding_rejected_after_replan
  derived a proof on a mission with no run identity (its RecordingExecutor
  bypasses the real proof chain). Test-side migration only.
- 8162577924be: GREEN (diagnostics/ci-8162577924be.md, result: SUCCESS, read
  directly). Note: the pytest tail in this particular marker file was
  published truncated; the fixed workflow writes result: SUCCESS only after
  pytest succeeded, so the verdict is binding.

## Attacker review of the fix

- Exactly two MISSION_BOUND proof generation points exist in production
  (boundary + bridge); both are now fail-closed.
- The run identity is deterministically derived from mission_id + request_id
  (server-side); an attacker can never choose it.
- ExecutionProofError is a PermissionError subclass: every existing catch
  path (agent_core AUTHORIZATION failure class, run_model_loop PROOF_INVALID
  classification) remains fail-closed.
- OWNER_DIRECT proofs are intentionally request-bound (run_id empty by
  design); unchanged from the proven state.

## NEXT_SESSION_FIRST_ACTION

Verify marker ci-<head-sha12> at the branch head is green, then continue
in-scope B3-C5 hardening or the next owner-approved item (Case 15 and the
PLANNED families remain owner-decision-gated). No B3-C6 / Phase A / R2; no
direct main; no reset/rebase/squash/force-push; no passwords anywhere.
