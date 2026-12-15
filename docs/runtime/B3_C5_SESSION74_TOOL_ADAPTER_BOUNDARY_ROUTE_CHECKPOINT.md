# B3-C5 SESSION 74 CHECKPOINT -- the ToolAdapter mission-bound gate routes through the canonical boundary (B3-H2)

Date: 2026-12-15. Branch: security/b3-four-layer-intent. Base: c2709b600b34 (docs) / 95923d9027d2 (last code, green 1861/1); markers read directly from the marker commits.

## Resume verification

- Branch head at session start: c6b3e030ccdf (diagnostics commit carrying the marker for the docs head).
- Binding verdicts read directly: ci-c2709b600b34.md = SUCCESS (marker file read inside the diagnostics commit tree); the binding code verdict remains 95923d9027d2 = SUCCESS 1861 passed / 1 skipped.
- Mission 1 (owner password authentication migration) re-verified CLOSED: code+docs merged; the remaining step is Owner-local only (python -m security.owner_password_bootstrap). Never asked for the password.

## Security finding (B3-H2 family, Session 73 follow-up)

Session 73 closed the trusted-not-verified seam for the three live proof gates it audited (serial model loop, parallel fan-out, slice executor) with a repo routing drift guard over mission_runtime + agent_core. The second-pass attacker review this session found a FOURTH live MISSION_BOUND proof gate: security/tool_adapter.py authorize() called ExecutionAuthorizationProof.validate_against_mission DIRECTLY (line ~365). A forged or mutated stored plan dict (fingerprint-only stub, tampered actions/arguments, stripped mission binding) whose fingerprint equals the proof binding passed the adapter's mission-bound gate (the offensive-bridge adapter path) without any reconstruction check, exactly the seam Session 73 closed on the other three gates. The existing routing drift guard did not cover the adapter.

## Closure

1. 4b44409a4d43 (feat): the adapter's mission-bound re-validation now routes through MissionExecutionBoundary.validate (the canonical boundary that wraps validate_against_mission with the Session 73 bound-plan reconstruction guard). A forged stored plan is PLAN_MISMATCH at the adapter's AUTHORIZE phase, fail closed, before any execution phase (INV-ADP-3). Established rejection precedence untouched; owner-direct semantics untouched. INV-ADP-1 docstring updated.
2. 6174aef1d41e (battery): tests/test_bound_plan_identity_fail_closed.py extended with 6 tests: honest bound request authorizes; fingerprint-only forged stub rejected (AUTHORIZE/PLAN_MISMATCH/PLAN_MISMATCH); tampered action arguments rejected; run() on a forged plan returns ERROR with executed=False and handler_calls == 0 (counting execute override); adapter routing drift guard (boundary call present, direct call absent); extended live-path drift guard (mission_runtime + agent_core + tool_adapter count >= 4 boundary calls, zero direct validate_against_mission calls).
3. CI FAILURE at 4b44409a4d43/6174aef1d41e: the Stage B adapter import allowlist drift guard (test_stage_b_adapter_import_allowlist) correctly rejected the new security.execution_boundary import -- the guard worked as designed.
4. bc205aaaabc3 (Classification B): allowlist extended with security.execution_boundary, documented as verification-only (the adapter never constructs, converts, or derives canonical plans and never mints authority through it).
5. 1f4dd696e7fd (Classification B, test-only): missing pytest import in the battery file.

## Guard semantics

Every live MISSION_BOUND proof gate now routes through MissionExecutionBoundary.validate: serial model loop, parallel fan-out, slice executor, and the ToolAdapter authorize phase. For a bound plan, the stored dict is reconstructed through the canonical ExecutionPlan layer and the recomputed fingerprint must equal both the stored one and the proof binding; any divergence or reconstruction failure is PLAN_MISMATCH before any executor is reached. Missions without a bound plan (legacy slice compatibility) and the owner-direct class are unaffected.

## Second-pass attacker review

- Repo-wide scan for direct validate_against_mission callers: only a docstring comment remains in tools/registry.py; no production caller bypasses the boundary.
- The canonical-layer allowlist drift guard (test_execution_gate_drift_guard) still holds: tool_adapter imports only execution_boundary (verification-only), never the canonical plan layer.
- Precedence check: proof expiry/request/run/tool-call/scope classifications are classified by validate_against_mission before the reconstruction guard; the adapter maps codes through the existing _REJECTION_TO_ADAPTER table unchanged.
- handler_calls == 0 proven for the forged-plan rejection through the full adapter run() envelope (executed=False, status=ERROR).

## CI

- 4b44409a4d43 FAILURE 1860/1/1f (adapter import allowlist drift guard -- worked as designed).
- bc205aaaabc3 FAILURE 1865/2f (missing pytest import in the battery, Classification B).
- 1f4dd696e7fd SUCCESS 1867 passed / 1 skipped (1861 baseline + 6 battery) -- marker read directly from the marker file.

## Invariants

PROVEN: S57..S67, S69 (single-use), S72 (durable consumption ledger), S73 (bound ExecutionPlan identity verified, not trusted on every live gate), S74 (the ToolAdapter mission-bound gate routes through the canonical boundary guard; forged stored plans rejected with handler_calls == 0). Case 15 closed (Session 72).

## OPEN_ISSUES

None blocking. Known publish race: markers for 4b44409a4d43/6174aef1d41e/bc205aaaabc3 were exported inside later diagnostics commits.

## NEXT_SESSION_FIRST_ACTION

Verify marker ci-<head-sha12> on the branch head (docs-only above 1f4dd696e7fd green 1867/1), then continue B3-C5 in-scope hardening (B3-H2/H3/H4 families) per the daily directive. No B3-C6, no Phase A, no R2; no main directly; no reset/rebase/squash/force-push; no secrets in any report.
