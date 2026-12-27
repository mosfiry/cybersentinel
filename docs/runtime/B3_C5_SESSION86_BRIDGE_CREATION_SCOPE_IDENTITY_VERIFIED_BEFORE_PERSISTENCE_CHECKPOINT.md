# B3-C5 Session 86 checkpoint — direct bridge creation path verifies client scope identity before persistence

## CURRENT_PHASE
Mission 2 — B3-C5 continuous engineering (Mission 1 closed; owner-local bootstrap remains the only open item).

## CURRENT_UNIT
B3-H3/H4 (Finding D containment): the direct bridge mission-creation path (bridge.py _handle_client_plan_mission).

## CURRENT_STEP
DONE — scope-identity verification landed on the bridge path and CI green.

## LAST_COMPLETED_STEP
- Production: bridge.py _handle_client_plan_mission now resolves the declared scope_snapshot_id via security.scope_store.get_snapshot (unresolvable id = PermissionError invalid_scope_context, identical to the owner-direct path) and runs the SAME _verify_scope_identity contract as run_owner_mission (imported by identity from agent.agent_core, not a copy) AFTER the shared client authority-input firewall and BEFORE any plan parsing, mission persistence, authorization-snapshot derivation, or plan binding. Unverifiable execution-shaped identifiers (url/method/redirect_chain/program_id) are rejected fail-closed before any mission, snapshot, or proof exists. Commit d0737b136790.
- Battery: tests/test_bridge_mission_creation_scope_identity_verified_before_persistence.py (16 tests: 4 execution identifiers without a snapshot rejected before persistence, unresolvable scope_snapshot_id, method-without-url, program mismatch, unknown target, out-of-scope url, prohibited method, out-of-scope redirect chain, oversized redirect chain, multi-target ambiguity, 4 no-over-narrowing acceptance paths, 3 wiring drift guards incl. identity-of-function and ordering) — same commit.
- Honest CI record: d0737b136790 = SUCCESS read directly from diagnostics/ci-d0737b136790.md (marker without counters this time) — green from the first push, no intermediate RED.

## LAST_VERIFIED_COMMIT
d0737b136790 (marker diagnostics/ci-d0737b136790.md = SUCCESS, read directly).

## TEST_STATUS
SUCCESS at d0737b136790 (full suite green; the Session 85 battery and migrations untouched).

## CI_STATUS
Green (read directly from the marker at the production head).

## OPEN_ISSUES
None blocking. Remaining in-scope B3-C5 residuals: continue H2/H3/H4 hardening per the daily directive.

## INVARIANTS_PROVEN
S57..S67 + S69 + S72..S86. S86: client scope identity is verified against the resolved Owner snapshot BEFORE any persistence on the direct bridge creation path; an unresolvable declared scope_snapshot_id is rejected (invalid_scope_context); one identity contract shared by both client-facing creation entrypoints.

## INVARIANTS_NOT_PROVEN
Any further B3-C5 residuals; B3-C6 / Phase A / R2 remain out of scope.

## FILES_CHANGED
bridge.py; tests/test_bridge_mission_creation_scope_identity_verified_before_persistence.py (new); CHECKPOINT.md; docs/runtime/B3_C5_SESSION86_BRIDGE_CREATION_SCOPE_IDENTITY_VERIFIED_BEFORE_PERSISTENCE_CHECKPOINT.md.

## NEXT_SESSION_FIRST_ACTION
Verify marker ci-<head-sha12> (docs-only above d0737b136790 green), then continue in-scope B3-C5 hardening (remaining B3-H2/H3/H4 residuals) per the daily directive. No B3-C6/Phase A/R2; never main directly; no reset/rebase/squash/force-push; never include any password in any report.
