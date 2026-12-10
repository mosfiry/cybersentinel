# B3-C5 SESSION 65 CHECKPOINT — execution-class precedence fail-closed

Branch: security/b3-four-layer-intent
Date: 2026-12-10
Base verdict: ci-affceee974cd.md = SUCCESS 1774 passed / 1 skipped (read directly at session start);
fresh marker ci-c5b2a7b3c2c7.md = SUCCESS 1774/1 (docs-only above affceee974cd) also read directly.

## CURRENT_PHASE
Mission 2 (B3-C5 in-scope hardening). Mission 1 (owner auth migration) remains CLOSED on the
engineering side: the migration checkpoint on security/owner-password-auth-migration records
code+docs complete (Session 7 final), and the username+password contract was merged to main
(PR #16/#20) and into this branch (Session 55 merge). Remaining Mission-1 items are Owner-local
(python -m security.owner_password_bootstrap) by design.

## SECURITY FINDING (Session 65)
tools.registry.execute resolved the execution class as
    resolved_class = str(execution_class or (MISSION_BOUND if mission_bound else OWNER_DIRECT))
so a caller-supplied class label took precedence over the mission-governance facts the caller
actually carries: an execution carrying mission_authorization / workspace / evidence_store /
mission_id together with execution_class="OWNER_DIRECT" was classified OWNER_DIRECT and skipped
the entire mission snapshot validation path (the live snapshot hash comparison and snapshot.check).
Classification must be derived from governance facts, never from a label.

## PRODUCTION CLOSURE (ca62821385c5)
- requested_class = str(execution_class or ""); resolved_class = requested_class or (derived).
- If mission_bound and requested_class and requested_class != MISSION_BOUND:
  PermissionError(EXECUTION_CLASS_MISMATCH: a mission-governed execution can never be downgraded
  to the <class> execution class) -- raised BEFORE any proof inspection, decision check, or handler.
- Empty class label keeps the derived classification (backward compatible).
- The only production explicit-class call site (agent/offensive_bridge.py) passes MISSION_BOUND:
  untouched. OWNER_DIRECT remains available for owner-authenticated non-mission executions.

## BATTERY (tests/test_execution_class_precedence_fail_closed.py, 11 tests)
- Happy paths: MISSION_BOUND end-to-end (handler reached once), empty class label end-to-end,
  OWNER_DIRECT without mission kwargs.
- Rejections (handler_calls == 0): downgrade via mission snapshot kwargs, via mission_id kwarg,
  via workspace kwarg; the gate precedes proof inspection (no proof at all still yields
  EXECUTION_CLASS_MISMATCH); MISSION_BOUND proof under an OWNER_DIRECT label (existing reverse
  gate); unknown class label.
- Drift guards: precedence anchor present exactly once in the registry source; the
  offensive_bridge call site keeps MISSION_BOUND and never OWNER_DIRECT.

## CI
- fix ca62821385c5: SUCCESS 1774/1 (ci-ca62821385c5.md read directly).
- battery c6ecf7160680: FAILURE with exactly 2 test-side defects (missing OwnerDirectBoundary
  import in two fixtures); fixed test-only in a23786cb9888 (no production change).
- BINDING VERDICT ci-a23786cb9888.md = SUCCESS 1785 passed / 1 skipped (read directly) = 1774 + 11.

## SECOND-PASS ATTACKER REVIEW
- Omitting the label while carrying mission kwargs still resolves MISSION_BOUND; an OWNER_DIRECT
  proof then fails the existing proof-class mismatch gate.
- Whitespace mission_id is truthy -> mission-governed -> protected.
- Reverse direction unchanged; unknown labels can never become execution classes; the gate
  fires before PROOF_REQUIRED deterministically.

## CHECKPOINT FIELDS
- CURRENT_UNIT: SESSION 65 execution-class precedence fail-closed
- LAST_COMPLETED_STEP: battery green at a23786cb9888 (1785/1)
- LAST_VERIFIED_COMMIT: a23786cb9888 (ci-a23786cb9888.md = SUCCESS, read directly)
- TEST_STATUS: full suite 1785 passed / 1 skipped
- CI_STATUS: green; fix run + battery run both verified by markers read directly
- OPEN_ISSUES: Case 15 (single-use proof nonce) and PLANNED families await an Owner decision
- INVARIANTS_PROVEN: run (S57/S59) + request (S58) + plan (S60) + proof window/structure (S61)
  + owner-direct scope (S62) + bounded window (S63) + tool-call identity (S64) + execution-class
  precedence (S65)
- FILES_CHANGED: tools/registry.py (ca62821385c5), tests/test_execution_class_precedence_fail_closed.py
  (c6ecf7160680 + a23786cb9888), CHECKPOINT.md + this file (this commit)
- NEXT_SESSION_FIRST_ACTION: verify marker ci-<head-sha12> (docs-only above a23786cb9888), then
  continue in-scope B3-C5 hardening or the next family with Owner approval. No B3-C6 / Phase A /
  R2; never main directly; no reset/rebase/squash/force-push; never passwords in reports.
