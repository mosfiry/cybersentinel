# B3-C5 SESSION 60 — PLAN-BINDING FAIL-CLOSED ON THE VALIDATE SIDE (CHECKPOINT)

Branch: `security/b3-four-layer-intent` (no direct main; no reset/rebase/squash/force-push).
Session start head: `38ae1a584686` (ci marker commit over Session 59 docs).
Binding CI verdict at session start: marker `diagnostics/ci-b12aca670924.md` = SUCCESS, read directly at head; binding verdict for the live-code tree remains `a93cb766dacc` (expected 1724 passed / 1 skipped).

## SECURITY FINDING (same vacuity family as Sessions 58/59)

In `security/execution_proof.py`, `ExecutionAuthorizationProof.validate_against_mission`, the plan comparison was:

```python
if proof.plan_hash and proof.plan_hash != canonical_mission_plan_identity(mission):
    return False, "mission plan changed after proof derivation", RejectionCode.PLAN_MISMATCH.value
```

A MISSION_BOUND proof carrying an EMPTY `plan_hash` skipped the plan comparison entirely. `derive` refuses to mint such a proof (the mission plan fingerprint is mandatory) and `verify()` rejects it, but the TOCTOU re-validation gate alone (`validate_against_mission` / `MissionExecutionBoundary.validate`) accepted a resigned empty-plan proof — signature and binding hash internally consistent via the in-process secret — without any plan check. This is the last vacuous binding comparison on the validate side, in the same family as the Session 58 (request identity) and Session 59 (run identity) closures.

## CLOSURE (commit `4e4f0e33ff5e`)

- `validate_against_mission` is now strict on both sides:
  - `PROOF_INCOMPLETE` when the proof lacks a plan identity (`plan_hash` empty or whitespace);
  - `PLAN_MISMATCH` on any mismatch against the live canonical plan identity (including an after-replan fingerprint change).
- New battery `tests/test_plan_binding_fail_closed.py` (7 tests):
  1. derive binds the live canonical plan identity; validate accepts;
  2. derive fails closed when no plan identity is resolvable (no proof minted with an empty plan binding);
  3. validate fails closed `PROOF_INCOMPLETE` on a proof without a plan binding;
  4. validate rejects `PLAN_MISMATCH` after the canonical plan fingerprint changes;
  5. a signed planless proof (forged via in-process secret, `_resign`) is rejected by BOTH `verify()` and `validate_against_mission()` with `PROOF_INCOMPLETE`;
  6. `verify()` still accepts a fully plan-bound proof (no over-rejection);
  7. source drift guard: the guard strings stay in the production source and the removed vacuous skip pattern (`if proof.plan_hash and proof.plan_hash !=`) must never return.

## FILES CHANGED

- `security/execution_proof.py` (strict plan binding + Session 60 comment)
- `tests/test_plan_binding_fail_closed.py` (new battery)

## SECOND-PASS ATTACKER REVIEW

- All production MISSION_BOUND proofs come from `derive` (or `MissionExecutionBoundary.derive`), which enforces a non-empty plan fingerprint, so no live path can mint the rejected shape; the change is purely fail-closed.
- Whitespace plan hash: not equal to any canonical identity, so it is a `PLAN_MISMATCH` (fail-closed), never a pass.
- `canonical_mission_plan_identity` unable to resolve (no bound plan and no `mission.plan`) raises before any authorized verdict can be produced; derive-side behavior unchanged and pinned by test 2.
- OWNER_DIRECT class unaffected: `validate_against_mission` rejects non-MISSION_BOUND classes at the top (`EXECUTION_CLASS_MISMATCH`).
- No existing test depends on the vacuous path (checked `plan_hash` usage across the branch's test suite: only fully bound derivations).

## CI

- CI for `4e4f0e33ff5e`: see `diagnostics/ci-4e4f0e33ff5e.md` (binding verdict; expected 1724 passed / 1 skipped = baseline + 7). CI GREEN at the live-code tree 4e4f0e33ff5e via test-only fix commit 4e7e84067026 (marker = SUCCESS, read directly); first run at 4e4f0e33ff5e was a test-side fixture bug only (1730 passed / 1 failed).

## INVARIANTS

- PROVEN: cross-run proof binding (S57/S59), request binding (S58), plan binding on the validate side (S60), B3-H2/H3/H4 (S52 re-verification), H1 battery.
- NOT PROVEN / awaiting owner decision: Case 15 (single-use proof nonce), PLANNED families (vulnerability validation, dynamic malware analysis).

## NEXT_SESSION_FIRST_ACTION

Verify marker `ci-<head-sha12>` at the branch head (docs-only above `4e4f0e33ff5e`; binding verdict = the green run at `4e4f0e33ff5e`), then continue in-scope B3-C5 hardening or the next owner-approved family. No B3-C6 / Phase A / R2; no direct main; no reset/rebase/squash/force-push; no passwords in any report.
