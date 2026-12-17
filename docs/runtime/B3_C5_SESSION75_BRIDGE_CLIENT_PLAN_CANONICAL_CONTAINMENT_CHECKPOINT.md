# Session 75 — B3-C5: bridge client-plan canonical containment (B3-H3), green 1877/1 at f3b954f38b6d

Branch: `security/b3-four-layer-intent`. Session window: 2026-12-16/17.

## What closed

- B3-H3 (bridge mission-creation path): the client-supplied legacy Plan/PlanStep is
  never authority on the bridge `POST /api/missions` path.
  `Handler._mission_snapshot_factory` now derives the Owner-minted snapshot allowlist
  exclusively through the trusted canonical adapter:
  1. `OwnerAuthorizedToolBudget.from_owner_declaration(scope_context)` — Owner Policy
     budget, optionally narrowed by the Owner declaration; widening raises
     `OwnerBudgetError(PermissionError)`.
  2. `legacy_plan_effective_tools(...)` — legacy Plan -> validated ActionIntent ->
     `derive_execution_plan`; unknown/invalid steps are dropped (narrowing only).
  3. Empty intersection => `PermissionError("plan_outside_owner_budget ...")` raised
     before any snapshot, mission, or executor exists (fail closed).
  4. `bind_execution_plan(mission, derived_plan)` at creation, so every later proof
     binds the canonical ExecutionPlan, never the legacy Plan fingerprint.

## CI history (honest)

- `55c15fa1dc28` (production + battery): FAILURE — 1 failed / 1876 passed / 1 skipped.
  The canonical-plan-layer drift guard
  (`test_canonical_plan_layer_is_referenced_only_by_the_trusted_modules`) rejected the
  new bridge.py references; the guard worked exactly as designed.
- `f3b954f38b6d` (Classification B): bridge.py added to `CANONICAL_LAYER_ALLOWLIST`
  with an honest justification: production routing entry, conversion exclusively via
  the trusted adapter, no self-construction/conversion/gating/storage of canonical
  objects, no authority widening; the factory routing guard in the battery pins the
  path. Marker `diagnostics/ci-f3b954f38b6d.md` read directly: SUCCESS,
  **1877 passed / 1 skipped**, compileall clean.

## Battery

`tests/test_bridge_client_plan_canonical_containment_fail_closed.py` (10 tests +
factory routing guard): allowlist equals the derived canonical plan (not the client
plan); bound identity != legacy fingerprint; out-of-budget registered tool ->
PermissionError with no `execution_plan` in progress; unknown tool dropped
(narrowing only); all-unknown plan fails closed; Owner declaration narrows only;
widening declaration -> OwnerBudgetError; empty intersection fails closed;
factory routing guard asserts the trusted-adapter needles and the removal of the
raw `for step in mission.plan.steps` loop.

## Second-pass attacker review

- Factory failures map to a clean 403 in `do_POST` (`except PermissionError`); no
  mission is created; binding-before-snapshot cannot leave a bound-but-unauthorized
  mission because snapshot failure discards the whole creation.
- Every fail-closed path (out-of-budget plan, widening declaration, empty
  intersection) is a PermissionError subclass, so 403 not 500.
- Duplicate/corrupt steps are rejected or dropped inside the trusted adapter, not
  the bridge; `__planning_failure__` steps remain excluded.

## Invariants

S57..S67 + S69 + S72 + S73 + S74 PROVEN; **S75 PROVEN** (bridge mission-creation
allowlist is derived exclusively from the canonical ExecutionPlan within the Owner
budget, fail closed).

NEXT_SESSION_FIRST_ACTION: verify marker ci-<head-sha12> (docs-only above
`f3b954f38b6d`, green 1877/1), then continue in-scope B3-C5 hardening (B3-H4:
deterministic Owner-budget filtering at derivation with fail-closed expansion —
the bridge samples cover part of it, verify the other derivation paths) and the
remaining B3-H2/H3 families. No B3-C6/Phase A/R2; never main; no
reset/rebase/squash/force-push; never any password in any report.
