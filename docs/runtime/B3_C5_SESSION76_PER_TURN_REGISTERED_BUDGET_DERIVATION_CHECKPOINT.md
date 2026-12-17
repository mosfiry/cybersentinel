# Session 76 — B3-C5: per-turn registered budget derivation (B3-H4), green 1883/1 at d002fccaca99

Branch: `security/b3-four-layer-intent`. Session window: 2026-12-17.

## What closed

- B3-H4 (per-turn derivation path): `derive_mission_execution_plan` (the live
  per-model-turn path in mission_runtime) now reconstructs the Owner budget
  through `registered_owner_budget_from_snapshot(mission)` — the same
  registered-only authority view the legacy slice path already used.
  - Pure narrowing: budget = snapshot allowlist intersect KNOWN_TOOLS; the
    reconstruction can never mint or widen authority.
  - Compatibility-era snapshots naming tools that predate the registry no
    longer block the whole per-turn loop: unregistered names are dropped
    from the budget and can never execute (the deterministic intent ladder
    rejects them with ActionIntentError at derivation; the strict plan gate
    rejects any identity outside the derived plan; the registry rejects
    unregistered tools).
  - Empty intersections still fail closed (ExecutionPlanError ->
    AUTHORIZATION_BLOCKED, handler_calls == 0). No fallback, no
    compatibility mode.
  - `owner_budget_from_snapshot` remains exported for characterization
    tests; it has no production caller anymore.

## Derivation-path audit (B3-H4 scope)

- bridge `POST /api/missions`: `from_owner_declaration` +
  `legacy_plan_effective_tools` (Session 75, S75) — covered.
- agent_core owner-direct mission creation: `from_owner_declaration(scope_context)`
  plus an explicit widening check (`derived execution plan widened the Owner
  budget intersection`) — covered.
- legacy slice path: `registered_owner_budget_from_snapshot` +
  `legacy_step_execution_plan` — covered.
- per-turn path: CLOSED this session (S76).

## CI history (honest)

- `193ed871a177` (production): SUCCESS.
- `92550c442c88` (battery v1): FAILURE 5 failed / 1878 passed — test defects
  (missing state_dir kwarg, wrong turn nesting, and a wrong expectation that
  the adapter drops unknown tools; the truth is ActionIntentError at the
  intent ladder => the whole turn fails closed).
- `2edd000ffd23` (battery v2): FAILURE 1 failed / 1882 passed — the
  pure-registered happy-path proposal carried non-empty arguments and hit
  the Owner-policy argument binding at authorize_tool.
- `d002fccaca99` (Classification B, test-only): SUCCESS, **1883 passed /
  1 skipped**, marker `diagnostics/ci-d002fccaca99.md` read directly.

## Battery

`tests/test_b3_h4_registered_budget_derivation_fail_closed.py` (6 tests +
source drift guard): pure-registered turn executes on a compatibility
snapshot (GOAL_COMPLETED; bound plan allowlist == [status]); mixed turn with
an unregistered proposal fails closed for the whole turn (handler_calls ==
0, no execution_plan in progress); single unregistered proposal fails
closed; entirely-unregistered snapshot fails closed; registered
reconstruction is pure narrowing (subset of snapshot intersect
KNOWN_TOOLS; ActionIntentError for the unknown proposal); source drift
guard pins the routing through registered_owner_budget_from_snapshot.

## Second-pass attacker review

- No widening: the reconstructed budget is a subset of the Owner-minted
  snapshot intersect the registry; a proposal for an unregistered tool
  never reaches authorize_tool or any handler (rejected at derivation).
- Empty intersection and unknown tools fail closed with no fallback.
- No new imports: the canonical-plan-layer drift guard is untouched; all
  live gates S57..S75 are untouched.

## Invariants

S57..S67 + S69 + S72 + S73 + S74 + S75 PROVEN; **S76 PROVEN** (the per-turn
derivation path filters the Owner budget through the registered-only
reconstruction: pure narrowing, unregistered tools can never execute, empty
intersections fail closed).

NEXT_SESSION_FIRST_ACTION: verify marker ci-<head-sha12> (docs-only above
`d002fccaca99`, green 1883/1), then continue in-scope B3-C5 hardening
(remaining B3-H2/H3/H4 families; convert the cross-run authorization proof
from NOT PROVEN to PROVEN by binding run_id across generation, validation,
serialization, persistence, registry, and tests). No B3-C6/Phase A/R2;
never main; no reset/rebase/squash/force-push; never any password in any
report.
