# B3-C5 Session 90 — Snapshot tool-budget derivation registered-only everywhere

## Scope

- Branch: `security/b3-four-layer-intent`; base: diagnostics `e77803e15c13` over docs `a36017690b89` (marker `ci-a36017690b89.md` = SUCCESS read directly).
- Family: B3-H4 residual documented in Session 76 (`owner_budget_from_snapshot` had no live production caller but kept the verbatim `snapshot.allowed_tools` construction as a latent trust surface).
- Mission 1 (owner authentication migration) remains CLOSED; a repository-wide authentication audit was re-run on the branch head: zero OWNER_TOKEN/owner_token/verify_owner occurrences in production code; all live owner_authenticated/owner_evidence values are server-side derived via `authenticate_owner(owner_session_token)` (core/engine.py). No client-claim path exists.

## Production closure

`security/execution_plan_runtime.py`:

- `owner_budget_from_snapshot` now delegates entirely to `registered_owner_budget_from_snapshot(mission)`:
  - pure narrowing: the Owner-minted allowlist is intersected with the registered tool inventory; unregistered names are dropped;
  - empty intersection yields an empty budget, never a fallback grant;
  - malformed snapshots fail closed with the same snapshot validation errors;
  - the verbatim construction (`frozenset(snapshot.allowed_tools)` with verbatim mission-snapshot provenance) no longer exists anywhere in the module; exactly one `OwnerAuthorizedToolBudget` construction site remains (the registered-only view).
- Live derivation paths (per-turn model path, legacy slice path, bridge creation path) are untouched and were already registered-only (Sessions 75/76).

## Battery

`tests/test_snapshot_budget_derivation_registered_only_fail_closed.py` — 10 tests:

1. the legacy-named derivation equals the registered-only view exactly (tools, source, policy_version, owner_approval);
2. unregistered snapshot names are dropped, narrowing only;
3. an all-unregistered allowlist yields an empty budget, no fallback;
4. a malformed snapshot fails closed (TypeError/snapshot/budget errors);
5. parametrized: the budget is always a subset of the registered inventory (4 unregistered-name cases);
6. source-level drift guards: delegation body present, no verbatim construction/provenance anywhere in the module, exactly one budget construction site, and `derive_mission_execution_plan` keeps using the registered view.

## CI record (honest)

- `2a6249c662cc` = SUCCESS read directly: 2070 passed / 2 skipped (2060 baseline + 10 battery), compileall clean, green from the first relevant batch with no intermediate RED.

## Invariants

- S57..S67 + S69 + S72..S89 unchanged; **S90 PROVEN**: Owner tool-budget derivation from the mission snapshot is registered-only everywhere — the legacy-named derivation delegates to the registered-only view, one construction site, pure narrowing, no fallback.

## Attacker second pass

- No production caller of the legacy name outside the delegation (source scan).
- Honest missions: recomputed budget identical to the snapshot allowlist when every name is registered; no over-narrowing of any live path.
- No effect on proof replay, plan binding, or the existing budget narrowing; byte-identical module outside the documented function.
