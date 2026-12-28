# B3-C5 Session 87 Checkpoint — Authorization Boundaries Are Never Caller-Defined

- BRANCH: security/b3-four-layer-intent
- LAST_VERIFIED_COMMIT (CI GREEN, marker ci-9b6139324521.md read directly): 9b6139324521
- CI_STATUS: GREEN at 9b6139324521 (battery self-defects fixed; production closure never failed a test)

## Finding D containment (in-scope B3-H3/H4 hardening)

Latent authority surface: run_owner_mission (agent/agent_core.py) and bridge._mission_snapshot_factory (bridge.py) read workspace_root, allowed_networks, allowed_credentials, forbidden_actions, scope from the client scope_context. Dead on live paths (S81/S82/S83 walls reject those keys) but a latent authority surface inside the creation paths themselves.

## Production closure

Commit 2f2b07444995:
- _CALLER_BOUNDARY_KEYS = ("workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope") — module-level tuple in agent_core.py, exported in __all__; bridge.py imports it by identity.
- run_owner_mission: fail-closed PermissionError guard ("authorization boundaries are not caller-defined: <key>") after _verify_scope_identity and BEFORE plan = self._plan( — so a boundary-key payload never reaches provider, store, snapshot, or proof.
- All boundary reads replaced with restrictive policy defaults unconditionally: workspace root = cwd, scope=("workspace",), empty network/credential/forbidden sets.
- bridge._mission_snapshot_factory: guard before target = str(, root = cwd, default-only boundaries.

## Battery (bdf50f8b8c17)

tests/test_mission_boundaries_not_caller_defined.py — 24 tests (honest correction: the commit message says 18; the actual count is 24):
- 5+5 parametrized boundary-key rejections before planning (provider.calls == 0) + message names the key;
- combined keys rejected; boundary key paired with identifier still rejected;
- 2 no-over-narrowing acceptance tests (clean mission defaults; target_id local label still accepted per S85);
- 5 bridge factory rejections + 1 clean-context defaults test; identity guard (bridge._CALLER_BOUNDARY_KEYS is agent_core._CALLER_BOUNDARY_KEYS);
- 3 source drift guards.

## Honest characterization migration (8d0a89952e5c)

- tests/test_owner_budget_authorization.py B1-6: deny-beats-allow now proven at the enforcement layer (snapshot constructed directly with forbidden_actions=("watch",) + allowed -> check() rejects "action outside authorization snapshot") + new test asserting PermissionError match "forbidden_actions" on run_owner_mission.
- tests/test_r1_closure_characterization.py B1 intersection test drops "forbidden_actions": [] from scope_context.
- tests/test_security_characterization.py test_d_agentcore_snapshot_factory_mirrors_client_scope_context renamed test_d_agentcore_snapshot_boundaries_not_caller_defined and inverted to the closure contract (PermissionError on boundary keys; clean {"target_id": "client-target"} -> cwd root, empty boundaries, scope ("workspace",), allowed_tools ("status",), scope_snapshot == clean payload).

## CI history (honest)

- 2f2b07444995: FAILURE 3 failed / 2010 passed / 2 skipped (exactly the three expected contract migrations; marker read directly).
- bdf50f8b8c17: FAILURE 5 failed / 2032 passed / 2 skipped (the three migrations + two battery self-defects: bridge stub lacked progress attr; drift-guard pattern too broad and caught the legitimate target_id identifier read).
- 8d0a89952e5c: FAILURE 2 failed / 2036 passed / 2 skipped (battery self-defects only; the three migrations green).
- 9b6139324521: SUCCESS (battery self-defects fixed: stub tolerates any attribute read; drift guard scoped to boundary keys only). Marker ci-9b6139324521.md read directly.

## Second-pass attacker review

- chat/create_task alternate paths: sanitized by S81/S82 walls; keys now also rejected inside run_owner_mission itself (defense in depth).
- mission_runtime._mission_authorization reads boundary keys only for comparison and skips empty values: no break.
- target_id remains under S85/S86 identifier verification.
- Guard precedes any provider call, store save, snapshot derivation, or proof; defaults are restrictive, never widening.
- No effect on proof replay / plan binding / budget filtering.

## Invariants

S57..S67 + S69 + S72..S86 + S87 PROVEN (authorization snapshot boundaries are never caller-defined on both creation paths; boundaries take restrictive policy defaults).

## NEXT_SESSION_FIRST_ACTION

Verify marker ci-<head-sha12> for the docs-only commit above 9b6139324521, then continue in-scope B3-C5 hardening (B3-H2/H3/H4 remnants). Do NOT start B3-C6, Phase A, or R2. Never main directly; no reset/rebase/squash/force-push; no passwords in any report.
