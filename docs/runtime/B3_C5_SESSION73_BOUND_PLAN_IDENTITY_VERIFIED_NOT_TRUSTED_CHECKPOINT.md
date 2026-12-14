# B3-C5 SESSION 73 CHECKPOINT -- Bound ExecutionPlan identity verified, not trusted (B3-H2)

Date: 2026-12-14. Branch: security/b3-four-layer-intent. Base: 80de63c5551d (docs) / 985b06b42013 (last code, green 1849/1); markers read directly from the marker commits.

## Resume verification

- Branch head at session start: dac614cbd9cc (marker commit for 80de63c5551d).
- Binding verdicts read directly: ci-985b06b42013.md = SUCCESS 1849 passed / 1 skipped; ci-80de63c5551d.md = SUCCESS 1849 passed / 1 skipped.
- Mission 1 (owner password authentication migration) re-verified CLOSED: code+docs merged; remaining step is Owner-local only (python -m security.owner_password_bootstrap). Never asked for the password.

## Security finding (B3-H2 family)

ExecutionAuthorizationProof.validate_against_mission compared proof.plan_hash against canonical_mission_plan_identity(mission), which returns mission.progress["execution_plan"]["plan_fingerprint"] verbatim. The stored dict was trusted by its fingerprint alone: a forged or mutated stored plan (fingerprint-only stub, tampered actions, stripped mission binding) whose fingerprint equals the proof binding passed the TOCTOU re-validation gate without any check of what the bound plan contains. The reconstruction helpers (reconstruct_execution_plan / validate_stored_execution_plan) existed and were battery-tested, but had no production caller on any gate.

## Closure

1. 353619d52d0c (feat): first implementation placed the reconstruction guard inside validate_against_mission (execution_proof.py). CI FAILURE 1848/1: the repo-wide drift guard test_canonical_plan_layer_is_referenced_only_by_the_trusted_modules correctly rejected the new canonical-layer import from security/execution_proof.py (dependency-direction architecture).
2. 73f8e7709622 (fix): guard relocated to MissionExecutionBoundary.validate (the canonical mission-bound TOCTOU wrapper); execution_proof.py restored byte-exact to its pre-unit blob (verified sha 3dc5e02f4e77349c4a53ac8376f9034960da682c before push); drift-guard allowlist extended with security/execution_boundary.py, documented as verification-only (it never constructs, converts, or derives canonical plans).
3. 0ea2404d39ae (fix, second-pass attacker review): the live proof gates (serial model loop, parallel fan-out in mission_runtime, slice executor in agent_core) called ExecutionAuthorizationProof.validate_against_mission DIRECTLY and would have bypassed the guarded wrapper; all three call sites now route through MissionExecutionBoundary.validate; drift guard asserts the routing.
4. ee54a6afe81e (Classification B, test bug): tampering arguments_fingerprint alone is self-healing by construction (ActionIntent recomputes the canonical fingerprint from the arguments); battery case mutated to tamper the arguments themselves, which fails reconstruction closed.
5. 95923d9027d2 (Classification B): restored correct 12-space indentation of the boundary-gate block in agent_core._executor (compileall SyntaxError introduced by 0ea2404d39ae).

## Guard semantics

MissionExecutionBoundary.validate now runs the proof gate first (established rejection precedence untouched: expiry, request/run/tool-call, scope, lifecycle, snapshot classifications keep their order) and, only for accepted mission-bound proofs, reconstructs every bound plan through reconstruct_execution_plan: the recomputed fingerprint must equal both the stored one (verified inside reconstruct_execution_plan, including the mission binding) and the proof binding. Any reconstruction failure or identity divergence is PLAN_MISMATCH, fail closed, before any executor is reached. Missions without a bound plan (legacy slice compatibility) and the owner-direct class are unaffected. A forged stored dict can only match the proof binding by reproducing the full canonical fingerprint (mission_fingerprint + actions + provenance), which makes it a legitimately derived equivalent plan; the proof gate, the per-action plan gate, and the registry snapshot gates still bound every execution.

## Battery

tests/test_bound_plan_identity_fail_closed.py (12 tests): honest binding validates; fingerprint-only forged stub rejected; tampered tool_name rejected; tampered arguments rejected (with the Classification B note); stripped mission binding rejected; actionless stored plan rejected; resigned proof bound to a forged fingerprint rejected; expiry and request-mismatch precedence preserved; legacy no-bound-plan path unaffected; drift guard (guard source present in the boundary); live-path routing drift guard (all three production gates call the boundary, no direct validate_against_mission call remains in mission_runtime/agent_core sources).

## CI

- 353619d52d0c FAILURE 1848/1 (architectural drift guard caught the layering violation -- the guard worked as designed).
- 0ea2404d39ae / ee54a6afe81e FAILURE (compileall SyntaxError: indentation defect, Classification B).
- 95923d9027d2 SUCCESS 1861 passed / 1 skipped (1849 baseline + 12 battery) -- marker read directly from the marker commit.

## Invariants

PROVEN: S57..S67, S69 (single-use), S72 (durable consumption ledger), S73 (bound ExecutionPlan identity verified, not trusted, on every live gate). Case 15 closed (Session 72). B3-H2 substantially hardened; B3-H3/H4 families retain their existing gates (slice canonical conversion, budget intersection at derivation).

## OPEN_ISSUES

None blocking. Known publish race: markers for 353619d52d0c and 0989bf83f5d9 appeared only after later pushes (diagnostics exports present).

## NEXT_SESSION_FIRST_ACTION

Verify marker ci-<head-sha12> on the branch head (docs-only above 95923d9027d2 green 1861/1), then continue B3-C5 in-scope hardening (B3-H2/H3/H4 families) per the daily directive. No B3-C6, no Phase A, no R2; no main directly; no reset/rebase/squash/force-push; no secrets in any report.
