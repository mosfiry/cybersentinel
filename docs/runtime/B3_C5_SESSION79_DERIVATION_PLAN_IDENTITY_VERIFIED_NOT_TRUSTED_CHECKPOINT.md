# B3-C5 Session 79 checkpoint: derivation-side canonical plan identity verified, not trusted

Scope: Mission 2, in-scope B3-C5 hardening, B3-H2 residue. Branch security/b3-four-layer-intent. Started from verified head 514698315179 (ci diagnostics over docs 5418300e3d87; marker ci-5418300e3d87.md = SUCCESS, read directly). Mission 1 remains closed (Owner-local bootstrap only).

## Finding

Session 73 made the VALIDATION side of the canonical plan binding verified-not-trusted (the boundary reconstructs every bound plan before accepting a proof verdict). The DERIVATION side was still trusted: execution_proof.canonical_mission_plan_identity returned the stored progress["execution_plan"]["plan_fingerprint"] string verbatim and, when a canonical binding existed but was unreadable (empty fingerprint string, non-dict value, tampered content), silently fell back to the legacy Plan fingerprint. That silently mixes the two plan identities the layer contract keeps apart (INV-C4-7/8/9): a proof could be minted bound to the legacy identity while a canonical binding existed.

## Closure (production: security/execution_plan_runtime.py + security/execution_boundary.py only; pure narrowing)

- New verified_mission_plan_identity in the canonical plan runtime: while a binding exists (progress["execution_plan"] present, any value) the legacy fallback is FORBIDDEN; the stored binding is reconstructed through reconstruct_execution_plan (content, registered containment S78, mission binding and plan fingerprints all verified) and the RECOMPUTED fingerprint is the canonical identity.
- Any reconstruction failure yields the Session 61 deterministic never-matching identity "" (fail closed; no identity is ever minted from an unreadable binding).
- Missions with NO binding at all keep the legacy Plan fingerprint (unchanged compatibility); missions without a plan object keep the "" identity.
- MissionExecutionBoundary.derive routes its default plan identity through the new helper (local import; no module-level canonical-layer imports, drift guards untouched).
- Honest paths are unchanged: freshly bound plans are self-consistent, so the recomputed fingerprint equals the stored one; the model loop passes an explicit plan_hash from the trusted per-turn derivation; the legacy slice path re-binds the current step's canonical plan before proof derivation.

## Battery

tests/test_derivation_plan_identity_verified_not_trusted.py (9 tests + a source drift guard): honest binding identity == recomputed == stored (no over-tightening); a forged fingerprint string is never bound; tampered stored content, empty-dict, non-dict and None bindings yield the never-matching identity; no-binding missions keep the legacy identity and validate; no-plan-object missions keep the "" identity; a self-consistent binding binds its content identity; drift guard on the derivation routing.

## CI (honest log)

- 874f5faf5a4f (production) = SUCCESS 1898 passed / 1 skipped, read directly from diagnostics/ci-874f5faf5a4f.md. Green on the first push.
- 6ebf265d60e7 (battery) = FAILURE 5 failed / 1903 passed — Classification B test-expectation bug only: the battery expected a minted empty-bound proof, while the production code is strictly stronger (ExecutionAuthorizationProof.derive refuses to mint any mission-bound proof without a plan fingerprint: ExecutionProofError PROOF_INCOMPLETE, so no proof exists at all).
- 607e24d99574 (battery alignment, no production change) = SUCCESS 1908 passed / 1 skipped, read directly (1898 + 10).

## Second-pass attacker review

- The identity is computed from verified content, never from the stored metadata string.
- An unreadable or tampered binding mints NO proof at all (PROOF_INCOMPLETE before any executor; handler_calls == 0 by construction).
- No-binding missions and the owner-direct class are untouched; S78 registered containment is now inherited by the derivation side as well (both the validation and derivation layers reject forged bindings).
- No new module-level imports; canonical-layer drift guards unaffected.

## Invariants

S57..S67 + S69 + S72..S78 PROVEN (unchanged) + S79 PROVEN: the derivation-side canonical plan identity is computed from verified plan content; unreadable or tampered bindings mint no proof; legacy mixing is forbidden while a binding exists.

NEXT_SESSION_FIRST_ACTION: verify marker ci-<head-sha12> (docs-only over 607e24d99574, green 1908/1), then continue in-scope B3-C5 hardening (remaining B3-H2/H3/H4 residue) per the daily directive. No B3-C6/Phase A/R2; no direct main; no reset/rebase/squash/force-push; no passwords in any report.
