# B3-C5 Session 80 checkpoint: the proof-layer plan gate is verified, not trusted

Scope: Mission 2, in-scope B3-C5 hardening, B3-H2 residue. Branch security/b3-four-layer-intent. Started from verified head 8701c8e14f37 (ci diagnostics over docs b3a4a8473ad1; marker ci-b3a4a8473ad1.md = SUCCESS, read directly). Mission 1 remains closed (Owner-local bootstrap only).

## Finding

Sessions 73 and 79 made the VALIDATION side (canonical boundary) and the DERIVATION side (verified_mission_plan_identity) of the canonical plan binding verified-not-trusted. The PROOF LAYER's own TOCTOU gate was still trusted: ExecutionAuthorizationProof.validate_against_mission compared the proof's plan binding against the STORED progress["execution_plan"]["plan_fingerprint"] string verbatim (canonical_mission_plan_identity) with its silent legacy fallback while a canonical binding existed. A caller that trusts the stored string could pass a fingerprint-only forged binding through the proof gate itself; only the boundary's post-gate reconstruction stood behind it. The exported helper canonical_plan_identity (execution_plan_runtime) carried the same verbatim-read pattern.

## Closure (production: security/execution_proof.py + security/execution_boundary.py + security/execution_plan_runtime.py; pure narrowing)

- validate_against_mission takes a new keyword-only plan_identity: the canonical-verified plan identity recomputed by the caller. When it is omitted the gate fails closed with PLAN_MISMATCH ("mission plan identity was not verified by the canonical boundary"); when supplied, the proof binding must equal it.
- MissionExecutionBoundary.validate recomputes the verified identity (local import, no module-level canonical-layer imports) and passes it down. The Session 73 post-gate reconstruction guard is kept as defense in depth.
- canonical_plan_identity now delegates to verified_mission_plan_identity: the verbatim stored-string read with its silent legacy fallback is forbidden everywhere. canonical_mission_plan_identity remains defined in the proof layer for test compatibility but has no production caller.
- Honest missions are unchanged: the verified identity of a self-consistent binding equals the stored fingerprint.

## Battery

tests/test_proof_layer_plan_identity_verified_not_trusted.py (11 tests + drift guards): honest bound mission validates with the verified identity (no over-tightening); legacy mission without a binding still validates; an unverified caller fails closed PLAN_MISMATCH even on an honest mission; a fingerprint-only forged stub never passes by matching the stored string (proof layer and boundary both reject); tampered content and unreadable bindings (empty dict, string, int, None, list) yield the never-matching identity ""; the empty identity is never an acceptance; rejection precedence preserved (PROOF_BINDING_MISMATCH before the plan gate; OWNER_DIRECT class gate first); canonical_plan_identity delegation proven; drift guards on the fail-closed contract, the boundary wiring and the delegation.

## CI (honest log)

- 8007586b158a (production) = FAILURE 29 failed / 1879 passed: direct validate_against_mission test callers hit the new fail-closed gate before their intended classifications (expected contract migration).
- a3f37996aad8 (test migration) + be1e5d6dd81b (battery) = FAILURE 10 failed / 1912 passed: seven reason-text expectations asserted the boundary reconstruction reasons that the strictly earlier proof-layer rejection now precedes; two direct callers were missed by the migration scan; one battery drift-guard count was wrong.
- f5436308d75d (alignment) = FAILURE 2 failed / 1921 passed: one over-reached reason replacement (the entry-gate test's rejection legitimately still comes from the untouched plan-layer entry gate) and one tool-name detail assertion.
- 86349f1a289a (final alignment) = FAILURE 1 failed / 1921 passed: missing pytest import (test bug).
- f20b9787a663 (test bug fix, no production change) = **SUCCESS 1922 passed / 2 skipped, read directly from diagnostics/ci-f20b9787a663.md**. compileall clean.

## Second-pass attacker review

- No production caller of validate_against_mission exists outside the canonical boundary (verified by source scan: registry comment only); every future direct caller fails closed instead of trusting the stored string.
- The new rejection sits exactly at the established plan-binding position of the precedence chain (after expiry/window/request, before run/scope/lifecycle/snapshot); all earlier classifications are preserved and proven.
- Registered containment (S78) still precedes the fingerprint comparison inside reconstruct_execution_plan; the tool-name detail is proven at the plan layer by a direct reconstruction rejection in the battery.
- Legacy missions without a binding, the owner-direct class, the slice path and the model loop are untouched; no fallback, no compatibility mode, no identity minting from unreadable bindings.
- handler_calls == 0 by construction on every new rejection path (identity comparison happens before any executor).

## Invariants

S57..S67 + S69 + S72..S79 PROVEN (unchanged) + S80 PROVEN: the proof layer's own plan gate compares the proof binding against a canonical-verified plan identity recomputed from the bound plan's verified content; an unverified caller, a fingerprint-only forged binding, and an unreadable or tampered binding are all rejected PLAN_MISMATCH before any executor, at every layer.

NEXT_SESSION_FIRST_ACTION: verify marker ci-<head-sha12> (docs-only over f20b9787a663, green 1922/2), then continue in-scope B3-C5 hardening (remaining B3-H3/H4 residue) per the daily directive. No B3-C6/Phase A/R2; no direct main; no reset/rebase/squash/force-push; no passwords in any report.
