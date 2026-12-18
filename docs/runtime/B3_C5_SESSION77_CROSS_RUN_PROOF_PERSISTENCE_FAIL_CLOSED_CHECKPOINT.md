# B3-C5 Session 77 — Cross-Run Authorization Proof: Persistence Leg Fail-Closed (PROVEN)

- Date: 2026-12-18
- Branch: security/b3-four-layer-intent
- Base: 61403dc260fe (diagnostics-only over docs f170e837da91; code verdict d002fccaca99 = SUCCESS 1883 passed / 1 skipped, marker read directly)
- Unit: B3-C5 remaining directive item — convert the cross-run authorization proof invariant from NOT PROVEN to PROVEN on its last unproven leg: persistence.

## Discovery

The run identity binding was already proven across derivation (S59 derive refuses empty run ids), the binding hash + HMAC signature, serialization fields, verify() (completeness + RUN_MISMATCH), validate_against_mission (TOCTOU against the live persisted progress run) and the registry boundary (run_id=execution_run_id), with in-memory adversarial batteries (S57/S59, test_b3_c5_run_binding.py, test_derive_run_binding_fail_closed.py).

What was NOT PROVEN: the durable layer. Production never persists proof objects (from_dict has zero production callers, Session 70 threat model), and no adversarial battery exercised the persistence boundary itself:

1. A proof serialized with to_dict and deserialized with from_dict after a MissionStore round-trip.
2. A persisted proof against the same mission reloaded under a rotated live run identity.
3. A persisted proof dict whose run key was stripped (with and without re-signing inside the process threat model).
4. A process restart under the default per-process decision secret (the documented Case 15/Session 70 deployment).
5. Direct tampering with the persisted mission payload to rewrite the persisted live run identity.
6. Lifecycle drift after persistence while the run identity stayed equal.

## Closure (test-only; production code untouched)

Battery: tests/test_cross_run_proof_persistence_fail_closed.py (7 tests + a count-based source drift guard).

- Round-trip: the persisted proof keeps its run identity in the signed payload, binding hash and HMAC; it validates at the equal run (no over-tightening) and is RUN_MISMATCH at the rotated run.
- Reloaded-run rejection: the persisted run-a proof fails validate_against_mission AND the registry boundary with RUN_MISMATCH against the reloaded run-b mission; handler_calls == 0.
- Stripped run key: from_dict of a dict without run_id is PROOF_INVALID (hash mismatch); a re-signed run-less proof is PROOF_INCOMPLETE at verify and at the TOCTOU gate.
- Restart: under a fresh per-process decision secret, the deserialized proof is PROOF_INVALID at verify and at the registry before any run comparison or handler access — the default deployment structurally invalidates every persisted proof across a restart.
- Store tamper: a direct SQLite rewrite of the persisted progress model_run_id is rejected by MissionStore.load with mission_integrity_hash_mismatch; the persisted run binding cannot be silently rewritten.
- Lifecycle drift: a persisted proof whose mission gained a transition at the same run identity is LIFECYCLE_MISMATCH.
- Drift guard: _binding_payload and to_dict carry run_id (exactly 2 occurrences), derive writes run_id=proof_run, the TOCTOU gate reads the persisted progress keys model_run_id/execution_run_id and rejects RUN_MISMATCH/PROOF_INCOMPLETE, the registry passes run_id=execution_run_id, and the mission store enforces mission_integrity_hash_mismatch.

## CI (honest log)

- f8f4f7743a09 (battery) = SUCCESS 1890 passed / 1 skipped, compileall clean, read directly from diagnostics/ci-f8f4f7743a09.md. Green on the first push; no intermediate RED.

## Second-pass attacker review

- The registry compares the run identity only against the caller-supplied execution_run_id; the live-run authority remains validate_against_mission against the persisted mission progress (established S59 layering). Both gates are covered by the battery.
- The happy-path round-trip proves the persistence leg is not over-tightened: a legitimately persisted proof still executes at its own run.
- No production file was touched, so every existing canonical-layer drift guard is unaffected.

## Invariants

S57..S67 + S69 + S72..S76 PROVEN (unchanged) + S77 PROVEN: cross-run authorization proof binding holds across the persistence boundary (MissionStore round-trip, run rotation, stripped keys, process restart, payload tamper, lifecycle drift), with handler_calls == 0 on every rejection.

NEXT_SESSION_FIRST_ACTION: verify marker ci-<head-sha12> (docs-only over f8f4f7743a09, green 1890/1), then continue in-scope B3-C5 hardening (remaining B3-H2/H3/H4 residue) per the daily directive. No B3-C6/Phase A/R2; no direct main; no reset/rebase/squash/force-push; no passwords in any report.
