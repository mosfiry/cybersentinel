# B3-C5 Session 78 — Registered Containment of the Bound Canonical Plan (PROVEN)

- Date: 2026-12-19
- Branch: security/b3-four-layer-intent
- Base: b6d2aefe4cd1 (marker ci-99a0fefa6793.md = SUCCESS 1890 passed / 1 skipped, read directly)
- Unit: B3-C5 remaining directive item — B3-H3/H4 residue: the bound canonical plan is reconstructed and fingerprint-verified, but its actions were never checked against the registered tool inventory.

## Discovery

Session 73/74 wired reconstruct_execution_plan into the canonical boundary gate and Session 75/76 constrained the budget and the bridge allowlist to registered tools. What remained: reconstruction verified the stored plan's fingerprints and mission binding but NEVER checked that its actions name registered tools. A compatibility-era snapshot allowlisting an unregistered legacy name (for example the legacy "write" fixture tool) would let a forged or tampered stored plan naming that tool pass the canonical boundary gate and the entry gate, deferring the rejection to the registry instead of rejecting it deterministically at the plan layer, as the B3-H3 contract requires ("actions outside the canonical plan are rejected deterministically").

No legitimate binding can contain an unregistered tool: the OwnerAuthorizedToolBudget constructor fails closed on unknown tools, so every plan ever derived (model path, bridge creation path, legacy slice path) contains registered tools only. Presence of an unregistered action therefore proves a forged or tampered binding.

## Closure (production: security/execution_plan_runtime.py only; pure narrowing)

reconstruct_execution_plan now rejects any stored plan action whose tool_name is not in KNOWN_TOOLS (local import inside the action loop; no new module-level imports, so the canonical-layer drift guards are untouched) with ExecutionPlanRuntimeError "stored execution plan action is outside the registered tool inventory: <tool>", BEFORE the mission_fingerprint and plan_fingerprint comparisons. Every reconstruction caller inherits the rejection deterministically: the canonical boundary gate (MissionExecutionBoundary.validate, PLAN_MISMATCH "bound execution plan is invalid: ...") and the entry gate (validate_stored_execution_plan). validate_stored_execution_plan's docstring documents the inherited containment.

## Battery

tests/test_stored_plan_registered_containment_fail_closed.py (8 tests + a source drift guard):

- Happy path: an honestly derived, bound plan still validates at the boundary AND the entry gate (no over-tightening).
- Unregistered stored action: boundary rejection PLAN_MISMATCH with the inventory reason and the tool name.
- Classification precedence: the inventory check fires before the stored fingerprint comparisons (mission_fingerprint stripped alongside the tool tamper; inventory reason still wins).
- Entry gate: validate_stored_execution_plan rejects with the inventory reason.
- Snapshot allowlist variant: mutating the live snapshot to allowlist the unregistered name is itself classified SNAPSHOT_INVALID by the proof gate BEFORE reconstruction (stronger fail-closed outcome; Classification B documented inside the test after CI a9da959366d8 = 1 failed/1897 — the original expectation of PLAN_MISMATCH was a test bug, no production change).
- Expiry precedence preserved: an expired proof is classified PROOF_EXPIRED first.
- Legacy missions without a bound plan are unaffected (legacy slice compatibility).
- Drift guard: KNOWN_TOOLS + "registered tool inventory" stay inside reconstruct_execution_plan; the boundary still routes through reconstruction.

No handler seam is involved: reconstruction happens before any executor, so handler_calls == 0 by construction on every rejection path.

## CI (honest log)

- 3f632f362e7b (production) = SUCCESS 1890 passed / 1 skipped, compileall clean, read directly from diagnostics/ci-3f632f362e7b.md. Green on the first push.
- a9da959366d8 (battery) = FAILURE 1 failed / 1897 passed — Classification B test bug (SNAPSHOT_INVALID vs PLAN_MISMATCH expectation), fixed in 1110bff86d1e.
- 1110bff86d1e (battery fix) = SUCCESS 1898 passed / 1 skipped, read directly from diagnostics/ci-1110bff86d1e.md.

## Second-pass attacker review

- The inventory check precedes the fingerprint comparisons (proven by the stripped-mission-binding test); expiry precedence preserved.
- Happy path proves no over-tightening; owner-direct class never reconstructs stored plans and is untouched.
- No reconstruction caller bypasses the check; no new module-level imports, so the canonical-layer drift guards are unaffected.
- Residual honest note: the registry remains defense-in-depth; the snapshot layer independently fails closed on unregistered names (SNAPSHOT_INVALID), which strengthens the containment rather than weakening it.

## Invariants

S57..S67 + S69 + S72..S77 PROVEN (unchanged) + S78 PROVEN: registered containment of the bound canonical plan at reconstruction — a stored plan action outside the registered tool inventory is rejected deterministically before the fingerprint comparison at every reconstruction caller, with handler_calls == 0 by construction.

NEXT_SESSION_FIRST_ACTION: verify marker ci-<head-sha12> (docs-only over 1110bff86d1e, green 1898/1), then continue in-scope B3-C5 hardening (remaining B3-H2/H3/H4 residue) per the daily directive. No B3-C6/Phase A/R2; no direct main; no reset/rebase/squash/force-push; no passwords in any report.
