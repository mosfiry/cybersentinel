# B3-C5 SESSION 62 CHECKPOINT — Owner-Direct Proof Scope Binding Fail-Closed at the Registry

- Date: 2026-12-07
- Branch: `security/b3-four-layer-intent`
- Base head at session start: `f9631bbcc34e` (diagnostics-only above docs `a1a8177caafc` above green code `1a822a8c90c2`, marker `ci-1a822a8c90c2.md` = SUCCESS 1742 passed / 1 skipped, read directly)
- Session chain: `06d96f8bc1cb` (feat: registry OWNER_DIRECT scope-binding gate, CI GREEN 1742/1) -> `e8b208fde093` (battery, **CI GREEN 1751 passed / 1 skipped**, markers `ci-06d96f8bc1cb.md` and `ci-e8b208fde093.md` read directly; compileall clean; no RED intermediate)
- Mission 1 (owner password authentication migration): CLOSED (merged to main via PR #20 on 2026-11-19). Owner-side remaining item unchanged: local interactive bootstrap `python -m security.owner_password_bootstrap` (username `mosfiry`), never shared in chat.

## Security finding (in-process resigned-proof threat model, Session 58/59/60/61 family)

`ExecutionAuthorizationProof.derive` mints `scope_hash = _fingerprint(scope or {})` for every proof, but for the OWNER_DIRECT execution class the binding was verified nowhere:

1. `verify()` returns early after the decision/policy fingerprint checks and never receives a live scope context;
2. `validate_against_mission` is mission-bound-only;
3. `tools/registry.execute` contained zero occurrences of `scope_hash` before this session.

A resigned owner-direct proof bound to scope A could be replayed at the registry with a substituted scope context B, or executed with no scope context at all. `AuthorizationDecision.is_valid_for` binds tool + arguments + request but not the scope context, so the decision check could not catch the substitution.

## Production closure (`06d96f8bc1cb`)

`tools.registry.execute` fails closed on both sides for every OWNER_DIRECT execution (after the execution-class check and the OWNER_DIRECT decision-required check, before any decision validation or handler):

- `not hmac.compare_digest(proof.scope_hash, _fingerprint(scope_context or {}))` => `PermissionError("SCOPE_MISMATCH: execution proof scope binding does not match the live scope context")`.
- A proof minted with a scope context can never execute without it; a proof minted without one can never acquire a scope at execution.
- MISSION_BOUND untouched: its scope binding is enforced by `validate_against_mission` at the runtime gate (verified unchanged in the battery).

## Production-path audit (gate consistent with production by construction)

- `agent/task_runtime.py` (default executor + model-loop calls) and `core/engine.py` `_handle_once`: both derive with `scope_context=X` and execute with the same `scope_context=X`.
- `security/execution_boundary.OwnerDirectBoundary.execute`: derives and executes with the same scope context.
- `security/tool_adapter.py` OWNER_DIRECT path: executes with `scope_context=None`; its proofs are never minted with a scope (adapter never derives).

## Battery

`tests/test_owner_direct_scope_binding_fail_closed.py` (9 tests + source drift-guard): scope-A proof executes with scope A; scope-A replay with scope B rejected SCOPE_MISMATCH (handler_calls == 0); scope-minted proof executed without scope rejected; scope-less proof executed with a scope rejected; resigned proof with a stripped scope binding rejected; production no-scope path regression; decision-binding precedence preserved; mission-bound scope gate unchanged (SCOPE_MISMATCH on tampered live snapshot); drift guard asserting the gate text, the `scope_hash` comparison inside `execute`, and the SCOPE_MISMATCH classification.

## Second-pass attacker review

Gate sits after class resolution (MISSION_BOUND calls never reach it); explicit OWNER_DIRECT class with mission governance kwargs still hits the gate; `compare_digest` over canonical fingerprints; `_fingerprint(default=str)` symmetric on both sides; no rejection precedence changed.

## Invariants

- PROVEN: run (S57/S59) + request (S58) + plan (S60) + proof window/structure (S61) + owner-direct scope (S62) proof bindings.
- NOT PROVEN / open: Case 15 (single-use proof nonce) and the PLANNED capability families (vulnerability validation, dynamic malware analysis) await an explicit owner decision. B3-C6, Phase A, R2 out of scope.

## NEXT_SESSION_FIRST_ACTION

Verify marker `ci-<head-sha12>` at the branch head (docs-only above `e8b208fde093`; binding verdict = green at live tree `e8b208fde093`), then continue in-scope B3-C5 hardening or the next owner-approved family. No B3-C6 / Phase A / R2; no direct main; no reset/rebase/squash/force-push; no passwords in any report.
