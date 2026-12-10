# SESSION 64 — TOOL-CALL IDENTITY BINDING FAIL-CLOSED (B3-C5 second-pass attacker review)

- Date: 2026-12-09. Branch: `security/b3-four-layer-intent`. Started from head `41bf5a396a3a` (diagnostics-only above docs `87ca13dfc9c4`; binding verdict for live code = `ci-4587693e766d.md` = SUCCESS 1762 passed / 1 skipped, read directly; `ci-87ca13dfc9c4.md` = SUCCESS re-read directly this session). No owner decision ⇒ in-scope hardening.

## Discovery

Third-pass attacker review of the proof layer found the LAST vacuous mandatory binding field of the Sessions 58/59 family: `tool_call_id`.

- `ExecutionAuthorizationProof.derive` minted a MISSION_BOUND proof with `tool_call_id=""` for any direct caller (default kwarg, no guard).
- `verify()` only compared `tool_call_id` when the caller supplied one, and `tools/registry.execute` NEVER supplies it (`tool_call_id` occurs 0 times in `tools/registry.py`), so the tool-call binding was carried in the signed payload but enforced nowhere: a captured or in-process-resigned proof (established structural threat model S58/59/60/61) could execute without ever matching its tool call, and an empty-tool-call proof was structurally valid at every gate.

## Production closure

`security/execution_proof.py`, tightening only, no signature change, OWNER_DIRECT structurally untouched:

1. `derive()` (MISSION_BOUND branch, after the request and run guards, keeping the established rejection taxonomy precedence: snapshot classification > mission/status/plan > request > run > tool-call): `PROOF_INCOMPLETE` "mission-bound proof derivation requires a non-empty tool-call identity" for an empty/whitespace tool_call_id.
2. `verify()` (before the tool_call_id comparison, after the Session 59 run completeness guard, so an empty-tool-call MISSION_BOUND proof is rejected even when the caller passes `tool_call_id=None` — which the registry boundary always does): `PROOF_INCOMPLETE` "mission-bound proof is missing its tool-call identity".

No other gate, comparison, or precedence was touched. `validate_against_mission` has no tool-call context by design (the identity lives at the call layer, enforced by `verify()`).

## Battery

`tests/test_tool_call_binding_fail_closed.py` (12 tests + drift guard), every rejection derivation/validation-side with no handler reached: empty/whitespace derive rejection, live binding accepted, snapshot-classification precedence (TOOL_NOT_ALLOWED fires before the new guard), OWNER_DIRECT derive without tool_call_id still mints, verify accepts matching caller tool_call_id and `None`, resigned empty-tool-call proof rejected at verify even with `tool_call_id=None` (in-process resign via the S58/59/60 `_resign` pattern), tool-call mismatch → `PROOF_BINDING_MISMATCH`, expiry precedence over the new completeness guard, `validate_against_mission` untouched for a live proof, boundary end-to-end green, and a source drift guard (each Session 64 anchor exactly once; Session 58/59 anchors intact — the run-completeness anchor legitimately appears twice: derive/verify guard + validate gate).

## Commits

- `d67d2f890182` feat(security): tool-call identity binding fail-closed at derive + verify (Session 64) — production closure.
- `cf88c4e9ba93` test(security): battery + drift guard. `16332461b1e8` test-side pre-CI fix (typed owner-policy decision fixture).
- CI on the feat tree: RED with exactly 3 test-side fixture migrations (`tests/test_governed_execution.py`, `tests/test_r1_intent_characterization.py`, `tests/test_v45_adversarial.py` derive MISSION_BOUND proofs without a tool_call_id) — Classification B.
- `3a8679d4f609` Classification B: the three fixtures now carry a live tool_call_id; no production change.
- CI on the battery tree: RED with exactly 4 test-side defects (OWNER_DIRECT derive requires the mission_id kwarg — same lesson as Session 63; two fixtures needed a live run id; 1 drift-guard anchor-count error asserting 1 where the run-completeness anchor legitimately appears twice).
- `936c2c073d2b` + `affceee974cd` Classification B: battery fixes and corrected anchor count; no production change.

## CI

**Final binding verdict: `diagnostics/ci-affceee974cd.md` = SUCCESS, 1774 passed / 1 skipped (1762 baseline + 12 new), read directly at the branch head.** Intermediate REDs were all test-side (Classification B); the production closure never failed a single test.

## Second-pass attacker review of the closure

- Registry boundary still passes `tool_call_id=None`; the new verify completeness guard now rejects empty-tool-call MISSION_BOUND proofs there (previously accepted).
- Precedence chain unchanged: expiry > window cap (S63) > binding completeness; the new guard sits after the run completeness guard and before the comparison.
- No fallback, no compatibility mode; OWNER_DIRECT branch untouched (verified by battery).
- Rejected alternative: making the registry accept a tool_call_id kwarg (surface change, call-site churn) — the deep-layer closure reaches the same fail-closed state with zero signature changes.

## Invariants

Run (S57/S59) + request (S58) + plan (S60) + proof window/structure (S61) + owner-direct scope (S62) + bounded proof window (S63) + tool-call identity (S64) binding all PROVEN. Case 15 (single-use proof nonce) and the PLANNED families still await an owner decision.

NEXT_SESSION_FIRST_ACTION: verify marker `ci-<head-sha12>` at the branch head (docs-only above the green fix tree `affceee974cd`), then continue in-scope B3-C5 hardening or the next owner-approved family. No B3-C6 / Phase A / R2; no direct main; no reset/rebase/squash/force-push; no passwords in any report.
