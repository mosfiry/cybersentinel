# B3-C5 SESSION 63 CHECKPOINT - Bounded Proof Validity Window (Fail-Closed)

Date: 2026-12-08. Branch: security/b3-four-layer-intent. Mission 2 (B3-C5), in-scope hardening.

## Session start (verified)

- HEAD b289e5a4036b; marker diagnostics/ci-ef36f4aa21a3.md = SUCCESS (read directly).
- ef36f4aa21a3 is docs-only over e8b208fde093 (GREEN 1751/1); commits above the green tree verified diagnostics/docs-only via commit-per-path stats.
- No owner decision => in-scope hardening per the checkpoint's NEXT_SESSION_FIRST_ACTION.

## Finding (Session 63)

The proof validity window was unbounded:

- derive(..., ttl_seconds) accepted any int (max(1, ...) clamps only the floor); a direct caller could mint a proof valid for years.
- A crafted proof resigned with the in-process secret (established structural threat model) could carry a well-formed window of arbitrary width.
- verify() and validate_against_mission() checked expiry at the current moment only, never the window width: a captured proof bought an extended replay horizon while still "valid".

## Closure (dcb49768a81e, feat)

- MAX_PROOF_VALIDITY_SECONDS = 3600 in security/execution_proof.py.
- derive() clamps the minted window for both execution classes: min(int(ttl_seconds), MAX).
- verify() and validate_against_mission() reject any proof whose window exceeds the cap: classified PROOF_INVALID "execution proof validity window exceeds the maximum".
- The check sits after the expiry check (expiry precedence preserved) inside the guarded timestamp path; both Session 61 is_expired try-anchors preserved (count == 2).
- Tightening only; no fallback; no authority expansion.

## Battery (a8169cfd603a, test)

tests/test_proof_window_cap_fail_closed.py - 11 tests + source drift guard:

- derive clamp for MISSION_BOUND and OWNER_DIRECT (ttl_seconds=10**9 => window <= MAX).
- Default window <= PROOF_TTL_SECONDS + 1.
- Year-long and just-over-cap windows rejected at verify() and validate_against_mission().
- Crafted OWNER_DIRECT with a year-long window classified before the completeness check.
- Expiry precedence preserved for an expired over-wide window (PROOF_EXPIRED).
- Valid default window still passes both gates.
- Drift guard: cap enforced twice, clamp present twice, Session 61 anchors count == 2.

Every rejection is derivation/validation-side; no handler is ever reached.

## CI

- feat dcb49768a81e: GREEN (ci-dcb49768a81e.md = SUCCESS, 1751 passed / 1 skipped, read directly).
- battery a8169cfd603a: RED, exactly 1 failed / 1761 passed - test-side defect (derive() requires the mission_id kwarg even for OWNER_DIRECT). Fixed test-only at 4587693e766d (Classification B, no production change).
- CORRECTION: the Actions API showed run 1119 for 4587693e766d as in_progress for >20 minutes, initially logged as a runner hang; the run completed GREEN - diagnostics/ci-4587693e766d.md = SUCCESS, 1762 passed / 1 skipped (1751 baseline + 11 new), read directly at the branch head. The API status was stale, not a hang; the fix tree carries its own direct binding verdict.

## Second-pass attacker review

- Strict > comparison: the clamped exactly-MAX window remains executable.
- Inverted windows are negative and already fail is_expired.
- Malformed timestamps keep the Session 61 classified path.
- Precedence: expiry > window-cap > tool/mission/request/run binding.
- MISSION_BOUND snapshot-expiry clamp untouched; Session 62 OWNER_DIRECT registry scope gate untouched.

## Invariants

run (S57/S59) + request (S58) + plan (S60) + proof window/structure (S61) + owner-direct scope (S62) + bounded proof window (S63) binding all PROVEN. Case 15 and the PLANNED families still await an owner decision.

## NEXT_SESSION_FIRST_ACTION

Verify marker ci-<head-sha12> at the branch head (docs-only above 4587693e766d; binding verdict for the fix tree), then continue in-scope B3-C5 hardening or the next owner-approved family. No B3-C6 / Phase A / R2; no direct main; no reset/rebase/squash/force-push; no passwords in any report.
