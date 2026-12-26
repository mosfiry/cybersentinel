# B3-C5 Session 85 checkpoint — client scope identity verified, not trusted, before persistence

## CURRENT_PHASE
Mission 2 — B3-C5 continuous engineering (Mission 1 closed; owner-local bootstrap remains the only open item).

## CURRENT_UNIT
B3-H3/H4 (Finding D containment): the client scope_snapshot persistence surface in run_owner_mission.

## CURRENT_STEP
DONE — verified-before-persistence closure landed and CI green.

## LAST_COMPLETED_STEP
- Production: agent/agent_core.py _verify_scope_identity(scope_context, resolved_scope_snapshot) runs BEFORE self._plan (commits 8f7248d887e1 + compileall fix d582fee39fbc). Unverifiable execution-shaped identifiers (url/method/redirect_chain/program_id without a resolvable Owner snapshot) are rejected fail-closed with provider.calls == 0; with a resolved snapshot, program_id must match, target_id must be a snapshot member, and url/method/redirect_chain must resolve inside the snapshot (consume_rate=False). The mission-local target_id label stays accepted; provenance records scope_identity_verified; the registry scope resolver remains the deep-defense re-check.
- Battery: tests/test_owner_mission_scope_identity_verified_before_persistence.py (17 tests: 4 unverifiable-identifier rejections with provider.calls == 0, method-without-url, program mismatch, unknown target, out-of-scope url, prohibited method, out-of-scope redirect, oversized redirect chain, multi-target ambiguity, 4 no-over-narrowing acceptance paths with provenance, 2 wiring drift guards) — commit 0065d1eb06fb.
- Truthful migrations: the Session 83 task-creation and Session 81 chat identifier characterizations pinned the interim url-without-snapshot acceptance this session closes; both migrated to the mission-local target label only (test_task_creation_client_authority_inputs_fail_closed.py, test_api_chat_client_authority_inputs_fail_closed.py).

## LAST_VERIFIED_COMMIT
f1dbc1a91587 (docs head; marker diagnostics/ci-f1dbc1a91587.md = SUCCESS, read directly).

## TEST_STATUS
SUCCESS at f1dbc1a91587 (full suite green; the three earlier failures were the honest CI record: 8f7248d887e1 compileall defect, d582fee39fbc stale Session 81 characterization).

## CI_STATUS
Green (read directly from the marker at the docs head).

## OPEN_ISSUES
None blocking. Documented residual: the direct bridge creation path (bridge.py create_mission) persists the sanitized scope_context into mission.scope_snapshot and its snapshot factory without the equivalent identifier verification — next candidate unit.

## INVARIANTS_PROVEN
S57..S67 + S69 + S72..S85. S85: client scope identity is verified against the resolved Owner snapshot BEFORE any persistence on the owner-direct path; unverifiable execution-shaped identifiers are rejected fail-closed before provider/mission/proof.

## INVARIANTS_NOT_PROVEN
Bridge-path scope-identifier verification (next unit); B3-C6 / Phase A / R2 remain out of scope.

## FILES_CHANGED
agent/agent_core.py; tests/test_owner_mission_scope_identity_verified_before_persistence.py (new); tests/test_task_creation_client_authority_inputs_fail_closed.py; tests/test_api_chat_client_authority_inputs_fail_closed.py; CHECKPOINT.md; docs/runtime/B3_C5_SESSION85_SCOPE_IDENTITY_VERIFIED_BEFORE_PERSISTENCE_CHECKPOINT.md.

## NEXT_SESSION_FIRST_ACTION
Verify marker ci-<head-sha12> (docs-only above f1dbc1a91587 green), then continue in-scope B3-C5 hardening: the next candidate is the equivalent scope-identifier verification on the direct bridge creation path (bridge.py _handle_client_plan_mission / snapshot factory). No B3-C6/Phase A/R2; never main directly; no reset/rebase/squash/force-push; never include any password in any report.
