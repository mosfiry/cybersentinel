# B3-C5 Session 89 — Durable owner-decision evidence fingerprint ledger (fail closed)

- Branch: security/b3-four-layer-intent
- Production commit: 23fec203f920 (agent/mission_runtime.py, core/db.py)
- Battery commit: 2ac382363761 (tests/test_owner_decision_fingerprint_durable_ledger_fail_closed.py, 8 tests)
- CI: 23fec203f920 = SUCCESS 2052 passed / 2 skipped; 2ac382363761 = SUCCESS 2060 passed / 2 skipped (both read directly from markers, green from the first batch)

## What was closed

Session 88 proved the owner decision surface typed-only fail-closed with
anti-replay per runtime instance and per mission provenance. The documented
honest remnant: after a restart a fresh MissionRuntime has an empty
in-memory consumed set, so the same typed owner evidence could unblock a
second mission. Session 89 closes exactly that window, opt-in, mirroring
the Session 72 durable proof ledger:

- core/db SCHEMA: consumed_owner_decision_fingerprints (fingerprint TEXT PRIMARY KEY, consumed_at).
- agent/mission_runtime.py: _DURABLE_OWNER_DECISION_ENV = "CYBERSENTINEL_DECISION_SECRET" (the same
  cross-process secret as Session 72), _durable_owner_decision_active(), and
  _durable_consume_owner_decision_fingerprint() (UNIQUE INSERT; IntegrityError alone classifies as
  replay; any other ledger failure raises "owner decision durable ledger unavailable" BEFORE any
  mission mutation).
- provide_owner_decision order: status check -> deny -> typed validation ->
  in-memory replay check -> per-mission provenance replay check -> durable
  consumption (opt-in) -> mutation/transition. Deny and non-waiting states
  never consume a fingerprint.
- Under the default per-process random secret the S88 process-local
  semantics are preserved with no durable rows (the random secret makes old
  fingerprints structurally unreconstructable).

## Battery

1. inactive default keeps runtime-local semantics (no durable rows) and same-instance replay still rejected
2. durable active: first decision records exactly the evidence fingerprint
3. replay after a simulated restart (fresh runtime, same store) rejected before any mutation; mission stays OWNER_INPUT_REQUIRED
4. fresh evidence after a replay rejection is accepted (no over-tightening); both fingerprints durable
5. ledger failure (RuntimeError) fails closed: no authorization_context, no provenance, no execution
6. invalid evidence never reaches the durable ledger
7. deny never consumes a fingerprint
8. drift guard: source names, INSERT string, ordering inside provide_owner_decision, table in core/db

INVARIANTS: S57..S67 + S69 + S72..S88 + S89 PROVEN.
NEXT_SESSION_FIRST_ACTION: verify marker ci-<head-sha12> (docs-only above 2ac382363761 green 2060/2), then continue in-scope B3-C5 hardening (B3-H2/H3/H4 remnants). No B3-C6/Phase A/R2; never main directly; no reset/rebase/squash/force-push; no passwords in any report.
