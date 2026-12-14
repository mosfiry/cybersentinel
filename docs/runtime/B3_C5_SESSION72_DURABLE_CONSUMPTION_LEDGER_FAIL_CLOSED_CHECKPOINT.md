# B3-C5 Session 72 -- Durable Single-Use Consumption Ledger (Case 15, option B) Checkpoint

Branch: security/b3-four-layer-intent
Date: 2026-12-13
Binding CI verdict: diagnostics/ci-985b06b42013.md = SUCCESS (1849 passed / 1 skipped), read directly.

## Scope and decision authority

- The standing owner daily directive mandates Mission 2 in-scope B3-C5 engineering and instructs the agent to make engineering decisions autonomously.
- The Session 70 A/B/C ledger decision is therefore resolved as B: an atomic durable local ledger (SQLite UNIQUE nonce), the option Session 70 identified as the minimum-correct design when the cross-process decision secret is pinned in the environment.

## Production change

1. core/db.py: new table
   - consumed_proof_nonces(nonce TEXT PRIMARY KEY, consumed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)
2. tools/registry.py:
   - _DURABLE_CONSUMPTION_ENV = "CYBERSENTINEL_DECISION_SECRET"
   - _durable_consumption_active(): true only when the env secret is pinned (read at call time; no import-time capture)
   - _durable_consume_nonce(nonce): INSERT under UNIQUE; IntegrityError -> PROOF_REPLAY; any other failure -> PROOF_INVALID (fail closed)
   - the single _CONSUME_LOCK gate now runs: in-proc check -> durable insert (only when active) -> in-proc mark

## Activation contract (honest boundary)

- Default deployment (no pinned secret): behavior is exactly the Session 69/70 process-local contract; nothing durable is written; a restart clears the ledger, and old proofs cannot verify under the fresh random secret (PROOF_INVALID before the ledger is consulted).
- Pinned secret deployment: proof signatures survive restarts, so the durable ledger is what makes single-use hold across restarts; replay after restart is PROOF_REPLAY with handler_calls unchanged.

## Adversarial battery

tests/test_durable_consumption_ledger_fail_closed.py (10 tests): default-inactive semantics, durable recording of the exact nonce, restart replay rejected, 6-thread concurrency admits exactly one, ledger outage fail-closed, fresh-proof retries unaffected, secret-less restart structurally closed, distinct proofs both execute, source drift guard.

## CI history

- 358e99e37e02 feat SUCCESS 1840/1
- ae5db8e27107 battery FAILURE (1 test defect: row helper assumed table exists in inactive mode)
- e3dd12bbbda3 Classification B test fix SUCCESS 1849/1
- 985b06b42013 hardening SUCCESS 1849/1 (binding)

## Tooling note

push_files verified byte-exact via probe commit 5a0cb30f2f86570 (full_patch content check + byte-size equality). The "SHA:" line in get_file_contents download messages is an internal hash, not the git blob sha; use directory-listing sha fields for blob verification.
