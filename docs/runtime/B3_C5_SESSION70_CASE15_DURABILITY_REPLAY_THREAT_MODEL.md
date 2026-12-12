# B3-C5 Session 70 Report: Case 15 Durability and Replay Threat-Model Review (NO production change; Owner decision required)

- REPO: mosfiry/cybersentinel | BRANCH: security/b3-four-layer-intent | SCOPE: durability/replay threat-model review of the Session 69 single-use execution proofs
- START POINT: branch head verified before work: af65cccea98a (diagnostics-only above docs e9041521c84d; ci-e9041521c84d.md = SUCCESS read directly). The previous checkpoint was NOT assumed to be HEAD.
- NO PRODUCTION CODE WAS MODIFIED IN THIS SESSION. Tests + this report only, per the Owner constraint.

## 1. Lifecycle across restart (source evidence)

- Proof survival: ExecutionAuthorizationProof is NEVER persisted. Mission.to_dict/_unsigned_dict (agent/mission.py L172-178) carries no proof object ("execution_proof" appears nowhere in agent/mission.py); MissionStore (agent/mission.py L201-232) stores mission payloads only; ExecutionAuthorizationProof.from_dict has ZERO production callers (structural test walks agent/core/tools/security/cyber/api). Resumed missions re-derive fresh proofs per execution. => There is NO production path that restores and resubmits an old proof.
- Secret lifetime (the decisive fact): security/authorization_context.py L20: _DECISION_SECRET = os.environ.get("CYBERSENTINEL_DECISION_SECRET", "").encode() or os.urandom(32).
  - Default (env unset): every process mints a random secret. Proofs from another process (or from before a restart) FAIL signature verification (PROOF_INVALID, security/execution_proof.py L414-418). Cross-process replay and post-restart replay are structurally impossible -- proven by test_cross_process_replay_impossible_with_per_process_random_secret.
  - Pinned secret (env set): the secret is stable across restarts and shared across processes using the same environment. Proof signatures verify in any such process; the ONLY replay defense is then the consumption ledger -- which is process memory. Replay after restart / across workers becomes a REAL window bounded only by the proof validity window (PROOF_TTL_SECONDS = 300 default; MAX_PROOF_VALIDITY_SECONDS = 3600). Proven by test_process_restart_clears_the_ledger_replay_window_exists.
- Neither .env.example, .env.agent.example, README.md, bridge.py, nor scripts/* reference CYBERSENTINEL_DECISION_SECRET (grep zero hits): pinning is possible but not documented/defaulted in the repository.
- Multi-process/workers: agent/mission_worker.py implements a durable SQLite MissionQueue with leases (claim_next(worker_id), lease_owner, lease_expires_at, heartbeat, recover_expired) and MissionWorker whose docstring says "a supervisor may call run_once repeatedly"; LeaseLostError handling explicitly anticipates "another worker reclaimed the lease" while a handler may still run. Multi-worker over a shared workspace/DB is a DESIGNED deployment shape (worker_id is a constructor parameter). In that shape with a pinned secret, each process holds its own _CONSUMED_PROOF_NONCES => cross-worker consumption is not shared => the same proof could execute once per worker process.

## 2. Consumption ledger review (source + test evidence)

- Growth: _CONSUMED_PROOF_NONCES grows linearly, 32 hex chars per execution (proven: test_ledger_grows_linearly_and_pruning_premise_is_pinned). Unbounded by design; no prune/clear/discard API exists in production (asserted in source). Practical footprint is small for local single-user operation, but growth is honest and unbounded.
- Safe pruning premise PROVEN: expiry classifies before consumption at the registry, so a nonce whose proof is expired can be dropped without reopening replay (test_pruning_expired_nonces_is_security_neutral: an expired proof is rejected PROOF_EXPIRED even with its nonce absent). A bounded ledger (drop entries older than MAX_PROOF_VALIDITY_SECONDS) is therefore provably safe.
- Crash/restart: ledger lost with the process. With the default random secret this is harmless (old proofs also fail signature). With a pinned secret it reopens the TTL-bounded replay window.
- Cross-process concurrency: the lock is threading.Lock -- intra-process only. Two processes never contend on it (and with default secrets never need to; with a pinned secret they must, which the current design does not provide).

## 3. Architectural decision options (comparison; decision is the Owner's)

A. Process-local ledger (CURRENT, Session 69):
   - Security: replay within a process lifetime: closed (atomic, raced and proven). Cross-process replay: structurally impossible with default random secrets (signature mismatch). Post-restart replay: impossible with default secrets; TTL-bounded window (<= 3600s) with a pinned secret.
   - Replay risk: residual ONLY in pinned-secret deployments (restart or sibling worker within TTL).
   - Performance: zero I/O; lock contention negligible (microseconds per execution).
   - Recovery/Resume: unaffected; proofs are never persisted; resumed missions derive fresh proofs.
   - Offline: fully offline; no external dependencies.
   - Test/maintenance: already tested (S69 + S70 batteries); zero maintenance.
B. Durable local atomic ledger (e.g., SQLite table with UNIQUE nonce, INSERT-based consume, same DB layer MissionStore already uses):
   - Security: closes the pinned-secret restart window (consumption survives restart); still single-machine.
   - Replay risk: near-zero for single-process and single-machine multi-worker IF all workers share the DB; bounded by DB corruption/forgery only.
   - Performance: one transactional write per execution (SQLite local: sub-millisecond typical; the registry already does heavier work per execution).
   - Recovery/Resume: improves auditability (durable consumption records); needs a retention policy (safe pruning of entries older than MAX_PROOF_VALIDITY_SECONDS is provably safe -- proven premise).
   - Offline: fully offline (local file).
   - Test/maintenance: new durability tests (real temp-file DB, restart simulation across connections, cross-connection atomicity); moderate. Touches storage layer -- explicitly out of scope this session.
C. Shared atomic ledger for multiple processes (shared SQLite in WAL mode with UNIQUE nonce, or an equivalent coordination service):
   - Security: closes cross-worker replay in pinned-secret multi-worker deployments (the only shape that needs it).
   - Replay risk: lowest of the three for that shape; adds an availability dependency (DB must be reachable for every execution; fail-closed behavior on DB unavailability must be specified).
   - Performance: per-execution transactional write with cross-process locking; writer contention scales with workers; still fine at local scale.
   - Recovery/Resume: same as B plus lease/worker interplay already handled by MissionQueue semantics.
   - Offline: works offline on one machine; multi-machine would require a network coordinator (NOT recommended; exceeds the local-only architecture).
   - Test/maintenance: highest (multi-process tests, fail-closed-on-DB-error policy, retention); touches storage layer.

## 4. Recommendation (engineering judgment; Owner decides)

- For the CURRENT supported default (single local bridge process, random per-process secret): Option A is SUFFICIENT and is already proven; replay within the process is closed, and every other vector is structurally impossible.
- If CYBERSENTINEL_DECISION_SECRET is ever pinned (required for any multi-worker deployment that shares proof verification across processes): Option B becomes the minimum correct guarantee, and Option C becomes necessary only when more than one worker process executes tools concurrently against the same workspace. Before pinning the secret anywhere, B (or B+C) MUST be adopted first; otherwise do not pin the secret.
- Independently of the Owner's choice, two zero-risk production improvements are available for a future in-scope session: (1) a provably-safe bounded ledger (drop entries older than MAX_PROOF_VALIDITY_SECONDS -- safety premise already proven); (2) documentation of the pinned-secret replay window in .env.example if that variable is ever introduced.
- HONEST CLOSURE STATEMENT: replay is NOT fully closed beyond process lifetime in pinned-secret deployments. Within the default architecture it is closed; the process-local guarantee is exactly as strong as the process lifetime, and the Owner decides whether the deployment shape requires B or C.

## 5. Evidence

- Battery c8ff00452a07 tests/test_case15_durability_replay_boundary_fail_closed.py (8 tests, NO production change, green on first run): restart replay window exists (proven honestly by simulating the exact post-restart state: an empty ledger); replay horizon bounded by proof expiry; pruning expired nonces is security-neutral; cross-process replay impossible with per-process random secrets; concurrent consumption race admits exactly one; legitimate retry with fresh proof executes; linear unbounded ledger growth with no prune API; zero production paths restore stored proofs.
- Binding verdict: ci-c8ff00452a07.md = SUCCESS (read directly).
- NEXT_SESSION_FIRST_ACTION: verify marker ci-<head-sha12> (docs-only above c8ff00452a07 green), then AWAIT the Owner decision between A/B/C before any production change. No B3-C6/Phase A/R2; no main; no reset/rebase/squash/force-push; no secrets in any report.
