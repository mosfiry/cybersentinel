"""B3-C5 Session 72 (Case 15, option B): durable single-use consumption ledger.

The Session 70 threat model proved an honest durability boundary of the
Session 69 single-use ledger: it is process-local, so with a pinned
cross-process decision secret (the operator action that makes proof
signatures survive a restart) a captured proof could execute again after a
restart. The owner-directed option B closes exactly that window: when the
decision secret is pinned in the environment, the registry durably records
every consumption in the mission SQLite store under a UNIQUE nonce before the
handler is submitted, and ANY ledger failure fails closed. Under the default
per-process random secret the process-local ledger remains the honest default
(a durable ledger keyed by nonce alone would outlive the secret that scoped
it). These tests pin the contract: activation is opt-in, replay after a
simulated restart is rejected with handler_calls unchanged, ledger failure
never reaches a handler, legitimate retries with fresh proofs are never
collateral, and a secret-less restart cannot revive old proofs at all
(signature verification rejects them before the ledger is consulted).
"""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

import pytest

import core.db
import security.execution_proof
import tools.registry
from security.execution_proof import ExecutionAuthorizationProof, RejectionCode
from security.authorization_context import _DECISION_SECRET
from security.execution_boundary import OwnerDirectBoundary
from tools.registry import ToolSpec, execute as registry_execute


def _owner_decision(tmp_path, monkeypatch, *, tool="status", argument=None, request_id="req-live"):
    import security.owner_policy as owner_policy
    from security.authorization import authorize_tool
    from security.authorization_context import AuthorizationContext

    monkeypatch.setattr(owner_policy, "STATE_PATH", tmp_path / "owner-policy.json")
    evidence = owner_policy._issue_evidence("username_password", request_id, "proof")
    context = AuthorizationContext(request_id=request_id, owner_evidence=evidence, policy_snapshot=owner_policy.capture_policy_snapshot(request_id, evidence))
    return authorize_tool([tool, argument], context=context)


def _register_status(monkeypatch, calls, *, timeout=30, handler=None):
    def default_handler(argument):
        calls.append(argument)
        return {"ok": True, "seen": argument}

    monkeypatch.setitem(
        tools.registry.REGISTRY,
        "status",
        ToolSpec("status", "test probe", "read", True, None, handler or default_handler, timeout=timeout),
    )


def _isolated_db(monkeypatch, tmp_path):
    db_path = tmp_path / "durable-ledger.db"
    monkeypatch.setattr(core.db, "DB_PATH", db_path)
    return db_path


def _code(exc) -> str:
    code = getattr(exc, "code", None)
    if code:
        return str(code)
    return str(exc).split(":", 1)[0]


def _derive(decision, *, tool_call_id, request_id="req-live"):
    return OwnerDirectBoundary.derive(
        tool="status",
        argument=None,
        decision=decision.decision,
        request_id=request_id,
        tool_call_id=tool_call_id,
    )


def _run(proof, decision, *, tool_call_id=None):
    return registry_execute(
        "status",
        None,
        authorization_decision=decision.decision,
        request_id="req-live",
        execution_proof=proof,
        tool_call_id=tool_call_id,
    )


def _ledger_rows(db_path):
    con = sqlite3.connect(db_path)
    try:
        # The table only exists once the durable layer has run at least one
        # connect(); in inactive mode it may never be created.
        names = {str(r[0]) for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "consumed_proof_nonces" not in names:
            return []
        return [str(r[0]) for r in con.execute("SELECT nonce FROM consumed_proof_nonces")]
    finally:
        con.close()


def test_ledger_inactive_by_default_keeps_process_local_semantics(tmp_path, monkeypatch):
    monkeypatch.delenv("CYBERSENTINEL_DECISION_SECRET", raising=False)
    db_path = _isolated_db(monkeypatch, tmp_path)
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    assert _run(proof, decision, tool_call_id="req-live:call-A") == {"ok": True, "seen": None}
    # Default deployment: nothing durable is recorded (the process-local
    # ledger remains the honest boundary, documented in Session 70).
    assert _ledger_rows(db_path) == []
    with pytest.raises(PermissionError) as excinfo:
        _run(proof, decision, tool_call_id="req-live:call-A")
    assert _code(excinfo.value) == RejectionCode.PROOF_REPLAY.value
    assert calls == [None]


def test_durable_active_first_execution_records_the_nonce(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERSENTINEL_DECISION_SECRET", "pinned-cross-process-secret")
    db_path = _isolated_db(monkeypatch, tmp_path)
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    assert _run(proof, decision, tool_call_id="req-live:call-A") == {"ok": True, "seen": None}
    rows = _ledger_rows(db_path)
    assert rows == [proof.nonce]
    assert calls == [None]


def test_durable_active_replay_after_process_restart_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERSENTINEL_DECISION_SECRET", "pinned-cross-process-secret")
    _isolated_db(monkeypatch, tmp_path)
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    assert _run(proof, decision, tool_call_id="req-live:call-A") == {"ok": True, "seen": None}
    # Simulate a process restart: the in-memory ledger is volatile and the
    # proof signature still verifies because the secret is pinned.
    tools.registry._CONSUMED_PROOF_NONCES.clear()
    with pytest.raises(PermissionError) as excinfo:
        _run(proof, decision, tool_call_id="req-live:call-A")
    assert _code(excinfo.value) == RejectionCode.PROOF_REPLAY.value
    assert "already consumed" in str(excinfo.value)
    # The replayed proof never reaches a handler again.
    assert calls == [None]


def test_durable_active_concurrent_double_use_admits_exactly_one(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERSENTINEL_DECISION_SECRET", "pinned-cross-process-secret")
    _isolated_db(monkeypatch, tmp_path)
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    threads = 6
    barrier = threading.Barrier(threads)
    outcomes: list[str | None] = [None] * threads

    def worker(i: int) -> None:
        barrier.wait()
        try:
            _run(proof, decision)
            outcomes[i] = "ok"
        except PermissionError as exc:
            outcomes[i] = _code(exc)

    workers = [threading.Thread(target=worker, args=(i,)) for i in range(threads)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    assert outcomes.count("ok") == 1
    assert outcomes.count(RejectionCode.PROOF_REPLAY.value) == threads - 1
    assert calls == [None]


def test_durable_ledger_failure_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERSENTINEL_DECISION_SECRET", "pinned-cross-process-secret")
    _isolated_db(monkeypatch, tmp_path)
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")

    def broken_connect():
        raise sqlite3.OperationalError("simulated durable ledger outage")

    monkeypatch.setattr(core.db, "connect", broken_connect)
    with pytest.raises(PermissionError) as excinfo:
        _run(proof, decision, tool_call_id="req-live:call-A")
    assert _code(excinfo.value) == RejectionCode.PROOF_INVALID.value
    assert "durable consumption ledger unavailable" in str(excinfo.value)
    # Fail closed: an unverifiable ledger state never reaches a handler.
    assert calls == []


def test_legitimate_fresh_proof_after_restart_executes(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERSENTINEL_DECISION_SECRET", "pinned-cross-process-secret")
    _isolated_db(monkeypatch, tmp_path)
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof_a = _derive(decision, tool_call_id="req-live:call-A")
    assert _run(proof_a, decision, tool_call_id="req-live:call-A") == {"ok": True, "seen": None}
    tools.registry._CONSUMED_PROOF_NONCES.clear()
    # A legitimate retry derives a fresh proof with a fresh nonce: never
    # collateral of the previous consumption.
    proof_b = _derive(decision, tool_call_id="req-live:call-B")
    assert _run(proof_b, decision, tool_call_id="req-live:call-B") == {"ok": True, "seen": None}
    assert calls == [None, None]
    with pytest.raises(PermissionError) as excinfo:
        _run(proof_a, decision, tool_call_id="req-live:call-A")
    assert _code(excinfo.value) == RejectionCode.PROOF_REPLAY.value
    assert calls == [None, None]


def test_secret_less_restart_cannot_revive_old_proofs(tmp_path, monkeypatch):
    """Structural closure: with the default per-process random secret, a
    restart changes the signing secret, so an old proof fails signature
    verification (PROOF_INVALID) before the ledger is ever consulted -- the
    restart-replay window exists only under a pinned secret, and option B
    closes it there."""
    monkeypatch.delenv("CYBERSENTINEL_DECISION_SECRET", raising=False)
    _isolated_db(monkeypatch, tmp_path)
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    assert _run(proof, decision, tool_call_id="req-live:call-A") == {"ok": True, "seen": None}
    # Simulate the restart: volatile ledger cleared AND a fresh random
    # signing secret (what os.urandom(32) produces in the new process).
    tools.registry._CONSUMED_PROOF_NONCES.clear()
    monkeypatch.setattr(security.execution_proof, "_DECISION_SECRET", b"fresh-random-secret-of-the-new-process")
    with pytest.raises(PermissionError) as excinfo:
        _run(proof, decision, tool_call_id="req-live:call-A")
    assert _code(excinfo.value) == RejectionCode.PROOF_INVALID.value
    assert calls == [None]


def test_durable_distinct_proofs_both_execute(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERSENTINEL_DECISION_SECRET", "pinned-cross-process-secret")
    _isolated_db(monkeypatch, tmp_path)
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof_a = _derive(decision, tool_call_id="req-live:call-A")
    proof_b = _derive(decision, tool_call_id="req-live:call-B")
    assert _run(proof_a, decision, tool_call_id="req-live:call-A") == {"ok": True, "seen": None}
    assert _run(proof_b, decision, tool_call_id="req-live:call-B") == {"ok": True, "seen": None}
    assert calls == [None, None]
    assert sorted(_ledger_rows(tmp_path / "durable-ledger.db")) == sorted([proof_a.nonce, proof_b.nonce])


def test_drift_guard_durable_ledger_sources():
    root = Path(__file__).resolve().parents[1]
    reg_src = (root / "tools" / "registry.py").read_text(encoding="utf-8")
    assert '_DURABLE_CONSUMPTION_ENV = "CYBERSENTINEL_DECISION_SECRET"' in reg_src
    assert "def _durable_consumption_active" in reg_src
    assert "def _durable_consume_nonce" in reg_src
    assert "INSERT INTO consumed_proof_nonces" in reg_src
    # Durable check runs inside the single consume lock, after the in-proc
    # check and before the in-proc mark.
    lock_at = reg_src.index("with _CONSUME_LOCK:")
    inproc_check_at = reg_src.index("if nonce in _CONSUMED_PROOF_NONCES:", lock_at)
    durable_at = reg_src.index("if _durable_consumption_active():", lock_at)
    mark_at = reg_src.index("_CONSUMED_PROOF_NONCES.add(nonce)", lock_at)
    assert lock_at < inproc_check_at < durable_at < mark_at
    db_src = (root / "core" / "db.py").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS consumed_proof_nonces" in db_src
    assert "nonce TEXT PRIMARY KEY" in db_src
