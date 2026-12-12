"""B3-C5 Session 69 (Case 15): single-use execution proofs, fail-closed.

The owner directed the closure of Case 15: one derived proof can never reach
a handler twice, including under concurrency. The registry -- the single
trusted execution boundary -- atomically consumes the proof's random signed
nonce immediately before the handler is submitted (check-and-mark under a
lock; verify and consume can never race). These tests pin the single-use
contract end to end: first execution valid, second execution rejected
PROOF_REPLAY, concurrent double-use admits exactly one, timeout and crash
paths stay fail-closed, and a fresh proof for the same tool and request is
never collateral. Every rejection is asserted with handler_calls, and no
rejected execution ever reaches a handler.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import security.execution_proof
import tools.registry
from security.authorization_context import _DECISION_SECRET
from security.execution_proof import ExecutionAuthorizationProof, RejectionCode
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


def test_first_execution_of_a_proof_is_valid(tmp_path, monkeypatch):
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    result = registry_execute(
        "status",
        None,
        authorization_decision=decision.decision,
        request_id="req-live",
        execution_proof=proof,
        tool_call_id="req-live:call-A",
    )
    assert result == {"ok": True, "seen": None}
    assert calls == [None]


def test_second_execution_of_the_same_proof_is_rejected(tmp_path, monkeypatch):
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    assert registry_execute(
        "status",
        None,
        authorization_decision=decision.decision,
        request_id="req-live",
        execution_proof=proof,
        tool_call_id="req-live:call-A",
    ) == {"ok": True, "seen": None}
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=proof,
            tool_call_id="req-live:call-A",
        )
    assert _code(excinfo.value) == RejectionCode.PROOF_REPLAY.value
    assert "already consumed" in str(excinfo.value)
    assert calls == [None]


def test_concurrent_double_use_admits_exactly_one(tmp_path, monkeypatch):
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
            registry_execute(
                "status",
                None,
                authorization_decision=decision.decision,
                request_id="req-live",
                execution_proof=proof,
            )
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


def test_reuse_after_timeout_stays_fail_closed(tmp_path, monkeypatch):
    calls = []
    started = threading.Event()
    release = threading.Event()

    def slow_handler(argument):
        calls.append(argument)
        started.set()
        release.wait(3.0)
        return {"ok": True}

    _register_status(monkeypatch, calls, timeout=1, handler=slow_handler)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    with pytest.raises(TimeoutError):
        registry_execute(
            "status",
            None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=proof,
        )
    release.set()
    deadline = time.time() + 5
    while len(calls) < 1 and time.time() < deadline:
        time.sleep(0.05)
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=proof,
        )
    assert _code(excinfo.value) == RejectionCode.PROOF_REPLAY.value
    assert len(calls) == 1


def test_crashed_handler_consumes_its_proof(tmp_path, monkeypatch):
    calls = []

    def crashing_handler(argument):
        calls.append(argument)
        raise RuntimeError("simulated handler crash after submission")

    _register_status(monkeypatch, calls, handler=crashing_handler)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    with pytest.raises(RuntimeError):
        registry_execute(
            "status",
            None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=proof,
        )
    assert calls == [None]
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=proof,
        )
    assert _code(excinfo.value) == RejectionCode.PROOF_REPLAY.value
    assert calls == [None]


def test_fresh_proof_for_same_tool_and_request_executes(tmp_path, monkeypatch):
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof_a = _derive(decision, tool_call_id="req-live:call-A")
    assert registry_execute(
        "status",
        None,
        authorization_decision=decision.decision,
        request_id="req-live",
        execution_proof=proof_a,
        tool_call_id="req-live:call-A",
    ) == {"ok": True, "seen": None}
    proof_b = _derive(decision, tool_call_id="req-live:call-B")
    assert registry_execute(
        "status",
        None,
        authorization_decision=decision.decision,
        request_id="req-live",
        execution_proof=proof_b,
        tool_call_id="req-live:call-B",
    ) == {"ok": True, "seen": None}
    assert calls == [None, None]
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=proof_a,
            tool_call_id="req-live:call-A",
        )
    assert _code(excinfo.value) == RejectionCode.PROOF_REPLAY.value
    assert calls == [None, None]


def test_concurrent_distinct_proofs_both_execute(tmp_path, monkeypatch):
    """Recovery and retry integrity: two distinct proofs (legitimate retries)
    are never collateral of each other's consumption."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof_a = _derive(decision, tool_call_id="req-live:call-A")
    proof_b = _derive(decision, tool_call_id="req-live:call-B")
    barrier = threading.Barrier(2)
    outcomes: list[str | None] = [None, None]

    def worker(i: int, proof) -> None:
        barrier.wait()
        try:
            registry_execute(
                "status",
                None,
                authorization_decision=decision.decision,
                request_id="req-live",
                execution_proof=proof,
            )
            outcomes[i] = "ok"
        except PermissionError as exc:
            outcomes[i] = _code(exc)

    workers = [
        threading.Thread(target=worker, args=(0, proof_a)),
        threading.Thread(target=worker, args=(1, proof_b)),
    ]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    assert outcomes == ["ok", "ok"]
    assert calls == [None, None]


def test_nonce_is_unique_per_derivation(tmp_path, monkeypatch):
    decision = _owner_decision(tmp_path, monkeypatch)
    proof_a = _derive(decision, tool_call_id="req-live:call-A")
    proof_b = _derive(decision, tool_call_id="req-live:call-A")
    assert proof_a.nonce and proof_b.nonce
    assert proof_a.nonce != proof_b.nonce


def test_nonce_is_signed_tamper_is_rejected(tmp_path, monkeypatch):
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    tampered = dataclasses.replace(proof, nonce="f" * 32)
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=tampered,
        )
    assert _code(excinfo.value) == RejectionCode.PROOF_INVALID.value
    assert calls == []


def test_stripped_nonce_rejected_before_consumption(tmp_path, monkeypatch):
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    stripped = dataclasses.replace(proof, nonce="")
    binding = hashlib.sha256(
        json.dumps(stripped._binding_payload(), ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    object.__setattr__(stripped, "execution_binding_hash", binding)
    object.__setattr__(stripped, "proof_signature", hmac.new(_DECISION_SECRET, binding.encode("utf-8"), hashlib.sha256).hexdigest())
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status",
            None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=stripped,
        )
    assert _code(excinfo.value) == RejectionCode.PROOF_INCOMPLETE.value
    assert calls == []


def test_drift_guard_single_use_sources():
    root = Path(__file__).resolve().parents[1]
    ep_src = (root / "security" / "execution_proof.py").read_text(encoding="utf-8")
    assert "nonce=uuid.uuid4().hex," in ep_src
    assert ep_src.count('"nonce": self.nonce,') == 2  # signed payload + to_dict
    assert "missing its single-use nonce" in ep_src
    reg_src = (root / "tools" / "registry.py").read_text(encoding="utf-8")
    assert "_CONSUMED_PROOF_NONCES: set[str] = set()" in reg_src
    assert reg_src.count("with _CONSUME_LOCK:") == 1
    assert "PROOF_REPLAY" in reg_src
    # No caller-visible way to mutate consumption state.
    assert ".discard(" not in reg_src
    assert "def clear_consumed" not in reg_src
    assert "def reset_consumed" not in reg_src
    exec_sig = [line for line in reg_src.splitlines() if line.startswith("def execute(")][0]
    assert "consum" not in exec_sig
    # The consume gate sits after every authorization gate (snapshot check)
    # and before the handler submission.
    consume_at = reg_src.index("with _CONSUME_LOCK:")
    snapshot_at = reg_src.index("mission authorization blocked")
    submit_at = reg_src.index("executor.submit(spec.handler, argument)")
    assert snapshot_at < consume_at < submit_at
