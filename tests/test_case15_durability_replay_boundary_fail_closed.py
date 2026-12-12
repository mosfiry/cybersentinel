"""B3-C5 Session 70: Case 15 durability and replay threat-model boundary.

NO production change in this session. These tests characterize the ACTUAL
guarantee of the process-local consumption ledger introduced in Session 69 so
the Owner can decide between the process-local, durable-local, and shared
ledger options with reproducible evidence:

- The consumption ledger is PROCESS MEMORY. A process restart starts it
  empty: a proof captured before the restart replays after it, bounded ONLY
  by the proof's validity window (<= MAX_PROOF_VALIDITY_SECONDS = 3600s).
  This is proven here by simulating the restart exactly (a fresh empty
  ledger, which is what a new process starts with) -- not by mocking a
  durability that does not exist.
- Cross-PROCESS replay is structurally impossible while each process derives
  its own random signing secret (the default): a proof signed under one
  secret fails signature verification under another (PROOF_INVALID). The
  window opens ONLY in deployments that pin CYBERSENTINEL_DECISION_SECRET.
- Pruning consumed nonces of EXPIRED proofs is security-neutral: expiry
  classifies before consumption at the registry, so an expired proof is
  rejected even when its nonce is no longer in the ledger. This is the
  safety premise for any future bounded ledger.
- Legitimate retries are never replays: every production call site derives a
  fresh proof per call, and fresh nonces always execute.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import threading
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


def _register_status(monkeypatch, calls):
    def fake_handler(argument):
        calls.append(argument)
        return {"ok": True, "seen": argument}

    monkeypatch.setitem(tools.registry.REGISTRY, "status", ToolSpec("status", "test probe", "read", True, None, fake_handler))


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


def _resign(proof) -> ExecutionAuthorizationProof:
    binding = hashlib.sha256(
        json.dumps(proof._binding_payload(), ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    object.__setattr__(proof, "execution_binding_hash", binding)
    object.__setattr__(proof, "proof_signature", hmac.new(_DECISION_SECRET, binding.encode("utf-8"), hashlib.sha256).hexdigest())
    return proof


def test_process_restart_clears_the_ledger_replay_window_exists(tmp_path, monkeypatch):
    """HONEST GAP PROOF (not a durability claim): the consumption ledger is
    process memory. A restart starts it empty -- simulated here exactly by
    replacing the module ledger with a fresh empty one, which is precisely
    the state a new process starts in. A proof consumed before the restart
    executes again after it, bounded only by its validity window. Replay is
    therefore NOT closed beyond process lifetime; the Owner decision on a
    durable/shared ledger governs this window."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    assert registry_execute(
        "status", None,
        authorization_decision=decision.decision,
        request_id="req-live",
        execution_proof=proof,
    ) == {"ok": True, "seen": None}
    assert calls == [None]
    # Simulated process restart: the new process starts with an empty ledger.
    monkeypatch.setattr(tools.registry, "_CONSUMED_PROOF_NONCES", set())
    assert registry_execute(
        "status", None,
        authorization_decision=decision.decision,
        request_id="req-live",
        execution_proof=proof,
    ) == {"ok": True, "seen": None}
    assert calls == [None, None]


def test_replay_horizon_after_restart_is_bounded_by_proof_expiry(tmp_path, monkeypatch):
    """The restart replay window is bounded by the proof validity window
    (<= MAX_PROOF_VALIDITY_SECONDS = 3600s): even with a fresh empty ledger
    (post-restart), an expired proof is rejected PROOF_EXPIRED before any
    consumption or handler."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    expired = dataclasses.replace(
        proof,
        created_at=(datetime.now(timezone.utc) - timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
        expires_at=(datetime.now(timezone.utc) - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
    )
    _resign(expired)
    monkeypatch.setattr(tools.registry, "_CONSUMED_PROOF_NONCES", set())
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status", None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=expired,
        )
    assert _code(excinfo.value) == RejectionCode.PROOF_EXPIRED.value
    assert calls == []


def test_pruning_expired_nonces_is_security_neutral(tmp_path, monkeypatch):
    """Safety premise for any future bounded ledger: a nonce whose proof is
    EXPIRED can be dropped from the ledger without reopening replay -- the
    expiry gate classifies before consumption, so the proof is rejected even
    when its nonce is absent (simulated pruner: fresh ledger without it)."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    expired = dataclasses.replace(
        proof,
        created_at=(datetime.now(timezone.utc) - timedelta(hours=2)).isoformat().replace("+00:00", "Z"),
        expires_at=(datetime.now(timezone.utc) - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
    )
    _resign(expired)
    # A hypothetical pruner has long removed this nonce: the ledger is empty.
    monkeypatch.setattr(tools.registry, "_CONSUMED_PROOF_NONCES", set())
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status", None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=expired,
        )
    assert _code(excinfo.value) == RejectionCode.PROOF_EXPIRED.value
    assert calls == []


def test_cross_process_replay_impossible_with_per_process_random_secret(tmp_path, monkeypatch):
    """With the DEFAULT configuration (no CYBERSENTINEL_DECISION_SECRET), every
    process derives its own random signing secret: a proof minted in another
    process fails signature verification (PROOF_INVALID) before any gate, so
    cross-process replay is structurally impossible without a shared secret."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    # Simulate a SIBLING PROCESS: a different signing secret (as os.urandom(32)
    # yields in every new process when the env variable is unset).
    monkeypatch.setattr(security.execution_proof, "_DECISION_SECRET", b"sibling-process-random-secret")
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status", None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=proof,
        )
    assert _code(excinfo.value) == RejectionCode.PROOF_INVALID.value
    assert calls == []


def test_concurrent_consumption_race_admits_exactly_one(tmp_path, monkeypatch):
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof = _derive(decision, tool_call_id="req-live:call-A")
    threads = 4
    barrier = threading.Barrier(threads)
    outcomes: list[str | None] = [None] * threads

    def worker(i: int) -> None:
        barrier.wait()
        try:
            registry_execute(
                "status", None,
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


def test_legitimate_retry_with_fresh_proof_executes(tmp_path, monkeypatch):
    """Recovery and retry integrity: after a rejection, a FRESH derivation for
    the same tool and request always executes (unique nonce per derive)."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    proof_a = _derive(decision, tool_call_id="req-live:call-A")
    assert registry_execute(
        "status", None,
        authorization_decision=decision.decision,
        request_id="req-live",
        execution_proof=proof_a,
    ) == {"ok": True, "seen": None}
    with pytest.raises(PermissionError) as excinfo:
        registry_execute(
            "status", None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=proof_a,
        )
    assert _code(excinfo.value) == RejectionCode.PROOF_REPLAY.value
    proof_b = _derive(decision, tool_call_id="req-live:call-B")
    assert registry_execute(
        "status", None,
        authorization_decision=decision.decision,
        request_id="req-live",
        execution_proof=proof_b,
    ) == {"ok": True, "seen": None}
    assert calls == [None, None]


def test_ledger_grows_linearly_and_pruning_premise_is_pinned(tmp_path, monkeypatch):
    """Ledger growth is linear in executions (32-hex nonce per proof) and no
    pruning API exists today. The safety premise for future pruning is pinned
    by test_pruning_expired_nonces_is_security_neutral; this test pins the
    current unbounded growth so any future bounded ledger flips it
    deliberately."""
    calls = []
    _register_status(monkeypatch, calls)
    decision = _owner_decision(tmp_path, monkeypatch)
    before = len(tools.registry._CONSUMED_PROOF_NONCES)
    for i in range(3):
        proof = _derive(decision, tool_call_id=f"req-live:call-{i}")
        assert registry_execute(
            "status", None,
            authorization_decision=decision.decision,
            request_id="req-live",
            execution_proof=proof,
        ) == {"ok": True, "seen": None}
    assert len(tools.registry._CONSUMED_PROOF_NONCES) == before + 3
    root = Path(__file__).resolve().parents[1]
    reg_src = (root / "tools" / "registry.py").read_text(encoding="utf-8")
    # No pruning API exists in production today (unbounded growth is honest).
    assert ".discard(" not in reg_src
    assert "def clear_consumed" not in reg_src
    assert "def prune" not in reg_src


def test_no_production_path_restores_stored_proofs():
    """Structural threat-model fact: proofs are NEVER serialized into the
    mission store or re-deserialized for execution in any production module
    (from_dict has zero production callers), so a restored checkpoint can
    never resubmit an old proof -- resumed missions derive fresh proofs. The
    mission payload carries no proof object at all."""
    root = Path(__file__).resolve().parents[1]
    production_dirs = ["agent", "core", "tools", "security", "cyber", "api"]
    offenders: list[str] = []
    for d in production_dirs:
        for py in (root / d).rglob("*.py"):
            src = py.read_text(encoding="utf-8")
            if "ExecutionAuthorizationProof.from_dict" in src:
                offenders.append(str(py.relative_to(root)))
    assert offenders == []
    mission_src = (root / "agent" / "mission.py").read_text(encoding="utf-8")
    assert "execution_proof" not in mission_src
