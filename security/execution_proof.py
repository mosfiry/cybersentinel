from __future__ import annotations

"""Proof-carrying execution boundary.

An ExecutionAuthorizationProof is DERIVED EVIDENCE of an existing
authorization. It is never a source of authority: authority comes from the
Owner policy and the deterministic authorization machinery (Owner evidence ->
AuthorizationContext -> authorize_tool -> MissionAuthorizationSnapshot).

A proof binds exactly one execution to:

- mission identity and request identity
- the Owner-minted mission authorization snapshot (hash + version, embedded
  for boundary re-validation)
- the plan fingerprint and the scope snapshot fingerprint
- the execution run identity (B3-C5: a proof issued for one run can never validate or execute in another run)
- the exact tool name and canonical argument fingerprint
- the authorization decision fingerprint (when a decision exists)
- the mission lifecycle status and lifecycle revision
- a unique random single-use nonce (Case 15, Session 69): the registry
  atomically consumes it at the trusted execution boundary, so one derived
  proof can never reach a handler twice

The tool registry verifies the proof at the execution boundary (validation,
never policy creation). The runtime re-validates it against the live mission
immediately before execution, so replans, cancellations, recoveries, scope or
snapshot changes invalidate previously derived proofs deterministically.

Model output, tool output, and external data can never construct a valid
proof: the proof signature is an HMAC over the binding hash under the same
process secret that signs AuthorizationDecision objects.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import hmac
import json
import uuid
from typing import Any

from security.authorization_context import _DECISION_SECRET, _fingerprint
from security.mission_authorization import MissionAuthorizationError, MissionAuthorizationSnapshot

PROOF_TTL_SECONDS = 300
# B3-C5 second-pass attacker review (Session 63): the validity window of a
# proof is itself a bounded invariant. derive() clamps every minted window to
# this ceiling and verify() / validate_against_mission() reject any proof
# whose window exceeds it, so a captured or crafted (resigned with the
# in-process secret, the established structural threat model) proof can never
# buy a longer replay horizon than the system ever intended to issue,
# including through an inflated ttl_seconds argument at derivation. Fail
# closed; tightening only.
MAX_PROOF_VALIDITY_SECONDS = 3600
EXECUTION_ALLOWED_MISSION_STATUSES = frozenset({"READY", "RUNNING"})


class RejectionCode(str, Enum):
    """Deterministic rejection taxonomy shared by gates, runtime, and registry."""

    SNAPSHOT_MISSING = "SNAPSHOT_MISSING"
    SNAPSHOT_INVALID = "SNAPSHOT_INVALID"
    SNAPSHOT_EXPIRED = "SNAPSHOT_EXPIRED"
    SNAPSHOT_MISMATCH = "SNAPSHOT_MISMATCH"
    TOOL_NOT_ALLOWED = "TOOL_NOT_ALLOWED"
    ACTION_NOT_ALLOWED = "ACTION_NOT_ALLOWED"
    FORBIDDEN_ACTION = "FORBIDDEN_ACTION"
    SCOPE_MISMATCH = "SCOPE_MISMATCH"
    TARGET_MISMATCH = "TARGET_MISMATCH"
    NETWORK_BOUNDARY_MISMATCH = "NETWORK_BOUNDARY_MISMATCH"
    WORKSPACE_BOUNDARY_MISMATCH = "WORKSPACE_BOUNDARY_MISMATCH"
    CREDENTIAL_BOUNDARY_MISMATCH = "CREDENTIAL_BOUNDARY_MISMATCH"
    PLAN_MISMATCH = "PLAN_MISMATCH"
    LIFECYCLE_MISMATCH = "LIFECYCLE_MISMATCH"
    PROOF_REQUIRED = "PROOF_REQUIRED"
    PROOF_INVALID = "PROOF_INVALID"
    PROOF_EXPIRED = "PROOF_EXPIRED"
    PROOF_REPLAY = "PROOF_REPLAY"
    PROOF_BINDING_MISMATCH = "PROOF_BINDING_MISMATCH"
    RUN_MISMATCH = "RUN_MISMATCH"
    EXECUTION_CLASS_MISMATCH = "EXECUTION_CLASS_MISMATCH"
    PROOF_INCOMPLETE = "PROOF_INCOMPLETE"


class ExecutionClass(str, Enum):
    """Explicit execution classes.

    There is no implicit "not mission-bound" execution: every governed tool
    execution is classified deterministically, and the class decides which
    bindings the proof must carry. Model output and external data can never
    select or alter an execution class.
    """

    MISSION_BOUND = "MISSION_BOUND"
    OWNER_DIRECT = "OWNER_DIRECT"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def canonical_execution_fingerprint(value: Any) -> str:
    """Deterministic canonical fingerprint (key order and whitespace insensitive)."""
    return _fingerprint(value)


def classify_snapshot_reason(reason: str) -> RejectionCode:
    """Map a snapshot validation message to a deterministic rejection code."""
    text = str(reason)
    if "expired" in text or "not active" in text:
        return RejectionCode.SNAPSHOT_EXPIRED
    if "actions or tools outside" in text:
        return RejectionCode.TOOL_NOT_ALLOWED
    if "workspace boundary mismatch" in text:
        return RejectionCode.WORKSPACE_BOUNDARY_MISMATCH
    if "network boundary mismatch" in text:
        return RejectionCode.NETWORK_BOUNDARY_MISMATCH
    if "credential boundary mismatch" in text:
        return RejectionCode.CREDENTIAL_BOUNDARY_MISMATCH
    if "target mismatch" in text:
        return RejectionCode.TARGET_MISMATCH
    if "mission mismatch" in text or "owner mismatch" in text or "version invalid" in text:
        return RejectionCode.SNAPSHOT_MISMATCH
    return RejectionCode.SNAPSHOT_INVALID


def canonical_mission_plan_identity(mission: Any) -> str:
    """B3-C4B: exactly one canonical plan identity per mission execution path.

    On the Mission model-derived path the canonical identity is the bound
    ExecutionPlan fingerprint (mission.progress["execution_plan"]
    ["plan_fingerprint"]). When no derived ExecutionPlan is bound (legacy
    slice path, owner-direct compatibility) the legacy Plan fingerprint
    remains canonical. The relationship is explicit and deterministic; the
    two identities are never silently interchanged, so a proof bound to one
    cannot validate against the other (fail closed). Duck-typed on purpose:
    no new imports, no dependency on the agent layer.
    """
    try:
        progress = getattr(mission, "progress", None)
        stored = dict(progress or {}).get("execution_plan") if isinstance(progress, dict) else None
        if isinstance(stored, dict):
            fingerprint = str(stored.get("plan_fingerprint", "") or "")
            if fingerprint:
                return fingerprint
    except (AttributeError, TypeError, ValueError):
        pass
    # Session 61: a mission without a bound plan object has no canonical plan
    # identity. Fail closed with an empty identity so any plan-bound proof
    # mismatches deterministically instead of the TOCTOU gate raising an
    # unclassified AttributeError.
    try:
        return str(mission.plan.fingerprint)
    except AttributeError:
        return ""


class ExecutionProofError(PermissionError):
    """Raised when proof derivation cannot bind an execution to its authorization."""

    def __init__(self, code: str, reason: str):
        super().__init__(f"{code}: {reason}")
        self.code = str(code)
        self.reason = str(reason)


@dataclass(frozen=True)
class ExecutionAuthorizationProof:
    """Immutable derived evidence binding one execution to its authorization."""

    mission_id: str
    request_id: str
    tool: str
    arguments_hash: str
    snapshot_hash: str
    snapshot_version: int
    mission_status: str
    lifecycle_revision: int
    created_at: str
    expires_at: str
    execution_binding_hash: str = ""
    tool_call_id: str = ""
    run_id: str = ""
    plan_hash: str = ""
    scope_hash: str = ""
    policy_fingerprint: str = ""
    decision_fingerprint: str = ""
    proof_signature: str = ""
    snapshot: dict[str, Any] = field(default_factory=dict)
    execution_class: str = "MISSION_BOUND"
    # Session 69 (Case 15): unique random single-use nonce, minted at derive
    # time, signed inside the binding payload, consumed atomically at the
    # trusted execution boundary. Never settable by callers or model output.
    nonce: str = ""

    def _binding_payload(self) -> dict[str, Any]:
        return {
            "execution_class": self.execution_class,
            "mission_id": self.mission_id,
            "request_id": self.request_id,
            "tool": self.tool,
            "tool_call_id": self.tool_call_id,
            "run_id": self.run_id,
            "arguments_hash": self.arguments_hash,
            "plan_hash": self.plan_hash,
            "snapshot_hash": self.snapshot_hash,
            "snapshot_version": self.snapshot_version,
            "scope_hash": self.scope_hash,
            "policy_fingerprint": self.policy_fingerprint,
            "decision_fingerprint": self.decision_fingerprint,
            "mission_status": self.mission_status,
            "lifecycle_revision": self.lifecycle_revision,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "nonce": self.nonce,
        }

    def _computed_binding_hash(self) -> str:
        return hashlib.sha256(_canonical(self._binding_payload()).encode("utf-8")).hexdigest()

    @property
    def proof_fingerprint(self) -> str:
        return self.execution_binding_hash

    def is_expired(self, *, at: str | None = None) -> bool:
        moment = _parse(at or _now())
        return not (_parse(self.created_at) <= moment < _parse(self.expires_at))

    def to_dict(self) -> dict[str, Any]:
        return {
            "execution_class": self.execution_class,
            "mission_id": self.mission_id,
            "request_id": self.request_id,
            "tool": self.tool,
            "tool_call_id": self.tool_call_id,
            "run_id": self.run_id,
            "arguments_hash": self.arguments_hash,
            "plan_hash": self.plan_hash,
            "snapshot_hash": self.snapshot_hash,
            "snapshot_version": self.snapshot_version,
            "scope_hash": self.scope_hash,
            "policy_fingerprint": self.policy_fingerprint,
            "decision_fingerprint": self.decision_fingerprint,
            "mission_status": self.mission_status,
            "lifecycle_revision": self.lifecycle_revision,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "nonce": self.nonce,
            "execution_binding_hash": self.execution_binding_hash,
            "proof_signature": self.proof_signature,
            "snapshot": dict(self.snapshot),
        }

    @classmethod
    def derive(cls, *, mission_id: str, request_id: str, tool: str, argument: Any, snapshot: MissionAuthorizationSnapshot | None = None, decision: Any = None, tool_call_id: str = "", run_id: str = "", plan_hash: str = "", scope: Any = None, mission_status: str = "", lifecycle_revision: int = 0, policy_fingerprint: str = "", ttl_seconds: int = PROOF_TTL_SECONDS, at: str | None = None, execution_class: str = "MISSION_BOUND") -> "ExecutionAuthorizationProof":
        """Derive a proof for exactly one execution. Never creates authority.

        The execution class is explicit and determines the required bindings:

        - MISSION_BOUND: mission identity, request identity, mission lifecycle
          status and revision, the plan fingerprint, the scope fingerprint and
          the typed Owner-minted MissionAuthorizationSnapshot (embedded for
          boundary re-validation) are all mandatory. The AuthorizationDecision
          is bound when one exists.
        - OWNER_DIRECT: the owner-authenticated non-mission execution class
          (chat / task paths). The typed AuthorizationDecision that authorized
          the execution and its request identity are mandatory; the decision
          signature and policy fingerprint are bound canonically.
        """
        klass = str(execution_class)
        if klass not in {item.value for item in ExecutionClass}:
            raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, f"unknown execution class {klass}")
        moment = _parse(at or _now())
        decision_fingerprint = ""
        effective_policy_fingerprint = str(policy_fingerprint or "")
        if decision is not None:
            from security.authorization_context import AuthorizationDecision
            if not isinstance(decision, AuthorizationDecision):
                raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, "execution proof requires a typed AuthorizationDecision")
            if not decision.is_valid_for(tool, argument, request_id):
                raise ExecutionProofError(RejectionCode.PROOF_BINDING_MISMATCH.value, "authorization decision does not match tool, arguments, or request")
            decision_fingerprint = decision.decision_signature
            effective_policy_fingerprint = decision.policy_fingerprint
        if klass == ExecutionClass.MISSION_BOUND.value:
            if not isinstance(snapshot, MissionAuthorizationSnapshot):
                raise ExecutionProofError(RejectionCode.SNAPSHOT_INVALID.value, "mission-bound proof requires a typed MissionAuthorizationSnapshot")
            if not str(mission_id):
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof requires mission identity")
            if not str(mission_status):
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof requires mission lifecycle status")
            if not str(plan_hash or ""):
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof requires the mission plan fingerprint")
            if not snapshot.is_active(at=at):
                raise ExecutionProofError(RejectionCode.SNAPSHOT_EXPIRED.value, "authorization snapshot expired or not active")
            if tool in snapshot.forbidden_actions:
                raise ExecutionProofError(RejectionCode.FORBIDDEN_ACTION.value, f"tool {tool} is forbidden by authorization snapshot")
            if tool not in snapshot.allowed_tools or tool not in snapshot.allowed_actions:
                raise ExecutionProofError(RejectionCode.TOOL_NOT_ALLOWED.value, f"tool {tool} outside authorization snapshot allowlist")
            # B3-C5 second-pass attacker review (Session 58): the request
            # identity is a mandatory binding field. An empty request_id made
            # the request comparison in validate_against_mission vacuous for
            # missions created without one (Mission.create defaults
            # request_id=""), the same vacuity class Session 57 closed for
            # run_id. Fail closed at derivation (after the snapshot
            # classification so the established rejection taxonomy keeps
            # precedence): no MISSION_BOUND proof is ever minted without a
            # live request identity.
            if not str(request_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty request identity")
            # B3-C5 second-pass attacker review (Session 59): the live
            # execution run identity is a mandatory binding field at the
            # derivation layer itself. Session 57 closed the boundary call
            # sites and Session 58 closed request identity here, but this
            # method still minted a MISSION_BOUND proof with run_id="" for
            # any direct caller, and the run comparisons in verify() (skipped
            # when the caller passes run_id=None) and
            # validate_against_mission (vacuous when both sides are empty)
            # never caught it. Fail closed at the deepest layer, after the
            # snapshot classification so the established rejection taxonomy
            # keeps precedence: no MISSION_BOUND proof is ever minted without
            # a live execution run identity.
            if not str(run_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty execution run identity")

            # B3-C5 second-pass attacker review (Session 64): the tool-call
            # identity is the last mandatory binding field of the same
            # vacuity class Sessions 58/59 closed for request/run identity.
            # derive() still minted a MISSION_BOUND proof with
            # tool_call_id="" for any direct caller, and verify() never
            # compared tool_call_id unless the caller supplied one (the
            # registry boundary passes tool_call_id=None), so the binding was
            # carried in the signed payload but enforced nowhere: a captured
            # or resigned proof could execute without ever matching its tool
            # call, and an empty-tool-call proof was structurally valid. Fail
            # closed at the deepest layer, after the snapshot classification
            # so the established rejection taxonomy keeps precedence: no
            # MISSION_BOUND proof is ever minted without a live tool-call
            # identity. (Session 66 extends the same completeness contract to
            # the OWNER_DIRECT class.)
            if not str(tool_call_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "mission-bound proof derivation requires a non-empty tool-call identity")
            snapshot_hash = snapshot.authorization_hash
            snapshot_version = int(snapshot.version)
            embedded = snapshot.to_dict()
            expiry = _parse(snapshot.expires_at)
            bounded = moment + timedelta(seconds=max(1, min(int(ttl_seconds), MAX_PROOF_VALIDITY_SECONDS)))
            expires_at = (expiry if expiry <= bounded else bounded).isoformat()
            proof_status = str(mission_status)
            proof_revision = int(lifecycle_revision)
            proof_run = str(run_id or "")
        else:
            if snapshot is not None:
                raise ExecutionProofError(RejectionCode.PROOF_INVALID.value, "owner-direct proof must not carry a mission authorization snapshot")
            if decision is None:
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof requires the typed AuthorizationDecision that authorized the execution")
            if not str(request_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof requires the request identity")
            # B3-C5 second-pass attacker review (Session 66): the tool-call
            # identity is a mandatory binding field for the owner-direct class
            # too. The previous default (tool_call_id="") minted an owner-direct
            # proof whose tool-call binding was signed but verified nowhere:
            # verify() enforced completeness for MISSION_BOUND only and the
            # registry boundary passes tool_call_id=None, so the comparison
            # never ran at the gate -- the same vacuity class Session 64 closed
            # for MISSION_BOUND. Fail closed at the deepest layer, after the
            # decision binding so the established rejection taxonomy keeps
            # precedence: no owner-direct proof is ever minted without a live
            # tool-call identity.
            if not str(tool_call_id or "").strip():
                raise ExecutionProofError(RejectionCode.PROOF_INCOMPLETE.value, "owner-direct proof derivation requires a non-empty tool-call identity")
            snapshot_hash = ""
            snapshot_version = 0
            embedded = {}
            bounded = moment + timedelta(seconds=max(1, min(int(ttl_seconds), MAX_PROOF_VALIDITY_SECONDS)))
            expires_at = bounded.isoformat()
            mission_id = ""
            proof_status = ExecutionClass.OWNER_DIRECT.value
            proof_revision = 0
            proof_run = ""
        proof = cls(
            mission_id=str(mission_id),
            request_id=str(request_id or ""),
            tool=str(tool),
            arguments_hash=_fingerprint(argument),
            snapshot_hash=snapshot_hash,
            snapshot_version=snapshot_version,
            mission_status=proof_status,
            lifecycle_revision=proof_revision,
            created_at=moment.isoformat(),
            expires_at=expires_at,
            tool_call_id=str(tool_call_id or ""),
            run_id=proof_run,
            plan_hash=str(plan_hash or ""),
            scope_hash=_fingerprint(scope or {}),
            policy_fingerprint=effective_policy_fingerprint,
            decision_fingerprint=decision_fingerprint,
            execution_class=klass,
            snapshot=embedded,
            nonce=uuid.uuid4().hex,
        )
        object.__setattr__(proof, "execution_binding_hash", proof._computed_binding_hash())
        object.__setattr__(proof, "proof_signature", hmac.new(_DECISION_SECRET, proof.execution_binding_hash.encode("utf-8"), hashlib.sha256).hexdigest())
        return proof

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ExecutionAuthorizationProof":
        values = dict(data)
        values["snapshot"] = dict(values.get("snapshot") or {})
        return cls(**values)

    @classmethod
    def verify(cls, proof: Any, *, name: str, argument: Any = None, mission_id: str | None = None, request_id: str | None = None, tool_call_id: str | None = None, run_id: str | None = None, at: str | None = None) -> tuple[bool, str, str]:
        """Validate a proof at the execution boundary. Validation only; no policy creation."""
        if not isinstance(proof, ExecutionAuthorizationProof):
            return False, "execution proof is not a typed ExecutionAuthorizationProof", RejectionCode.PROOF_INVALID.value
        if proof._computed_binding_hash() != proof.execution_binding_hash:
            return False, "execution binding hash mismatch", RejectionCode.PROOF_INVALID.value
        expected = hmac.new(_DECISION_SECRET, proof.execution_binding_hash.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, proof.proof_signature):
            return False, "execution proof signature mismatch", RejectionCode.PROOF_INVALID.value
        # Session 61: a crafted proof (resigned inside the process threat
        # model, like the Session 58/59/60 batteries) may carry malformed
        # timestamps. verify() must fail closed with a classified rejection,
        # never raise an unclassified ValueError/TypeError out of the
        # registry execution boundary. A malformed caller-supplied moment
        # (the at argument) is likewise a rejection, not an exception.
        try:
            expired = proof.is_expired(at=at)
        except (ValueError, TypeError):
            return False, "execution proof timestamps are malformed", RejectionCode.PROOF_INVALID.value
        if expired:
            return False, "execution proof expired", RejectionCode.PROOF_EXPIRED.value
        # Session 63: a proof whose window is wider than the maximum validity
        # window is a captured or crafted proof buying an extended replay
        # horizon; expiry alone never catches it while it is still valid.
        try:
            window_seconds = (_parse(proof.expires_at) - _parse(proof.created_at)).total_seconds()
        except (ValueError, TypeError):
            return False, "execution proof timestamps are malformed", RejectionCode.PROOF_INVALID.value
        if window_seconds > MAX_PROOF_VALIDITY_SECONDS:
            return False, "execution proof validity window exceeds the maximum", RejectionCode.PROOF_INVALID.value
        if str(name) != proof.tool:
            return False, "execution proof is bound to a different tool", RejectionCode.PROOF_BINDING_MISMATCH.value
        if mission_id is not None and str(mission_id) != proof.mission_id:
            return False, "execution proof belongs to another mission", RejectionCode.PROOF_BINDING_MISMATCH.value
        # Session 58: a mission-bound proof can never be missing its request
        # identity (derive refuses to mint one); enforce it here too so a
        # request-less proof is rejected even before the binding comparison.
        # Session 66: request-identity completeness is enforced for both
        # classes; derive refuses to mint either class without one, so a
        # stripped request identity is a resigned/crafted proof and is
        # rejected before the comparison regardless of the caller's argument.
        if not str(proof.request_id or "").strip():
            if str(getattr(proof, "execution_class", ExecutionClass.MISSION_BOUND.value)) == ExecutionClass.MISSION_BOUND.value:
                return False, "mission-bound proof is missing its request identity", RejectionCode.PROOF_INCOMPLETE.value
            return False, "owner-direct proof is missing its request identity", RejectionCode.PROOF_INCOMPLETE.value
        if request_id is not None and str(request_id) != proof.request_id:
            return False, "execution proof belongs to another request", RejectionCode.PROOF_BINDING_MISMATCH.value
        # Session 59: a mission-bound proof can never be missing its run
        # identity (derive refuses to mint one); enforce it here too so an
        # empty-run proof is rejected even before the run comparison,
        # including when the caller passes run_id=None and would otherwise
        # skip the comparison entirely.
        if (
            str(getattr(proof, "execution_class", ExecutionClass.MISSION_BOUND.value)) == ExecutionClass.MISSION_BOUND.value
            and not str(getattr(proof, "run_id", "") or "").strip()
        ):
            return False, "mission-bound proof is missing its execution run identity", RejectionCode.PROOF_INCOMPLETE.value
        # Session 64: a mission-bound proof can never be missing its
        # tool-call identity (derive refuses to mint one); enforce it here too
        # so an empty-tool-call proof is rejected even before the comparison,
        # including when the caller passes tool_call_id=None (the registry
        # boundary does) and would otherwise skip the comparison entirely.
        # Session 66: tool-call-identity completeness is enforced for both
        # classes (the owner-direct class included) even when the caller passes
        # tool_call_id=None, exactly like the Session 64 mission-bound guard.
        if not str(getattr(proof, "tool_call_id", "") or "").strip():
            if str(getattr(proof, "execution_class", ExecutionClass.MISSION_BOUND.value)) == ExecutionClass.MISSION_BOUND.value:
                return False, "mission-bound proof is missing its tool-call identity", RejectionCode.PROOF_INCOMPLETE.value
            return False, "owner-direct proof is missing its tool-call identity", RejectionCode.PROOF_INCOMPLETE.value
        # B3-C5 second-pass attacker review (Session 67): the scope binding is
        # a mandatory field of every mission-bound proof (derive always mints
        # the canonical fingerprint of the scope snapshot), but verify() never
        # checked its completeness: a resigned proof with a stripped
        # scope_hash passed this gate (the registry boundary runs verify()
        # only for the mission-bound class and passes no live scope), the same
        # vacuity class Sessions 59/64 closed for run/tool-call identity.
        # validate_against_mission compares the scope against the live
        # mission, but the registry gate is the final line of defense for any
        # direct caller, so completeness is enforced here too. Fail closed
        # after the other completeness guards so the established taxonomy
        # keeps precedence. (The owner-direct class binds its scope at the
        # registry boundary by equality, Session 62, and is untouched here.)
        if (
            str(getattr(proof, "execution_class", ExecutionClass.MISSION_BOUND.value)) == ExecutionClass.MISSION_BOUND.value
            and not str(getattr(proof, "scope_hash", "") or "").strip()
        ):
            return False, "mission-bound proof is missing its scope binding", RejectionCode.PROOF_INCOMPLETE.value
        # Session 69 (Case 15): every proof carries a unique random single-use
        # nonce signed inside the binding payload. A proof without one can
        # never be atomically consumed at the execution boundary, so a
        # resigned proof whose nonce was stripped is rejected here (joining
        # the completeness guards, before the binding comparisons) -- fail
        # closed regardless of any live argument.
        if not str(getattr(proof, "nonce", "") or "").strip():
            return False, "execution proof is missing its single-use nonce", RejectionCode.PROOF_INCOMPLETE.value
        if tool_call_id is not None and str(tool_call_id) != proof.tool_call_id:
            return False, "execution proof belongs to another tool call", RejectionCode.PROOF_BINDING_MISMATCH.value
        if run_id is not None and str(run_id) != str(getattr(proof, "run_id", "") or ""):
            return False, "execution proof belongs to another execution run", RejectionCode.RUN_MISMATCH.value
        if not hmac.compare_digest(proof.arguments_hash, _fingerprint(argument)):
            return False, "execution proof argument binding mismatch", RejectionCode.PROOF_BINDING_MISMATCH.value
        klass = str(getattr(proof, "execution_class", ExecutionClass.MISSION_BOUND.value))
        if klass == ExecutionClass.OWNER_DIRECT.value:
            if not proof.decision_fingerprint or not proof.policy_fingerprint:
                return False, "owner-direct proof is missing its decision or policy binding", RejectionCode.PROOF_INCOMPLETE.value
            return True, "authorized", ""
        if not proof.plan_hash:
            return False, "mission-bound proof is missing its plan binding", RejectionCode.PROOF_INCOMPLETE.value
        if proof.mission_status not in EXECUTION_ALLOWED_MISSION_STATUSES:
            return False, f"mission status {proof.mission_status} cannot execute tools", RejectionCode.LIFECYCLE_MISMATCH.value
        try:
            embedded = MissionAuthorizationSnapshot.from_dict(dict(proof.snapshot or {}))
        except (MissionAuthorizationError, KeyError, TypeError, ValueError, PermissionError):
            return False, "embedded authorization snapshot invalid", RejectionCode.PROOF_INVALID.value
        if embedded.mission_id != proof.mission_id:
            return False, "embedded authorization snapshot belongs to another mission", RejectionCode.SNAPSHOT_MISMATCH.value
        if embedded.authorization_hash != proof.snapshot_hash or int(embedded.version) != proof.snapshot_version:
            return False, "embedded authorization snapshot does not match proof binding", RejectionCode.SNAPSHOT_MISMATCH.value
        if not embedded.is_active(at=at):
            return False, "authorization snapshot expired or not active", RejectionCode.SNAPSHOT_EXPIRED.value
        if proof.tool in embedded.forbidden_actions:
            return False, f"tool {proof.tool} is forbidden by authorization snapshot", RejectionCode.FORBIDDEN_ACTION.value
        if proof.tool not in embedded.allowed_tools or proof.tool not in embedded.allowed_actions:
            return False, f"tool {proof.tool} outside authorization snapshot allowlist", RejectionCode.TOOL_NOT_ALLOWED.value
        return True, "authorized", ""

    @classmethod
    def validate_against_mission(cls, proof: Any, mission: Any, *, at: str | None = None) -> tuple[bool, str, str]:
        """Re-validate a proof against the live mission right before execution (TOCTOU bound)."""
        if not isinstance(proof, ExecutionAuthorizationProof):
            return False, "execution proof is not a typed ExecutionAuthorizationProof", RejectionCode.PROOF_INVALID.value
        if str(getattr(proof, "execution_class", ExecutionClass.MISSION_BOUND.value)) != ExecutionClass.MISSION_BOUND.value:
            return False, "owner-direct proof cannot execute mission-bound tools", RejectionCode.EXECUTION_CLASS_MISMATCH.value
        if str(mission.mission_id) != proof.mission_id:
            return False, "execution proof belongs to another mission", RejectionCode.PROOF_BINDING_MISMATCH.value
        # Session 61: the mission gate is a TOCTOU re-validation that runs
        # after derivation, so the proof's own validity window is re-checked
        # here too. A window that elapsed between derive and this gate is a
        # PROOF_EXPIRED rejection; a malformed window is a crafted proof and
        # is rejected deterministically instead of raising an unclassified
        # exception out of the gate.
        try:
            expired = proof.is_expired(at=at)
        except (ValueError, TypeError):
            return False, "execution proof timestamps are malformed", RejectionCode.PROOF_INVALID.value
        if expired:
            return False, "execution proof expired", RejectionCode.PROOF_EXPIRED.value
        # Session 63: a proof whose window is wider than the maximum validity
        # window is a captured or crafted proof buying an extended replay
        # horizon; expiry alone never catches it while it is still valid.
        try:
            window_seconds = (_parse(proof.expires_at) - _parse(proof.created_at)).total_seconds()
        except (ValueError, TypeError):
            return False, "execution proof timestamps are malformed", RejectionCode.PROOF_INVALID.value
        if window_seconds > MAX_PROOF_VALIDITY_SECONDS:
            return False, "execution proof validity window exceeds the maximum", RejectionCode.PROOF_INVALID.value
        # Session 58: strict request binding. The previous comparison skipped
        # validation whenever the live mission carried no request_id, making
        # the binding vacuous for request-less missions. Fail closed on both
        # sides: a proof without a request identity is incomplete, and a
        # request-identity mismatch (including an empty live request) is a
        # binding mismatch.
        proof_request = str(proof.request_id or "")
        mission_request = str(getattr(mission, "request_id", "") or "")
        if not proof_request.strip():
            return False, "execution proof is missing its request identity", RejectionCode.PROOF_INCOMPLETE.value
        if proof_request != mission_request:
            return False, "execution proof belongs to another request", RejectionCode.PROOF_BINDING_MISMATCH.value
        # B3-C5 second-pass attacker review (Session 60): strict plan binding
        # on the validate side. The previous comparison was vacuous whenever
        # the proof carried an empty plan_hash (``if proof.plan_hash and ...``
        # skipped the comparison entirely), so a resigned proof lacking its
        # plan binding passed the TOCTOU re-validation gate without any plan
        # check, even though derive refuses to mint one and verify() rejects
        # it. Fail closed on both sides: a proof without a plan identity is
        # incomplete, and any mismatch against the live canonical plan
        # identity is a binding mismatch.
        proof_plan = str(getattr(proof, "plan_hash", "") or "")
        if not proof_plan.strip():
            return False, "execution proof is missing its plan binding", RejectionCode.PROOF_INCOMPLETE.value
        if proof_plan != canonical_mission_plan_identity(mission):
            return False, "mission plan changed after proof derivation", RejectionCode.PLAN_MISMATCH.value

        # Session 73 (B3-H2): the bound canonical plan is verified, not
        # trusted. The comparison above matches the proof against the stored
        # plan_fingerprint alone, so a forged or mutated
        # progress["execution_plan"] dict (fingerprint-only stub, tampered
        # actions, stripped binding fields) whose fingerprint equals the
        # proof binding would pass this TOCTOU gate without any check of what
        # the bound plan actually contains. When a plan is bound, it is
        # reconstructed through the canonical ExecutionPlan layer: the
        # recomputed fingerprint must equal both the stored one (verified
        # inside reconstruct_execution_plan) and the proof binding. Any
        # reconstruction failure or identity divergence is PLAN_MISMATCH,
        # fail closed, before any executor is reached. Missions without a
        # bound plan (legacy slice compatibility) are unaffected.
        stored_progress = getattr(mission, "progress", None)
        stored_plan = stored_progress.get("execution_plan") if isinstance(stored_progress, dict) else None
        if isinstance(stored_plan, dict) and stored_plan:
            try:
                from security.execution_plan_runtime import reconstruct_execution_plan
                reconstructed_plan = reconstruct_execution_plan(stored_plan)
            except (PermissionError, KeyError, TypeError, ValueError) as exc:
                return False, "bound execution plan is invalid: " + str(exc), RejectionCode.PLAN_MISMATCH.value
            if reconstructed_plan.plan_fingerprint != proof_plan:
                return False, "mission plan changed after proof derivation", RejectionCode.PLAN_MISMATCH.value
        progress = getattr(mission, "progress", None)
        live_run = str((progress.get("model_run_id") if isinstance(progress, dict) else "") or ((progress.get("execution_run_id") if isinstance(progress, dict) else "")) or "")
        proof_run = str(getattr(proof, "run_id", "") or "")
        # Session 59: strict run binding. The previous comparison was vacuous
        # whenever both sides were empty; a proof without a run identity is
        # incomplete, and any mismatch against the live run — including an
        # empty live run — is a RUN_MISMATCH.
        if not proof_run.strip():
            return False, "execution proof is missing its execution run identity", RejectionCode.PROOF_INCOMPLETE.value
        if proof_run != live_run:
            return False, "execution proof belongs to another execution run", RejectionCode.RUN_MISMATCH.value
        if proof.scope_hash != _fingerprint(mission.scope_snapshot or {}):
            return False, "mission scope snapshot changed after proof derivation", RejectionCode.SCOPE_MISMATCH.value
        if str(getattr(mission.status, "value", str(mission.status))) != proof.mission_status or len(mission.transitions) != proof.lifecycle_revision:
            return False, "mission lifecycle changed after proof derivation", RejectionCode.LIFECYCLE_MISMATCH.value
        if proof.mission_status not in EXECUTION_ALLOWED_MISSION_STATUSES:
            return False, f"mission status {proof.mission_status} cannot execute tools", RejectionCode.LIFECYCLE_MISMATCH.value
        try:
            current = MissionAuthorizationSnapshot.from_dict(dict(mission.authorization_snapshot or {}))
        except (MissionAuthorizationError, KeyError, TypeError, ValueError, PermissionError):
            return False, "mission authorization snapshot invalid", RejectionCode.SNAPSHOT_INVALID.value
        if current.authorization_hash != proof.snapshot_hash or int(current.version) != proof.snapshot_version:
            return False, "mission authorization snapshot changed after proof derivation", RejectionCode.SNAPSHOT_MISMATCH.value
        if not current.is_active(at=at):
            return False, "authorization snapshot expired or not active", RejectionCode.SNAPSHOT_EXPIRED.value
        return True, "authorized", ""


__all__ = [
    "EXECUTION_ALLOWED_MISSION_STATUSES",
    "ExecutionAuthorizationProof",
    "ExecutionClass",
    "ExecutionProofError",
    "PROOF_TTL_SECONDS",
    "RejectionCode",
    "canonical_execution_fingerprint",
    "canonical_mission_plan_identity",
    "classify_snapshot_reason",
]
