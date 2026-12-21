from __future__ import annotations

"""Canonical execution boundary.

This module is the single canonical point where governed tool execution is
bound to its authorization. Every production caller reaches the tool registry
through the same sequence:

    AuthorizationDecision
        + canonical arguments
        + execution identity (mission / request / tool call)
        + Owner-minted snapshot (mission class) or AuthorizationDecision (owner-direct class)
        + plan / scope / policy / lifecycle (mission class)
        -> ExecutionAuthorizationProof.derive()
        -> ExecutionAuthorizationProof.validate_against_mission()
        -> registry final verification
        -> handler

The boundary derives and validates evidence of authorization that ALREADY
exists. It never creates, widens, or repairs authority, and model output or
external data can never supply any of its inputs. The registry remains
defense-in-depth: it independently re-verifies the proof, the execution
class, the decision binding and the live snapshot agreement.
"""

from typing import Any

from security.execution_proof import ExecutionAuthorizationProof, ExecutionClass, ExecutionProofError, RejectionCode
from security.mission_authorization import MissionAuthorizationSnapshot


class MissionExecutionBoundary:
    """Canonical boundary for mission-bound tool execution."""

    @staticmethod
    def derive(mission: Any, *, tool: str, argument: Any, decision: Any = None, tool_call_id: str = "", plan_hash: str | None = None, scope: Any = None) -> ExecutionAuthorizationProof:
        """Derive the MISSION_BOUND proof for exactly one execution.

        All bindings come from the live Mission object and the Owner-minted
        snapshot; none of them can be supplied by model output. B3-C5: the
        live execution run identity (model_run_id / execution_run_id) is
        bound into the proof, so a proof issued for one run can never be
        reused in another run.
        """
        snapshot = MissionAuthorizationSnapshot.from_dict(dict(mission.authorization_snapshot or {}))
        progress = getattr(mission, "progress", None)
        live_run = str((progress.get("model_run_id") if isinstance(progress, dict) else "") or ((progress.get("execution_run_id") if isinstance(progress, dict) else "")) or "")
        # B3-C5 second-pass attacker review (Session 57): fail closed at the
        # generation side of the cross-run contract. An empty run binding
        # makes the run comparison in validate_against_mission vacuous
        # (both sides empty), so no MISSION_BOUND proof may ever be minted
        # without a live execution run identity.
        if not live_run.strip():
            raise ExecutionProofError(
                RejectionCode.PROOF_INCOMPLETE.value,
                "mission-bound proof derivation requires a live execution run identity (model_run_id or execution_run_id)",
            )
        # Session 79 (B3-H2): the DERIVATION side of the canonical plan
        # identity is verified, not trusted. While a canonical binding exists
        # (progress["execution_plan"]) the stored binding is reconstructed
        # through the canonical ExecutionPlan layer and the RECOMPUTED
        # fingerprint is bound into the proof; an unreadable or tampered
        # binding yields the deterministic never-matching identity "" instead
        # of silently falling back to the legacy Plan fingerprint while a
        # canonical binding exists (identity mixing, INV-C4-7/8/9). The
        # validation side below has re-verified the same binding since
        # Session 73. Local import only: the canonical-layer drift guards
        # forbid module-level canonical-layer imports in this layer.
        if plan_hash is None:
            from security.execution_plan_runtime import verified_mission_plan_identity
            plan_hash = verified_mission_plan_identity(mission)
        return ExecutionAuthorizationProof.derive(
            execution_class=ExecutionClass.MISSION_BOUND.value,
            mission_id=mission.mission_id,
            request_id=mission.request_id,
            tool=tool,
            argument=argument,
            snapshot=snapshot,
            decision=decision,
            tool_call_id=tool_call_id,
            run_id=live_run,
            plan_hash=plan_hash,
            scope=scope if scope is not None else mission.scope_snapshot,
            mission_status=mission.status.value,
            lifecycle_revision=len(mission.transitions),
        )

    @staticmethod
    def validate(proof: Any, mission: Any) -> tuple[bool, str, str]:
        """Re-validate the proof against the live mission right before execution."""
        # Session 80 (B3-H2): the proof layer's own plan comparison is
        # verified, not trusted. The verified canonical plan identity is
        # recomputed here (from the bound plan's verified content) and passed
        # down, so the TOCTOU gate inside validate_against_mission compares
        # against verified content instead of the stored fingerprint string.
        # Local import only: the canonical-layer drift guards forbid
        # module-level canonical-layer imports in this layer.
        from security.execution_plan_runtime import verified_mission_plan_identity

        verified_plan_identity = verified_mission_plan_identity(mission)
        ok, reason, code = ExecutionAuthorizationProof.validate_against_mission(proof, mission, plan_identity=verified_plan_identity)
        if not ok:
            return ok, reason, code
        # Session 73 (B3-H2): the bound canonical plan is verified, not
        # trusted. validate_against_mission matches the proof against the
        # stored plan_fingerprint alone, so a forged or mutated
        # progress["execution_plan"] dict (fingerprint-only stub, tampered
        # actions, stripped binding fields) whose fingerprint equals the
        # proof binding would pass the TOCTOU re-validation gate without any
        # check of what the bound plan actually contains. The reconstruction
        # helpers existed but had no production caller on this gate. When a
        # plan is bound, it is reconstructed here through the canonical
        # ExecutionPlan layer: the recomputed fingerprint must equal both the
        # stored one (verified inside reconstruct_execution_plan) and the
        # proof binding. Any reconstruction failure or identity divergence is
        # PLAN_MISMATCH, fail closed, before any executor is reached.
        # Established rejection precedence is untouched: the guard runs only
        # after the proof gate already accepted the binding, so expiry,
        # request/run/tool-call and scope classifications keep their order.
        # Missions without a bound plan (legacy slice compatibility) and the
        # owner-direct class are unaffected.
        if str(getattr(proof, "execution_class", ExecutionClass.MISSION_BOUND.value)) != ExecutionClass.MISSION_BOUND.value:
            return ok, reason, code
        progress = getattr(mission, "progress", None)
        stored_plan = progress.get("execution_plan") if isinstance(progress, dict) else None
        if isinstance(stored_plan, dict) and stored_plan:
            try:
                from security.execution_plan_runtime import reconstruct_execution_plan
                reconstructed_plan = reconstruct_execution_plan(stored_plan)
            except (PermissionError, KeyError, TypeError, ValueError) as exc:
                return False, "bound execution plan is invalid: " + str(exc), RejectionCode.PLAN_MISMATCH.value
            if str(getattr(proof, "plan_hash", "") or "") != reconstructed_plan.plan_fingerprint:
                return False, "mission plan changed after proof derivation", RejectionCode.PLAN_MISMATCH.value
        return ok, reason, code

    @staticmethod
    def execute(mission: Any, *, tool: str, argument: Any, decision: Any = None, tool_call_id: str = "", execute: Any = None, **governed: Any) -> Any:
        """derive -> validate against live mission -> registry execution."""
        from tools.registry import execute as registry_execute
        proof = MissionExecutionBoundary.derive(mission, tool=tool, argument=argument, decision=decision, tool_call_id=tool_call_id)
        ok, reason, code = MissionExecutionBoundary.validate(proof, mission)
        if not ok:
            raise PermissionError(f"{code}: {reason}")
        return (execute or registry_execute)(tool, argument, execution_proof=proof, execution_class=ExecutionClass.MISSION_BOUND.value, mission_id=mission.mission_id, request_id=mission.request_id, **governed)


class OwnerDirectBoundary:
    """Canonical boundary for owner-authenticated non-mission execution.

    This is an explicit execution class, not an implicit "mission_bound=False"
    escape: the proof is derived from the typed AuthorizationDecision that
    authorized the execution, binds its canonical decision signature and
    policy fingerprint, and cannot exist without them.
    """

    @staticmethod
    def derive(*, tool: str, argument: Any, decision: Any, request_id: str, tool_call_id: str = "", scope_context: Any = None) -> ExecutionAuthorizationProof:
        return ExecutionAuthorizationProof.derive(
            execution_class=ExecutionClass.OWNER_DIRECT.value,
            mission_id="",
            request_id=request_id,
            tool=tool,
            argument=argument,
            snapshot=None,
            decision=decision,
            tool_call_id=tool_call_id,
            scope=scope_context,
        )

    @staticmethod
    def execute(*, tool: str, argument: Any, decision: Any, request_id: str, tool_call_id: str = "", scope_context: Any = None, execute: Any = None, **kwargs: Any) -> Any:
        from tools.registry import execute as registry_execute
        proof = OwnerDirectBoundary.derive(tool=tool, argument=argument, decision=decision, request_id=request_id, tool_call_id=tool_call_id, scope_context=scope_context)
        # Session 68: the live tool-call identity reaches the registry gate.
        return (execute or registry_execute)(tool, argument, authorization_decision=decision, scope_context=scope_context, request_id=request_id, execution_proof=proof, execution_class=ExecutionClass.OWNER_DIRECT.value, tool_call_id=tool_call_id, **kwargs)


__all__ = ["MissionExecutionBoundary", "OwnerDirectBoundary"]
