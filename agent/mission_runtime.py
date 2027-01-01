from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any, Callable
import hashlib
import json
import os
import uuid

from .mission import Mission, MissionStatus, MissionStore
from .planning import FailureClass, GoalVerification, Plan, PlanStep, RecoveryAction, RecoveryPolicy, VerificationCriterion, evidence_for
from .trajectory import EventType
from .observation import Observation
from .observation_intelligence import ObservationInterpreter, should_interpret_observation
from .hypotheses import HypothesisEngine, HypothesisState
from .strategy import StrategyState, decide as decide_strategy
from .model_protocol import ConversationTurn, NativeModel, ToolCallResult
from .provider_api import ProviderError
from .model_intelligence.context import ContextAssembler
from .model_intelligence.tool_calls import execute_bounded_parallel, validate_proposals


# Session 89 (S89): durable owner-decision evidence fingerprint ledger. The
# S88 anti-replay set is per runtime instance; with the cross-process decision
# secret pinned in the environment (the same operator action that activates
# the Session 72 durable proof ledger) the evidence fingerprint is also
# recorded in the mission SQLite store under a UNIQUE key BEFORE any mission
# mutation, so owner-decision replay after a runtime restart fails closed.
# Under the default per-process random secret the instance-local ledger
# remains the honest default (fingerprints are scoped by that secret).
_DURABLE_OWNER_DECISION_ENV = "CYBERSENTINEL_DECISION_SECRET"


def _durable_owner_decision_active() -> bool:
    return bool(os.environ.get(_DURABLE_OWNER_DECISION_ENV, "").strip())


def _durable_consume_owner_decision_fingerprint(fingerprint: str) -> None:
    import sqlite3

    try:
        from core.db import connect
        with connect() as con:
            con.execute(
                "INSERT INTO consumed_owner_decision_fingerprints (fingerprint) VALUES (?)",
                (fingerprint,),
            )
    except sqlite3.IntegrityError as exc:
        raise PermissionError("owner decision evidence replay rejected") from exc
    except Exception as exc:
        # Fail closed: an allow decision whose consumption cannot be durably
        # recorded never mutates the mission. Only IntegrityError classifies
        # as replay; every other ledger failure (sqlite errors, import
        # failures, schema drift) is an explicit rejection.
        raise PermissionError(f"owner decision durable ledger unavailable: {type(exc).__name__}") from exc


class MissionRuntime:
    """Persistent autonomous mission loop. Every slice is restart-safe and bounded."""

    def __init__(self, store: MissionStore, *, executor: Callable[[Mission, PlanStep, str], dict[str, Any]], authorizer: Callable[[Mission, PlanStep], tuple[bool, str]] | None = None, replanner: Callable[[Mission, dict[str, Any]], Plan] | None = None, verifier: Callable[[Mission], GoalVerification] | None = None, recovery_policy: RecoveryPolicy | None = None, interpreter: ObservationInterpreter | None = None, require_authorization_snapshot: bool = True, authorization_snapshot_factory: Callable[[Mission], Any] | None = None):
        self.store = store
        self.executor = executor
        self.authorizer = authorizer or self._default_authorizer
        self.replanner = replanner or self._default_replanner
        self.verifier = verifier or self._default_verifier
        self.recovery_policy = recovery_policy or RecoveryPolicy()
        self.interpreter = interpreter or ObservationInterpreter()
        self.require_authorization_snapshot = require_authorization_snapshot
        self.authorization_snapshot_factory = authorization_snapshot_factory
        # Session 88 (S88): owner decision evidence fingerprints consumed by
        # this runtime instance. A typed authorization context may unblock a
        # waiting mission exactly once per runtime: the same evidence can
        # never be replayed to unblock another mission or a later failure.
        self._consumed_owner_decision_fingerprints: set[str] = set()

    def _mission_authorization(self, mission: Mission) -> tuple[bool, str]:
        if not self.require_authorization_snapshot:
            raise RuntimeError("authorization snapshot bypass is not supported")
        try:
            from security.mission_authorization import MissionAuthorizationSnapshot
            snapshot = MissionAuthorizationSnapshot.from_dict(dict(mission.authorization_snapshot or {}))
            scope = mission.scope_snapshot if isinstance(mission.scope_snapshot, dict) else {}
            target = str(scope.get("target_id") or snapshot.target_identity)
            expected_version = int(mission.provenance.get("authorization_snapshot_version", 1))
            valid, reason = snapshot.validate_for_mission(mission_id=mission.mission_id, owner_identity=mission.owner_identity_ref, target_identity=target, version=expected_version)
            if not valid:
                return False, reason
            from security.execution_plan_runtime import validate_stored_execution_plan
            plan_ok, plan_reason = validate_stored_execution_plan(mission)
            if not plan_ok:
                return False, plan_reason
            actions = {step.action for step in mission.plan.steps if step.action != "__planning_failure__"}
            if actions - set(snapshot.allowed_actions) or actions - set(snapshot.allowed_tools) or actions.intersection(snapshot.forbidden_actions):
                return False, "mission actions or tools outside authorization snapshot"
            expected_root = str(scope.get("workspace_root", ""))
            if expected_root and str(snapshot.workspace_boundary.get("root", "")) != expected_root:
                return False, "workspace boundary mismatch"
            expected_network = set(scope.get("allowed_networks", ()))
            if expected_network != set(snapshot.network_boundary.get("allowed", ())):
                return False, "network boundary mismatch"
            expected_credentials = set(scope.get("allowed_credentials", ()))
            if expected_credentials != set(snapshot.credential_boundary.get("allowed", ())):
                return False, "credential boundary mismatch"
            return True, "authorized"
        except (KeyError, TypeError, ValueError, PermissionError) as exc:
            return False, f"authorization snapshot invalid: {type(exc).__name__}"

    @staticmethod
    def _default_authorizer(mission: Mission, step: PlanStep) -> tuple[bool, str]:
        if step.authorization_requirement and not mission.authorization_context:
            return False, "owner authorization required"
        if step.authorization_requirement:
            try:
                from security.authorization_context import AuthorizationContext
                AuthorizationContext.from_dict(dict(mission.authorization_context or {}))
            except (KeyError, TypeError, ValueError, PermissionError):
                return False, "owner authorization evidence is invalid or stale"
        if step.scope_requirement and not mission.scope_snapshot:
            return False, "scope snapshot required"
        return True, "authorized"

    def _proposal_snapshot_gate(self, mission: Mission, tool_name: str) -> tuple[bool, str, str]:
        """Deterministic MissionAuthorizationSnapshot gate for model-proposed tools.

        Model output proposes tools but can never widen this gate: membership is
        checked only against the Owner-minted mission snapshot. This gate is not
        an alternative to authorize_tool(); it runs before it. Rejections carry a
        structured RejectionCode so behavior never depends on human-readable
        message text.
        """
        from security.execution_proof import RejectionCode
        from security.mission_authorization import MissionAuthorizationError, MissionAuthorizationSnapshot
        if not (mission.authorization_snapshot or {}):
            return False, RejectionCode.SNAPSHOT_MISSING.value, "mission authorization snapshot missing"
        try:
            snapshot = MissionAuthorizationSnapshot.from_dict(dict(mission.authorization_snapshot or {}))
        except (MissionAuthorizationError, KeyError, TypeError, ValueError, PermissionError) as exc:
            return False, RejectionCode.SNAPSHOT_INVALID.value, f"authorization snapshot invalid: {type(exc).__name__}"
        if not snapshot.is_active():
            return False, RejectionCode.SNAPSHOT_EXPIRED.value, "authorization snapshot expired or not yet active"
        if tool_name in snapshot.forbidden_actions:
            return False, RejectionCode.FORBIDDEN_ACTION.value, f"tool {tool_name} is forbidden by authorization snapshot"
        if tool_name not in snapshot.allowed_tools or tool_name not in snapshot.allowed_actions:
            return False, RejectionCode.TOOL_NOT_ALLOWED.value, f"tool {tool_name} outside authorization snapshot allowlist"
        return True, "", "authorized"

    def _derive_execution_proof(self, mission: Mission, proposal: Any, argument: Any, decision: Any, plan_hash: str | None = None) -> Any:
        """Derive the deterministic ExecutionAuthorizationProof for one proposal.

        The proof is derived evidence of the authorization already granted by
        the Owner-minted snapshot and authorize_tool(). It never creates or
        widens authority, and model output can never construct one. Derivation
        is delegated to the canonical MissionExecutionBoundary so no caller
        re-implements half of the binding process. When the current derived
        ExecutionPlan is available its fingerprint is the canonical plan
        identity bound into the proof (B3-C4B section 8); otherwise the
        boundary binds the legacy Plan fingerprint unchanged.
        """
        from security.execution_boundary import MissionExecutionBoundary
        return MissionExecutionBoundary.derive(
            mission,
            tool=proposal.name,
            argument=argument,
            decision=decision.decision if decision is not None and decision.allowed else None,
            tool_call_id=proposal.tool_call_id,
            **({} if plan_hash is None else {"plan_hash": str(plan_hash)}),
        )

    def _turn_survivors(self, mission: Mission, proposals: tuple[Any, ...], run_id: str, seen: set[str]) -> list[Any]:
        """Deterministic pre-filter: proposals eligible for plan derivation.

        Only proposals with valid identity (mission, run, not already seen)
        that also pass the Owner snapshot gate enter the canonical
        ExecutionPlan derivation. Rejected proposals are handled by the
        existing per-proposal fail-closed paths and never reach execution.
        """
        survivors: list[Any] = []
        pre_seen = set(seen)
        for proposal in proposals:
            if proposal.mission_id and proposal.mission_id != mission.mission_id:
                continue
            if proposal.run_id and proposal.run_id != run_id:
                continue
            if proposal.tool_call_id in pre_seen:
                continue
            snapshot_ok, _code, _reason = self._proposal_snapshot_gate(mission, proposal.name)
            if snapshot_ok:
                pre_seen.add(proposal.tool_call_id)
                survivors.append(proposal)
        return survivors

    def _turn_execution_plan(self, mission: Mission, survivors: list[Any]) -> Any:
        """Derive and bind the canonical per-turn ExecutionPlan (B3-C4B).

        The runtime obtains ExecutionPlan objects only through the trusted
        derive_execution_plan boundary (Owner Budget intersect validated
        ActionIntents). Derivation failure fails closed for the whole turn:
        no tool executes, no empty executable plan is created, and there is
        no fallback to model tools, policy tools, registered tools, or the
        legacy Plan (INV-C4-11).
        """
        from security.execution_plan_runtime import bind_execution_plan, derive_mission_execution_plan
        plan = derive_mission_execution_plan(mission, survivors)
        bind_execution_plan(mission, plan)
        return plan

    def _reject_turn_plan_derivation(self, mission: Mission, survivors: list[Any], exc: Exception, progress: dict[str, Any]) -> None:
        """Map ExecutionPlanError at the runtime to a durable authorization denial."""
        reason = f"execution plan derivation failed closed: {type(exc).__name__}: {exc}"
        for proposal in survivors:
            mission.emit(EventType.TOOL_PROPOSED, data=proposal.to_dict())
            mission.emit(EventType.AUTHORIZATION_CHECKED, data={"tool_call_id": proposal.tool_call_id, "allowed": False, "reason": f"TOOL_NOT_ALLOWED: {reason}"})
            mission.emit(EventType.EXECUTION_REJECTED, data={"tool_call_id": proposal.tool_call_id, "code": "TOOL_NOT_ALLOWED", "reason": reason})
            progress["tool_results"].append(ToolCallResult(proposal, False, error=f"TOOL_NOT_ALLOWED: {reason}").to_dict())
        mission.error = f"TOOL_NOT_ALLOWED: {reason}"
        mission.failures.append({"class": FailureClass.AUTHORIZATION.value, "reason": reason})
        mission.transition(MissionStatus.AUTHORIZATION_BLOCKED, "model proposals cannot derive a valid ExecutionPlan; authorization denied")

    @staticmethod
    def _default_replanner(mission: Mission, observation: dict[str, Any]) -> Plan:
        step = mission.current_plan_step
        repair = PlanStep(step_id=f"repair-{mission.plan.version}-{mission.current_step + 1}", objective=f"Repair after observation: {observation.get('error', 'failure')}", action=step.action, expected_observation="successful retry", authorization_requirement=step.authorization_requirement, scope_requirement=step.scope_requirement, verification=step.verification) if step else PlanStep("repair", "recover mission", action="recover")
        return mission.plan.replan(steps=(repair,), assumptions=("previous action failed; repair strategy selected",), reason="observation invalidated prior assumption")

    @staticmethod
    def _default_verifier(mission: Mission) -> GoalVerification:
        criteria = tuple(VerificationCriterion(item["criterion_id"], item.get("description", item["criterion_id"]), item.get("check", "runtime"), item.get("required", True)) for item in mission.completion_criteria)
        evidence = tuple(evidence_for(item["criterion_id"], item.get("passed", False), item.get("source", "mission"), item.get("result", {}), provenance={"mission_id": mission.mission_id}) for item in mission.evidence)
        return GoalVerification.evaluate(mission.objective, criteria, evidence)

    def create(self, owner_request: str, objective: str, plan: Plan, **kwargs: Any) -> Mission:
        snapshot_factory = kwargs.pop("authorization_snapshot_factory", None) or self.authorization_snapshot_factory
        mission = Mission.create(owner_request, objective, plan, **kwargs)
        if mission.authorization_snapshot is None and snapshot_factory is not None:
            snapshot = snapshot_factory(mission)
            if snapshot is not None:
                mission.authorization_snapshot = snapshot.to_dict() if hasattr(snapshot, "to_dict") else dict(snapshot)
        if mission.authorization_snapshot:
            mission.provenance["authorization_snapshot_version"] = int(mission.authorization_snapshot.get("version", 1))
        mission.transition(MissionStatus.READY, "plan persisted")
        return self.store.save(mission)

    def create_from_owner_instruction(self, instruction: str, plan: Plan, *, authorization_context: Any, scope_snapshot: dict[str, Any] | None = None, owner_identity_ref: str = "", provenance: dict[str, Any] | None = None, authorization_snapshot_factory: Callable[[Mission], Any] | None = None) -> Mission:
        """Create a Mission without allowing model understanding to rewrite the Owner objective."""
        from security.authorization_context import AuthorizationContext
        if not isinstance(authorization_context, AuthorizationContext):
            raise TypeError("Owner Instruction requires typed AuthorizationContext")
        objective = str(instruction).strip()
        if not objective:
            raise ValueError("Owner Instruction cannot be empty")
        return self.create(
            objective,
            objective,
            plan,
            request_id=authorization_context.request_id,
            owner_identity_ref=owner_identity_ref or authorization_context.owner_evidence_fingerprint,
            owner_instruction=objective,
            authorization_context=authorization_context.to_dict(),
            scope_snapshot=scope_snapshot,
            policy_snapshot=authorization_context.policy_snapshot.to_dict(),
            provenance={"source": "owner_instruction", **(provenance or {})},
            authorization_snapshot_factory=authorization_snapshot_factory,
        )

    def provide_owner_decision(self, mission_id: str, *, allow: bool, authorization_context: dict[str, Any] | None = None) -> Mission:
        """Apply an Owner decision to a mission waiting for owner input.

        Session 88 (S88): the approval surface is typed-only and fail-closed.
        The legacy magic owner_decision allow default and every untyped
        payload are rejected with PermissionError BEFORE any state mutation
        or persistence: the mission stays OWNER_INPUT_REQUIRED and nothing
        is written. An allow decision requires a dict that parses as a
        fully validated typed AuthorizationContext (Owner evidence checked
        by owner_policy). The evidence fingerprint is recorded in the
        mission provenance and consumed once per runtime instance, so the
        same evidence can never be replayed to unblock a second mission or
        a later failure (anti-replay, Finding C). When the cross-process
        decision secret is pinned, the fingerprint is additionally consumed
        in the durable ledger (core/db) before any mutation, closing the
        restart-replay remnant (S89).
        """
        mission = self._load(mission_id)
        if mission.status is not MissionStatus.OWNER_INPUT_REQUIRED:
            raise ValueError("mission is not waiting for owner input")
        if not allow:
            mission.failures.append({"class": FailureClass.AUTHORIZATION.value, "reason": "owner denied action"})
            mission.transition(MissionStatus.AUTHORIZATION_BLOCKED, "owner denied")
            return self.store.save(mission)
        from security.authorization_context import AuthorizationContext
        if authorization_context is None or not isinstance(authorization_context, dict):
            raise PermissionError("owner decision allow requires typed owner authorization evidence")
        try:
            context = AuthorizationContext.from_dict(dict(authorization_context))
        except (KeyError, TypeError, ValueError, PermissionError) as exc:
            raise PermissionError(f"owner authorization evidence is invalid or stale: {type(exc).__name__}") from exc
        fingerprint = str(context.owner_evidence_fingerprint)
        if fingerprint in self._consumed_owner_decision_fingerprints:
            raise PermissionError("owner decision evidence replay rejected")
        recorded = tuple(str(item) for item in (mission.provenance or {}).get("owner_decision_fingerprints", ()))
        if fingerprint in recorded:
            raise PermissionError("owner decision evidence replay rejected")
        # S89: durable consumption (opt-in) BEFORE any mission mutation; the
        # INSERT is UNIQUE, so replay across a restart is rejected here.
        if _durable_owner_decision_active():
            _durable_consume_owner_decision_fingerprint(fingerprint)
        mission.authorization_context = dict(authorization_context)
        mission.provenance["owner_decision_fingerprints"] = sorted(set(recorded) | {fingerprint})
        mission.provenance["owner_decision_source"] = "typed_authorization_context"
        self._consumed_owner_decision_fingerprints.add(fingerprint)
        mission.transition(MissionStatus.READY, "owner allowed action")
        return self.store.save(mission)

    def _load(self, mission_id: str) -> Mission:
        mission = self.store.load(mission_id)
        if mission is None:
            raise KeyError("unknown_mission")
        return mission

    def _interpret_observation(self, mission: Mission, step: PlanStep, observation: dict[str, Any], *, success: bool):
        previous = mission.observations[-2] if len(mission.observations) > 1 else None
        if not should_interpret_observation(observation, previous=previous):
            return None
        proposal = self.interpreter.interpret(
            mission=mission.to_dict(),
            plan=mission.plan.to_dict(),
            current_step=step.to_dict(),
            action=step.action,
            observation=observation,
            evidence=mission.evidence,
            hypothesis_state=mission.hypotheses,
            knowledge_context=mission.knowledge_context,
            conversation_context=(),
        )
        engine = HypothesisEngine(HypothesisState.from_dict(item) for item in mission.hypotheses)
        hypothesis_updates = engine.apply(proposal, goal_verified=False, deterministic_validation=False)
        mission.hypotheses = engine.snapshot()
        if proposal.new_evidence:
            for item in proposal.new_evidence:
                normalized = dict(item)
                normalized.setdefault("criterion_id", str(normalized.get("evidence_id") or proposal.observation_id))
                normalized.setdefault("passed", True)
                normalized.setdefault("source", "observation_interpreter")
                normalized.setdefault("result", dict(item))
                normalized.setdefault("provenance", {"mission_id": mission.mission_id, "observation_id": proposal.observation_id, "authority": None})
                mission.evidence.append(normalized)
        mission.knowledge_context = list(mission.knowledge_context)
        mission.interpretations.append(proposal.to_dict())
        mission.emit(EventType.OBSERVATION_INTERPRETED, step_id=step.step_id, data=proposal.to_dict())
        if hypothesis_updates:
            mission.emit(EventType.HYPOTHESIS_UPDATED, step_id=step.step_id, data={"updates": hypothesis_updates})
        scope_blocked = False
        target = observation.get("target")
        allowed_targets = (mission.scope_snapshot or {}).get("allowed_targets") if isinstance(mission.scope_snapshot, dict) else None
        if target and isinstance(allowed_targets, (list, tuple, set)) and str(target) not in {str(item) for item in allowed_targets}:
            scope_blocked = True
        decision = decide_strategy(proposal, action_success=success, scope_blocked=scope_blocked)
        mission.strategy_decisions.append(decision.to_dict())
        strategy = StrategyState.from_dict(mission.strategy_state, objective=mission.objective)
        if decision.next_strategy:
            strategy.current_strategy = decision.next_strategy
            strategy.version += 1
        strategy.known_facts.extend(proposal.facts)
        strategy.unknowns.extend(proposal.unknowns)
        strategy.required_evidence.extend(proposal.required_next_evidence)
        mission.strategy_state = strategy.to_dict()
        mission.emit(EventType.STRATEGY_DECIDED, step_id=step.step_id, data=decision.to_dict())
        return decision

    def reconcile_in_flight(self, mission_id: str, *, executed: bool, observation: dict[str, Any] | None = None) -> Mission:
        """Resolve an ambiguous external side effect without silently replaying it.

        ``executed=True`` records the external receipt as completed.  ``False`` records that reconciliation found no side effect and permits one safe
        retry.  The runtime never infers either outcome from a process crash.
        """
        mission = self._load(mission_id)
        checkpoint = dict(mission.checkpoint or {})
        checkpoint_status = checkpoint.get("status")
        if checkpoint_status not in {"in_flight", "in_flight_parallel"}:
            raise ValueError("mission has no in-flight action requiring reconciliation")
        if checkpoint_status == "in_flight_parallel":
            ambiguous_ids = [str(item) for item in checkpoint.get("ambiguous_tool_call_ids", checkpoint.get("tool_call_ids", []))]
            if not ambiguous_ids:
                raise ValueError("parallel checkpoint has no ambiguous tool calls")
            if executed:
                base_observation = dict(observation or {"success": True, "source": "external_reconciliation"})
                base_observation.setdefault("success", True)
                for tool_call_id in ambiguous_ids:
                    result = {**base_observation, "tool_call_id": tool_call_id, "type": "reconciled_observation"}
                    mission.record_observation(result)
                    mission.record_action(tool_call_id, str(checkpoint.get("step_id", "")), "completed", result)
                    mission.evidence.append({"criterion_id": result.get("criterion_id", str(checkpoint.get("step_id", ""))), "passed": bool(result.get("success")), "source": result.get("source", "external_reconciliation"), "result": result, "provenance": {"mission_id": mission.mission_id, "tool_call_id": tool_call_id, "reconciled": True}})
                mission.checkpoint = {**checkpoint, "status": "completed", "reconciled": True}
                mission.current_step += 1
                mission.transition(MissionStatus.READY, "parallel in-flight actions reconciled as executed", tool_call_ids=ambiguous_ids)
            else:
                mission.checkpoint = {**checkpoint, "status": "reconciled_not_executed", "reconciled": True}
                mission.transition(MissionStatus.READY, "parallel in-flight actions reconciled as not executed", tool_call_ids=ambiguous_ids)
            return self.store.save(mission)
        action_id = str(checkpoint.get("action_id", ""))
        step_id = str(checkpoint.get("step_id", ""))
        if executed:
            result = dict(observation or {"success": True, "source": "external_reconciliation"})
            result.setdefault("success", True)
            result.update({"action_id": action_id, "step_id": step_id, "type": "reconciled_observation"})
            mission.record_observation(result)
            mission.record_action(action_id, step_id, "completed", result)
            mission.checkpoint = {**checkpoint, "status": "completed", "reconciled": True}
            mission.evidence.append({"criterion_id": result.get("criterion_id", step_id), "passed": True, "source": result.get("source", "external_reconciliation"), "result": result, "provenance": {"mission_id": mission.mission_id, "action_id": action_id, "reconciled": True}})
            mission.current_step += 1
            mission.transition(MissionStatus.READY, "in-flight action reconciled as executed", action_id=action_id)
        else:
            mission.checkpoint = {**checkpoint, "status": "reconciled_not_executed", "reconciled": True}
            mission.transition(MissionStatus.READY, "in-flight action reconciled as not executed", action_id=action_id)
        return self.store.save(mission)

    def run_model_loop(self, mission_id: str, model: NativeModel, *, tools: list[dict[str, Any]], run_id: str = "", max_turns: int = 20) -> Mission:
        """Run a real model/tool/observation loop for a durable mission."""
        from security.authorization import authorize_tool
        from security.authorization_context import AuthorizationContext
        from security.execution_proof import ExecutionAuthorizationProof
        from tools.registry import execute as execute_tool

        mission = self._load(mission_id)
        if mission.is_terminal:
            return mission
        if (mission.checkpoint or {}).get("status") in {"in_flight", "in_flight_parallel"}:
            mission.error = "in-flight native tool outcome is unknown; reconciliation required"
            mission.transition(MissionStatus.RECOVERY_REQUIRED, mission.error)
            return self.store.save(mission)
        authorization_ok, authorization_reason = self._mission_authorization(mission)
        if not authorization_ok:
            from security.execution_proof import classify_snapshot_reason
            code = classify_snapshot_reason(authorization_reason).value
            mission.error = f"{code}: {authorization_reason}"
            mission.failures.append({"class": FailureClass.AUTHORIZATION.value, "reason": authorization_reason})
            mission.emit(EventType.EXECUTION_REJECTED, data={"code": code, "reason": authorization_reason})
            mission.transition(MissionStatus.AUTHORIZATION_BLOCKED, authorization_reason)
            return self.store.save(mission)
        run_id = run_id or str(mission.progress.get("model_run_id") or hashlib.sha256((mission.mission_id + mission.request_id).encode()).hexdigest()[:20])
        mission.progress["model_run_id"] = run_id
        progress = mission.progress.setdefault("model_loop", {"turns": [], "tool_results": [], "seen_call_ids": []})
        seen = set(str(item) for item in progress.setdefault("seen_call_ids", []))
        auth_context = None
        if mission.authorization_context:
            try:
                auth_context = AuthorizationContext.from_dict(dict(mission.authorization_context))
            except (KeyError, TypeError, ValueError, PermissionError):
                auth_context = None

        for _ in range(max_turns):
            turn_id = f"{run_id}:turn:{len(progress['turns']) + 1}"
            current_step = mission.current_plan_step
            assembled = ContextAssembler().build(mission, tool_results=progress.get("tool_results", ()), tools=tools)
            progress["last_context_hash"] = assembled.context_hash
            progress["context_compaction"] = {
                "compacted": assembled.compacted,
                "compacted_items": assembled.compacted_items,
                "owner_objective": mission.objective,
                "mission_id": mission.mission_id,
                "scope_snapshot": mission.scope_snapshot,
                "authorization_context": mission.authorization_context,
                "evidence_provenance": [item.get("provenance", {}) for item in mission.evidence],
                "tool_call_ids": [item.get("tool_call_id", "") for item in progress.get("tool_results", ())],
            }
            messages = assembled.messages
            try:
                turn = model.complete(messages, tools, mission_id=mission.mission_id, run_id=run_id, turn_id=turn_id, plan_version=mission.plan.version)
            except ProviderError as exc:
                kind = getattr(exc, "kind", "PROVIDER_FAILURE")
                failure = {"class": FailureClass.PROVIDER.value, "kind": str(kind), "reason": str(exc), "turn_id": turn_id, "run_id": run_id}
                mission.failures.append(failure)
                mission.progress.setdefault("model_failures", []).append(failure)
                mission.emit(EventType.FAILURE_DETECTED, data=failure)
                mission.error = f"model provider failure: {kind}"
                mission.retry_count += 1
                action = self.recovery_policy.action_for(FailureClass.PROVIDER, mission.retry_count - 1)
                mission.emit(EventType.FAILURE_DIAGNOSED, data={"class": FailureClass.PROVIDER.value, "kind": str(kind), "recovery": action.value})
                if action is RecoveryAction.RETRY:
                    mission.transition(MissionStatus.READY, "provider failure; bounded retry selected")
                elif action is RecoveryAction.REPLAN:
                    mission.transition(MissionStatus.REPLANNING, "provider failure; replan selected")
                else:
                    mission.transition(MissionStatus.FAILED_RETRY_EXHAUSTED, mission.error)
                self.store.save(mission)
                if mission.is_terminal:
                    return mission
                continue
            if auth_context is not None and turn.tool_calls:
                from dataclasses import replace as replace_dataclass
                turn = replace_dataclass(turn, tool_calls=tuple(
                    replace_dataclass(
                        proposal,
                        request_id=mission.request_id,
                        authorization_context_id=auth_context.owner_evidence_fingerprint,
                        scope_snapshot_id=auth_context.scope_snapshot.snapshot_id if auth_context.scope_snapshot else "",
                    )
                    for proposal in turn.tool_calls
                ))
            progress["turns"].append(turn.to_dict())
            mission.emit(EventType.MODEL_TURN, data={"turn_id": turn.turn_id, "provider": turn.provider, "model": turn.model, "tool_call_count": len(turn.tool_calls), "finish_reason": turn.finish_reason})
            if not turn.tool_calls:
                progress["last_model_content"] = turn.content
                progress["last_model_finish_reason"] = turn.finish_reason
                verification = self.verifier(mission)
                mission.verification_state = {"verified": verification.verified, "missing_criteria": list(verification.missing_criteria), "evidence_count": len(verification.evidence)}
                if verification.verified:
                    mission.transition(MissionStatus.GOAL_COMPLETED, "model final accepted with deterministic evidence", verification=mission.verification_state)
                    mission.emit(EventType.GOAL_VERIFIED, data=mission.verification_state)
                    mission.emit(EventType.MISSION_COMPLETED, data={"verification": mission.verification_state, "model_final": turn.content})
                else:
                    mission.error = "model final lacked deterministic goal evidence"
                    mission.transition(MissionStatus.READY, mission.error)
                return self.store.save(mission)
            plan = None
            if turn.tool_calls:
                # B3-C4B: model proposals become executable only by deriving
                # the canonical ExecutionPlan (Owner Budget intersect
                # validated ActionIntents) and executing against it.
                survivors = self._turn_survivors(mission, turn.tool_calls, run_id, seen)
                if survivors:
                    try:
                        plan = self._turn_execution_plan(mission, survivors)
                    except Exception as exc:
                        self._reject_turn_plan_derivation(mission, survivors, exc, progress)
                        return self.store.save(mission)
            if len(turn.tool_calls) > 1:
                self._run_parallel_model_calls(mission, turn.tool_calls, auth_context=auth_context, run_id=run_id, current_step=current_step, progress=progress, seen=seen, plan=plan)
                self.store.save(mission)
                if mission.is_terminal:
                    return mission
                continue
            for proposal in turn.tool_calls:
                if proposal.mission_id and proposal.mission_id != mission.mission_id:
                    result = ToolCallResult(proposal, False, error="tool call belongs to another mission")
                elif proposal.run_id and proposal.run_id != run_id:
                    result = ToolCallResult(proposal, False, error="tool call belongs to another run")
                elif proposal.tool_call_id in seen:
                    result = ToolCallResult(proposal, False, error="duplicate tool call rejected; prior result is authoritative")
                else:
                    seen.add(proposal.tool_call_id)
                    progress["seen_call_ids"].append(proposal.tool_call_id)
                    argument = proposal.arguments.get("query") if isinstance(proposal.arguments, dict) else None
                    snapshot_ok, snapshot_code, snapshot_reason = self._proposal_snapshot_gate(mission, proposal.name)
                    if not snapshot_ok:
                        mission.emit(EventType.TOOL_PROPOSED, data=proposal.to_dict())
                        mission.emit(EventType.AUTHORIZATION_CHECKED, data={"tool_call_id": proposal.tool_call_id, "allowed": False, "reason": f"{snapshot_code}: {snapshot_reason}"})
                        mission.emit(EventType.EXECUTION_REJECTED, data={"tool_call_id": proposal.tool_call_id, "code": snapshot_code, "reason": snapshot_reason})
                        result = ToolCallResult(proposal, False, error=f"{snapshot_code}: {snapshot_reason}")
                        progress["tool_results"].append(result.to_dict())
                        continue
                    if plan is not None:
                        from security.execution_plan_runtime import gate_action_against_plan, proposal_action_identity
                        gate_ok, gate_code, gate_reason = gate_action_against_plan(plan, action_id=proposal_action_identity(proposal), tool_name=proposal.name, arguments=proposal.arguments if isinstance(proposal.arguments, dict) else {})
                        if not gate_ok:
                            mission.emit(EventType.TOOL_PROPOSED, data=proposal.to_dict())
                            mission.emit(EventType.AUTHORIZATION_CHECKED, data={"tool_call_id": proposal.tool_call_id, "allowed": False, "reason": f"{gate_code}: {gate_reason}"})
                            mission.emit(EventType.EXECUTION_REJECTED, data={"tool_call_id": proposal.tool_call_id, "code": gate_code, "reason": gate_reason})
                            result = ToolCallResult(proposal, False, error=f"{gate_code}: {gate_reason}")
                            progress["tool_results"].append(result.to_dict())
                            continue
                    decision = authorize_tool([proposal.name, argument], context=auth_context)
                    mission.emit(EventType.TOOL_PROPOSED, data=proposal.to_dict())
                    mission.emit(EventType.AUTHORIZATION_CHECKED, data={"tool_call_id": proposal.tool_call_id, "allowed": decision.allowed, "reason": decision.reason})
                    if not decision.allowed:
                        result = ToolCallResult(proposal, False, error=decision.reason)
                    else:
                        result = ToolCallResult(proposal, False)
                        try:
                            proof = self._derive_execution_proof(mission, proposal, argument, decision, plan_hash=plan.plan_fingerprint if plan is not None else None)
                            mission.emit(EventType.PROOF_CREATED, data={"tool_call_id": proposal.tool_call_id, "proof_fingerprint": proof.proof_fingerprint, "snapshot_hash": proof.snapshot_hash, "plan_hash": proof.plan_hash})
                        except Exception as exc:
                            mission.emit(EventType.EXECUTION_REJECTED, data={"tool_call_id": proposal.tool_call_id, "code": "PROOF_INVALID", "reason": f"execution proof derivation failed: {type(exc).__name__}"})
                            result = ToolCallResult(proposal, False, error=f"PROOF_INVALID: execution proof derivation failed: {type(exc).__name__}")
                            proof = None
                        if proof is None:
                            progress["tool_results"].append(result.to_dict())
                            continue
                        try:
                            # Session 73 (B3-H2): the live gate is the canonical boundary, which
                            # additionally reconstructs the bound ExecutionPlan (verified, not
                            # trusted) before accepting the proof verdict.
                            from security.execution_boundary import MissionExecutionBoundary
                            proof_ok, proof_reason, proof_code = MissionExecutionBoundary.validate(proof, mission)
                            mission.emit(EventType.PROOF_VERIFIED, data={"tool_call_id": proposal.tool_call_id, "allowed": proof_ok, "reason": proof_reason})
                            if not proof_ok:
                                mission.emit(EventType.EXECUTION_REJECTED, data={"tool_call_id": proposal.tool_call_id, "code": proof_code, "reason": proof_reason})
                                result = ToolCallResult(proposal, False, error=f"{proof_code}: {proof_reason}")
                            else:
                                mission.checkpoint = {"status": "in_flight", "tool_call_id": proposal.tool_call_id, "action_id": proposal.action_id, "step_id": proposal.step_id, "run_id": run_id}
                                self.store.save(mission)
                                raw = execute_tool(proposal.name, argument, authorization_decision=decision.decision, scope_context=mission.scope_snapshot, request_id=mission.request_id, mission_id=mission.mission_id, execution_proof=proof, execution_run_id=run_id)
                                observation = dict(raw or {})
                                observation.update({"type": "tool_observation", "action_id": proposal.action_id, "step_id": proposal.step_id, "mission_id": mission.mission_id, "tool_call_id": proposal.tool_call_id})
                                mission.record_observation(observation)
                                if current_step is not None:
                                    self._interpret_observation(mission, current_step, observation, success=bool(observation.get("success", observation.get("ok", True))))
                                if bool(observation.get("success", observation.get("ok", True))):
                                    criterion_id = observation.get("criterion_id") or (mission.completion_criteria[0].get("criterion_id") if mission.completion_criteria else None) or proposal.step_id or proposal.name
                                    mission.evidence.append({"criterion_id": criterion_id, "passed": True, "source": observation.get("source", proposal.name), "result": observation, "provenance": {"mission_id": mission.mission_id, "tool_call_id": proposal.tool_call_id}})
                                mission.record_action(proposal.action_id or proposal.tool_call_id, proposal.step_id or proposal.name, "completed", observation)
                                mission.checkpoint = {"status": "completed", "tool_call_id": proposal.tool_call_id, "action_id": proposal.action_id, "step_id": proposal.step_id, "run_id": run_id}
                                result = ToolCallResult(proposal, True, result=observation)
                        except Exception as exc:
                            mission.error = f"native tool outcome is ambiguous: {type(exc).__name__}"
                            mission.transition(MissionStatus.RECOVERY_REQUIRED, mission.error)
                            return self.store.save(mission)
                progress["tool_results"].append(result.to_dict())
            self.store.save(mission)
        mission.error = "model turn budget exhausted"
        mission.transition(MissionStatus.FAILED_RETRY_EXHAUSTED, mission.error)
        return self.store.save(mission)

    def _run_parallel_model_calls(self, mission: Mission, proposals: tuple[Any, ...], *, auth_context: Any, run_id: str, current_step: Any, progress: dict[str, Any], seen: set[str], plan: Any = None) -> None:
        """Authorize and execute independent proposals concurrently, then fold results deterministically.

        B3-C4B: the parallel path obeys exactly the same canonical
        ExecutionPlan gate as the serial path. Every executed proposal maps
        to a concrete action of the current derived plan (identity, tool and
        canonical arguments); there is no parallel bypass (INV-C4-10).
        """
        from security.authorization import authorize_tool
        from security.execution_proof import ExecutionAuthorizationProof
        from tools.registry import execute as execute_tool
        identity_errors = set(validate_proposals(proposals, mission_id=mission.mission_id, run_id=run_id, seen_call_ids=seen))
        authorized: list[tuple[Any, Any, Any, Any]] = []
        results: list[ToolCallResult] = []
        for proposal in proposals:
            mission.emit(EventType.TOOL_PROPOSED, data=proposal.to_dict())
            if any(proposal.tool_call_id == error.split(":", 1)[0] for error in identity_errors) or proposal.tool_call_id in seen:
                results.append(ToolCallResult(proposal, False, error="invalid, stale, or duplicate tool call"))
                continue
            seen.add(proposal.tool_call_id)
            progress["seen_call_ids"].append(proposal.tool_call_id)
            argument = proposal.arguments.get("query") if isinstance(proposal.arguments, dict) else None
            snapshot_ok, snapshot_code, snapshot_reason = self._proposal_snapshot_gate(mission, proposal.name)
            if not snapshot_ok:
                mission.emit(EventType.AUTHORIZATION_CHECKED, data={"tool_call_id": proposal.tool_call_id, "allowed": False, "reason": f"{snapshot_code}: {snapshot_reason}"})
                mission.emit(EventType.EXECUTION_REJECTED, data={"tool_call_id": proposal.tool_call_id, "code": snapshot_code, "reason": snapshot_reason})
                results.append(ToolCallResult(proposal, False, error=f"{snapshot_code}: {snapshot_reason}"))
                continue
            if plan is not None:
                from security.execution_plan_runtime import gate_action_against_plan, proposal_action_identity
                gate_ok, gate_code, gate_reason = gate_action_against_plan(plan, action_id=proposal_action_identity(proposal), tool_name=proposal.name, arguments=proposal.arguments if isinstance(proposal.arguments, dict) else {})
                if not gate_ok:
                    mission.emit(EventType.AUTHORIZATION_CHECKED, data={"tool_call_id": proposal.tool_call_id, "allowed": False, "reason": f"{gate_code}: {gate_reason}"})
                    mission.emit(EventType.EXECUTION_REJECTED, data={"tool_call_id": proposal.tool_call_id, "code": gate_code, "reason": gate_reason})
                    results.append(ToolCallResult(proposal, False, error=f"{gate_code}: {gate_reason}"))
                    continue
            decision = authorize_tool([proposal.name, argument], context=auth_context)
            mission.emit(EventType.AUTHORIZATION_CHECKED, data={"tool_call_id": proposal.tool_call_id, "allowed": decision.allowed, "reason": decision.reason})
            if decision.allowed:
                try:
                    proof = self._derive_execution_proof(mission, proposal, argument, decision, plan_hash=plan.plan_fingerprint if plan is not None else None)
                    mission.emit(EventType.PROOF_CREATED, data={"tool_call_id": proposal.tool_call_id, "proof_fingerprint": proof.proof_fingerprint, "snapshot_hash": proof.snapshot_hash, "plan_hash": proof.plan_hash})
                    authorized.append((proposal, argument, decision, proof))
                except Exception as exc:
                    mission.emit(EventType.EXECUTION_REJECTED, data={"tool_call_id": proposal.tool_call_id, "code": "PROOF_INVALID", "reason": f"execution proof derivation failed: {type(exc).__name__}"})
                    results.append(ToolCallResult(proposal, False, error=f"PROOF_INVALID: execution proof derivation failed: {type(exc).__name__}"))
            else:
                results.append(ToolCallResult(proposal, False, error=decision.reason))
        mission.checkpoint = {"status": "in_flight_parallel", "tool_call_ids": [item[0].tool_call_id for item in authorized], "run_id": run_id}
        self.store.save(mission)
        def execute_one(item: tuple[Any, Any, Any, Any]) -> dict[str, Any]:
            proposal, argument, decision, proof = item
            # Session 73 (B3-H2): the live gate is the canonical boundary, which
            # additionally reconstructs the bound ExecutionPlan (verified, not
            # trusted) before accepting the proof verdict.
            from security.execution_boundary import MissionExecutionBoundary
            proof_ok, proof_reason, proof_code = MissionExecutionBoundary.validate(proof, mission)
            if not proof_ok:
                return {"proof_ok": False, "proof_code": proof_code, "proof_reason": proof_reason, "raw": None}
            try:
                return {"proof_ok": True, "proof_code": "", "proof_reason": proof_reason, "raw": dict(execute_tool(proposal.name, argument, authorization_decision=decision.decision, scope_context=mission.scope_snapshot, request_id=mission.request_id, mission_id=mission.mission_id, execution_proof=proof, execution_run_id=run_id) or {})}
            except Exception as exc:
                # An exception after dispatch cannot prove that the external side effect did not happen.
                # Preserve ambiguity so recovery cannot blindly replay this proposal.
                return {"proof_ok": True, "proof_code": "", "proof_reason": proof_reason, "_ambiguous": True, "error": str(exc), "failure_class": FailureClass.UNKNOWN.value, "exception": type(exc).__name__}
        raw_results = execute_bounded_parallel(authorized, execute_one, max_workers=min(4, max(1, len(authorized))))
        ambiguous: list[tuple[Any, dict[str, Any]]] = []
        for item, raw in zip(authorized, raw_results):
            if raw.get("_ambiguous"):
                ambiguous.append((item[0], raw))
                continue
            proposal = item[0]
            proof_ok = bool(raw.get("proof_ok"))
            mission.emit(EventType.PROOF_VERIFIED, data={"tool_call_id": proposal.tool_call_id, "allowed": proof_ok, "reason": str(raw.get("proof_reason", ""))})
            if not proof_ok:
                mission.emit(EventType.EXECUTION_REJECTED, data={"tool_call_id": proposal.tool_call_id, "code": raw.get("proof_code"), "reason": raw.get("proof_reason")})
                results.append(ToolCallResult(proposal, False, error=f"{raw.get('proof_code')}: {raw.get('proof_reason')}"))
                continue
            observation = dict(raw.get("raw") or {})
            observation.update({"type": "tool_observation", "action_id": proposal.action_id, "step_id": proposal.step_id, "mission_id": mission.mission_id, "tool_call_id": proposal.tool_call_id})
            mission.record_observation(observation)
            success = bool(observation.get("success", observation.get("ok", True)))
            if current_step is not None:
                self._interpret_observation(mission, current_step, observation, success=success)
            if success:
                criterion_id = observation.get("criterion_id") or (mission.completion_criteria[0].get("criterion_id") if mission.completion_criteria else None) or proposal.step_id or proposal.name
                mission.evidence.append({"criterion_id": criterion_id, "passed": True, "source": observation.get("source", proposal.name), "result": observation, "provenance": {"mission_id": mission.mission_id, "tool_call_id": proposal.tool_call_id}})
            mission.record_action(proposal.action_id or proposal.tool_call_id, proposal.step_id or proposal.name, "completed" if success else "failed", observation)
            results.append(ToolCallResult(proposal, success, result=observation, error=str(observation.get("error", ""))))
        progress["tool_results"].extend(result.to_dict() for result in results)
        if ambiguous:
            ambiguous_ids = [proposal.tool_call_id for proposal, _ in ambiguous]
            mission.error = "parallel tool outcome is ambiguous; reconciliation required"
            mission.failures.append({"class": FailureClass.UNKNOWN.value, "reason": mission.error, "tool_call_ids": ambiguous_ids})
            mission.emit(EventType.FAILURE_DIAGNOSED, data={"class": FailureClass.UNKNOWN.value, "reason": mission.error, "recovery": "reconciliation_required", "tool_call_ids": ambiguous_ids})
            mission.checkpoint = {
                "status": "in_flight_parallel",
                "tool_call_ids": [item[0].tool_call_id for item in authorized],
                "ambiguous_tool_call_ids": ambiguous_ids,
                "run_id": run_id,
            }
            mission.transition(MissionStatus.RECOVERY_REQUIRED, mission.error)
            return
        mission.checkpoint = {"status": "completed", "tool_call_ids": [item[0].tool_call_id for item in authorized], "run_id": run_id}

    def _reject_action_outside_canonical_plan(self, mission: Mission, step: PlanStep, action_id: str, code: str, reason: str, failure_class: FailureClass) -> Mission:
        """B3-H2/H3 deterministic rejection without execution.

        The action is not part of the derived canonical ExecutionPlan, so
        the executor is never called and no tool handler runs
        (handler_calls == 0). The rejection flows through the same bounded
        recovery machinery as any other action failure: the Owner objective
        can never change, a replan drops the stale canonical binding, and
        the retry budget stays enforced (LOGIC/COMPILATION/TEST_FAILURE ->
        bounded replan, AUTHORIZATION -> owner input, exhausted ->
        FAILED_RETRY_EXHAUSTED).
        """
        mission.error = f"{code}: {reason}"
        mission.failures.append({"class": failure_class.value, "reason": mission.error, "step_id": step.step_id, "action_id": action_id})
        mission.emit(EventType.EXECUTION_REJECTED, step_id=step.step_id, data={"code": code, "reason": reason, "action_id": action_id})
        mission.emit(EventType.FAILURE_DETECTED, step_id=step.step_id, data={"class": failure_class.value, "reason": mission.error, "code": code})
        mission.retry_count += 1
        action = self.recovery_policy.action_for(failure_class, mission.retry_count - 1)
        mission.emit(EventType.FAILURE_DIAGNOSED, step_id=step.step_id, data={"class": failure_class.value, "recovery": action.value})
        if action is RecoveryAction.OWNER_INPUT_REQUIRED:
            mission.transition(MissionStatus.OWNER_INPUT_REQUIRED, "canonical execution plan rejection requires owner input")
        elif action is RecoveryAction.SCOPE_BLOCKED:
            mission.transition(MissionStatus.SCOPE_BLOCKED, "scope blocked")
        elif action is RecoveryAction.RESOURCE_BLOCKED:
            mission.transition(MissionStatus.RESOURCE_BLOCKED, "resource blocked")
        elif action is RecoveryAction.REPLAN:
            mission.transition(MissionStatus.REPLANNING, "action rejected by the canonical execution plan")
            mission.emit(EventType.REPLAN_TRIGGERED, step_id=step.step_id, data={"reason": mission.error, "code": code})
            new_plan = self.replanner(mission, {"type": "execution_rejected", "success": False, "error": mission.error, "code": code, "action_id": action_id, "step_id": step.step_id})
            if new_plan.objective != mission.objective:
                mission.error = "replanner attempted to change Owner objective"
                mission.transition(MissionStatus.SAFETY_BLOCKED, mission.error)
                return self.store.save(mission)
            mission.replan_history.append({"from_version": mission.plan.version, "to_version": new_plan.version, "reason": mission.error, "trigger": {"code": code, "action_id": action_id}})
            mission.plan_history.append({"version": new_plan.version, "fingerprint": new_plan.fingerprint, "reason": mission.error})
            mission.emit(EventType.PLAN_REVISED, data={"version": new_plan.version, "fingerprint": new_plan.fingerprint, "reason": mission.error})
            mission.plan = new_plan
            mission.progress.pop("execution_plan", None)  # B3-C5-A: replan drops the stale canonical binding; proofs bound to the previous canonical identity fail closed
            mission.current_step = 0
            mission.retry_count = 0
            mission.transition(MissionStatus.READY, "new plan persisted", plan_version=new_plan.version)
        elif action is RecoveryAction.RETRY:
            mission.transition(MissionStatus.READY, "bounded retry selected")
        else:
            mission.transition(MissionStatus.FAILED_RETRY_EXHAUSTED, "recovery budget exhausted")
        return self.store.save(mission)

    def run_slice(self, mission_id: str) -> Mission:
        mission = self._load(mission_id)
        if mission.is_terminal:
            return mission
        authorization_ok, authorization_reason = self._mission_authorization(mission)
        if not authorization_ok:
            mission.error = authorization_reason
            mission.failures.append({"class": FailureClass.AUTHORIZATION.value, "reason": authorization_reason})
            mission.transition(MissionStatus.AUTHORIZATION_BLOCKED, authorization_reason)
            return self.store.save(mission)
        if (mission.checkpoint or {}).get("status") == "in_flight":
            action_id = str(mission.checkpoint.get("action_id", ""))
            mission.error = "in-flight action outcome is unknown; reconciliation required"
            mission.failures.append({"class": FailureClass.UNKNOWN.value, "reason": mission.error, "action_id": action_id})
            mission.emit(EventType.FAILURE_DIAGNOSED, step_id=str(mission.checkpoint.get("step_id", "")), data={"class": FailureClass.UNKNOWN.value, "reason": mission.error, "recovery": "reconciliation_required", "action_id": action_id})
            mission.transition(MissionStatus.RECOVERY_REQUIRED, mission.error, action_id=action_id)
            return self.store.save(mission)
        if mission.iteration_count >= mission.max_iterations:
            mission.error = "iteration budget exhausted"
            mission.emit(EventType.FAILURE_DETECTED, data={"class": FailureClass.RESOURCE.value, "reason": mission.error})
            mission.transition(MissionStatus.FAILED_RETRY_EXHAUSTED, mission.error)
            return self.store.save(mission)
        mission.iteration_count += 1
        if mission.current_step >= len(mission.plan.steps):
            mission.transition(MissionStatus.VERIFYING, "all plan steps observed")
            mission.emit(EventType.GOAL_VERIFICATION_STARTED)
            verification = self.verifier(mission)
            mission.verification_state = {"verified": verification.verified, "missing_criteria": list(verification.missing_criteria), "evidence_count": len(verification.evidence)}
            if verification.verified:
                mission.emit(EventType.GOAL_VERIFIED, data={"evidence_count": len(verification.evidence)})
                mission.transition(MissionStatus.GOAL_COMPLETED, "required verification evidence present", verification=mission.verification_state)
                mission.emit(EventType.MISSION_COMPLETED, data={"verification": mission.verification_state})
            else:
                mission.transition(MissionStatus.RUNNING, "required verification evidence missing")
            return self.store.save(mission)

        step = mission.current_plan_step
        action_id = f"{mission.mission_id}:{mission.plan.version}:{step.step_id}:{mission.current_step}"
        mission.emit(EventType.STEP_SELECTED, step_id=step.step_id, data={"action_id": action_id, "plan_version": mission.plan.version})
        signatures = mission.progress.setdefault("loop_signatures", {})
        signature = hashlib.sha256(json.dumps({"plan": mission.plan.fingerprint, "step": step.step_id, "action": step.action}, sort_keys=True).encode()).hexdigest()
        signatures[signature] = int(signatures.get(signature, 0)) + 1
        if signatures[signature] > 3:
            mission.error = "dead loop detected: repeated plan and action"
            mission.emit(EventType.FAILURE_DIAGNOSED, step_id=step.step_id, data={"class": FailureClass.LOGIC.value, "reason": mission.error})
            mission.transition(MissionStatus.FAILED_RETRY_EXHAUSTED, mission.error)
            return self.store.save(mission)
        if any(item.get("action_id") == action_id and item.get("status") == "completed" for item in mission.action_history):
            mission.current_step += 1
            mission.transition(MissionStatus.READY, "idempotent action already completed")
            return self.store.save(mission)

        # B3-C5-A/B (B3-H2, B3-H3): the legacy slice path executes only
        # through the canonical typed ExecutionPlan derived from the Owner
        # budget (reconstructed from the Owner-minted snapshot) intersected
        # with the validated current legacy step. The legacy Plan/PlanStep is
        # a compatibility representation: any step that is not part of the
        # derived canonical plan is deterministically rejected BEFORE the
        # executor is called (no Owner -> Legacy Plan -> Handler path).
        from security.execution_plan_runtime import ExecutionPlanRuntimeError, bind_execution_plan, gate_action_against_plan, legacy_step_execution_plan, reconstruct_execution_plan, registered_owner_budget_from_snapshot
        from security.owner_budget import KNOWN_TOOLS
        try:
            owner_budget = registered_owner_budget_from_snapshot(mission)
        except Exception as exc:
            # Deterministic fail closed: the canonical authority view cannot be
            # derived, so nothing may execute (executor/handler never called).
            return self._reject_action_outside_canonical_plan(mission, step, action_id, "PLAN_INVALID", f"canonical execution plan derivation failed: {exc}", FailureClass.AUTHORIZATION)
        # B3-C5: canonical conversion of the CURRENT legacy step. The C3
        # ExecutionPlan is first-seen-unique per tool (INV-C4-H1-4), so a
        # whole-plan conversion collapses repeated same-tool steps into a
        # single action and every later identical step would fail the
        # strict identity gate forever. Per-step conversion keeps
        # acceptance identical (a step may execute iff its tool is
        # registered and inside the Owner budget: intersection at
        # derivation, B3-H4) while each repeated step derives its own fresh
        # canonical identity (INV-C4-H1-5: repetition is a new derivation,
        # never implicit plan multiplicity).
        canonical_plan = legacy_step_execution_plan(owner_budget, mission.plan, step, request_id=mission.request_id)
        if canonical_plan is None:
            # B3-H3: the legacy step cannot enter any canonical
            # ExecutionPlan (unregistered tool or empty Owner budget
            # intersection); the proposal fails closed without execution.
            rejection_class = FailureClass.LOGIC if str(step.action or "").strip() not in KNOWN_TOOLS else FailureClass.AUTHORIZATION
            return self._reject_action_outside_canonical_plan(mission, step, action_id, "PLAN_MISMATCH", "no canonical ExecutionPlan can be derived for the current legacy step; execution fails closed", rejection_class)
        stored_plan = mission.progress.get("execution_plan") or {}
        # S91 (B3-H2): the re-bind decision is verified, not trusted. The
        # previous comparison read the stored plan_fingerprint FIELD
        # verbatim (the exact anti-pattern Sessions 73/79/80 closed on the
        # derivation and validation sides): a tampered or forged stored
        # binding that preserved the fingerprint field escaped re-binding,
        # and the verified derivation-side identity then returned "" so the
        # proof layer would refuse every proof for the mission instead of
        # restoring ground truth. The stored binding is re-bound to the
        # freshly derived canonical plan unless it RECONSTRUCTS (content,
        # registered containment, mission binding and plan fingerprints) to
        # exactly that plan. Any reconstruction failure re-binds to ground
        # truth. Nothing widens: the gate below and every proof derivation
        # use canonical_plan, never the stored dict, and the entry
        # authorization gate still rejects unreadable bindings fail-closed
        # before this point.
        from security.execution_plan import ExecutionPlanError
        from security.intent_ladder import ActionIntentError, TaskIntentError
        stored_binding_is_ground_truth = False
        if isinstance(stored_plan, dict) and stored_plan:
            try:
                reconstructed = reconstruct_execution_plan(stored_plan)
                stored_binding_is_ground_truth = reconstructed.plan_fingerprint == canonical_plan.plan_fingerprint
            except (ExecutionPlanError, ExecutionPlanRuntimeError, ActionIntentError, TaskIntentError, KeyError, TypeError, ValueError, PermissionError):
                stored_binding_is_ground_truth = False
        if not stored_binding_is_ground_truth:
            bind_execution_plan(mission, canonical_plan)
        step_arguments = dict(step.retry_policy or {}).get("arguments")
        if not isinstance(step_arguments, dict):
            step_arguments = {}
        gate_ok, gate_code, gate_reason = gate_action_against_plan(canonical_plan, action_id=step.step_id, tool_name=step.action, arguments=step_arguments)
        mission.emit(EventType.AUTHORIZATION_CHECKED, step_id=step.step_id, data={"allowed": gate_ok, "reason": gate_reason if not gate_ok else "canonical execution plan membership verified"})
        if not gate_ok:
            # B3-H3: an action that is not part of the derived canonical plan
            # is rejected BEFORE the executor is called (handler_calls == 0).
            # An unregistered tool is a malformed legacy proposal (LOGIC ->
            # bounded replan); a registered tool outside the Owner-derived
            # plan is an authorization failure (owner input required).
            rejection_class = FailureClass.LOGIC if str(step.action or "").strip() not in KNOWN_TOOLS else FailureClass.AUTHORIZATION
            return self._reject_action_outside_canonical_plan(mission, step, action_id, gate_code, gate_reason, rejection_class)

        allowed, reason = self.authorizer(mission, step)
        mission.emit(EventType.AUTHORIZATION_CHECKED, step_id=step.step_id, data={"allowed": allowed, "reason": reason})
        if not allowed:
            mission.error = reason
            mission.failures.append({"class": FailureClass.AUTHORIZATION.value if "authorization" in reason else FailureClass.SCOPE.value, "reason": reason, "step_id": step.step_id})
            mission.emit(EventType.OWNER_INPUT_REQUIRED if "authorization" in reason else EventType.FAILURE_DETECTED, step_id=step.step_id, data={"reason": reason})
            mission.transition(MissionStatus.OWNER_INPUT_REQUIRED if "authorization" in reason else MissionStatus.SCOPE_BLOCKED, reason)
            return self.store.save(mission)

        mission.transition(MissionStatus.RUNNING, "step started", step_id=step.step_id)
        mission.checkpoint = {"step_id": step.step_id, "action_id": action_id, "status": "in_flight", "plan_version": mission.plan.version}
        self.store.save(mission)
        try:
            result = self.executor(mission, step, action_id)
        except Exception as exc:
            # Keep the in-flight checkpoint durable. A new runtime can safely resume it.
            mission.error = type(exc).__name__
            mission.record_observation({"type": "execution_exception", "success": False, "error": str(exc), "action_id": action_id})
            return self.store.save(mission)

        observation = dict(result or {})
        observation.setdefault("type", "tool_observation")
        observation.setdefault("action_id", action_id)
        observation.setdefault("step_id", step.step_id)
        observation.setdefault("mission_id", mission.mission_id)
        typed_observation = Observation.from_result(step.action, action_id, observation, request_id=mission.request_id, scope=mission.scope_snapshot)
        observation["observation"] = typed_observation.to_dict()
        mission.transition(MissionStatus.OBSERVING, "action returned observation", action_id=action_id)
        mission.record_observation(observation)
        success = bool(observation.get("success", observation.get("ok", False)))
        mission.record_action(action_id, step.step_id, "completed" if success else "failed", observation)
        mission.checkpoint = {"step_id": step.step_id, "action_id": action_id, "status": "completed", "plan_version": mission.plan.version}
        try:
            strategy_decision = self._interpret_observation(mission, step, observation, success=success)
        except (TypeError, ValueError, KeyError) as exc:
            mission.error = f"observation interpretation rejected: {type(exc).__name__}"
            mission.recovery_events.append({"event": "interpretation_rejected", "reason": str(exc), "action_id": action_id})
            mission.transition(MissionStatus.SAFETY_BLOCKED, mission.error)
            return self.store.save(mission)
        allowed_targets = (mission.scope_snapshot or {}).get("allowed_targets") if isinstance(mission.scope_snapshot, dict) else None
        scope_blocked = bool(observation.get("target") and isinstance(allowed_targets, (list, tuple, set)) and str(observation.get("target")) not in {str(item) for item in allowed_targets})
        if scope_blocked:
            mission.error = "observation proposed a target outside deterministic scope"
            mission.failures.append({"class": FailureClass.SCOPE.value, "reason": mission.error, "target": observation.get("target")})
            mission.transition(MissionStatus.SCOPE_BLOCKED, mission.error)
            return self.store.save(mission)
        if success:
            mission.evidence.append({"criterion_id": observation.get("criterion_id", step.step_id), "passed": True, "source": observation.get("source", step.action), "result": observation, "provenance": {"mission_id": mission.mission_id, "step_id": step.step_id, "action_id": action_id}})
            mission.emit(EventType.EVIDENCE_ADDED, step_id=step.step_id, data={"criterion_id": observation.get("criterion_id", step.step_id)})
            if strategy_decision is not None and strategy_decision.decision.value in {"REPLAN", "CHANGE_HYPOTHESIS", "ADD_EVIDENCE"}:
                mission.transition(MissionStatus.REPLANNING, strategy_decision.reason)
                mission.emit(EventType.REPLAN_TRIGGERED, step_id=step.step_id, data=strategy_decision.to_dict())
                new_plan = self.replanner(mission, {**observation, "interpretation": mission.interpretations[-1], "strategy_decision": strategy_decision.to_dict()})
                if new_plan.objective != mission.objective:
                    mission.error = "replanner attempted to change Owner objective"
                    mission.transition(MissionStatus.SAFETY_BLOCKED, mission.error)
                    return self.store.save(mission)
                mission.replan_history.append({"from_version": mission.plan.version, "to_version": new_plan.version, "reason": strategy_decision.reason, "trigger": strategy_decision.to_dict()})
                mission.plan_history.append({"version": new_plan.version, "fingerprint": new_plan.fingerprint, "reason": strategy_decision.reason})
                mission.emit(EventType.PLAN_REVISED, data={"version": new_plan.version, "fingerprint": new_plan.fingerprint, "reason": strategy_decision.reason})
                mission.plan = new_plan
                mission.progress.pop("execution_plan", None)  # B3-C5-A: replan drops the stale canonical binding; proofs bound to the previous canonical identity fail closed
                mission.current_step = 0
                mission.retry_count = 0
                mission.transition(MissionStatus.READY, "informative observation caused replan", plan_version=new_plan.version)
                return self.store.save(mission)
            mission.current_step += 1
            mission.retry_count = 0
            mission.transition(MissionStatus.READY, "observation accepted")
            return self.store.save(mission)

        failure = FailureClass(str(observation.get("failure_class", FailureClass.UNKNOWN.value))) if str(observation.get("failure_class", FailureClass.UNKNOWN.value)) in {item.value for item in FailureClass} else FailureClass.UNKNOWN
        mission.failures.append({"class": failure.value, "reason": observation.get("error", "action failed"), "step_id": step.step_id, "action_id": action_id})
        mission.emit(EventType.FAILURE_DETECTED, step_id=step.step_id, data={"class": failure.value, "reason": observation.get("error", "action failed")})
        mission.retry_count += 1
        action = self.recovery_policy.action_for(failure, mission.retry_count - 1)
        mission.emit(EventType.FAILURE_DIAGNOSED, step_id=step.step_id, data={"class": failure.value, "recovery": action.value})
        if action is RecoveryAction.OWNER_INPUT_REQUIRED:
            mission.transition(MissionStatus.OWNER_INPUT_REQUIRED, "authorization requires owner input")
        elif action is RecoveryAction.SCOPE_BLOCKED:
            mission.transition(MissionStatus.SCOPE_BLOCKED, "scope blocked")
        elif action is RecoveryAction.RESOURCE_BLOCKED:
            mission.transition(MissionStatus.RESOURCE_BLOCKED, "resource blocked")
        elif action is RecoveryAction.REPLAN:
            mission.transition(MissionStatus.REPLANNING, "observation invalidated current plan")
            mission.emit(EventType.REPLAN_TRIGGERED, step_id=step.step_id, data={"reason": "failure observation"})
            new_plan = self.replanner(mission, observation)
            if new_plan.objective != mission.objective:
                mission.error = "replanner attempted to change Owner objective"
                mission.transition(MissionStatus.SAFETY_BLOCKED, mission.error)
                return self.store.save(mission)
            mission.plan_history.append({"version": new_plan.version, "fingerprint": new_plan.fingerprint, "reason": "failure observation"})
            mission.emit(EventType.PLAN_REVISED, data={"version": new_plan.version, "fingerprint": new_plan.fingerprint})
            mission.plan = new_plan
            mission.progress.pop("execution_plan", None)  # B3-C5-A: replan drops the stale canonical binding; proofs bound to the previous canonical identity fail closed
            mission.current_step = 0
            mission.retry_count = 0
            mission.transition(MissionStatus.READY, "new plan persisted", plan_version=new_plan.version)
        elif action is RecoveryAction.RETRY:
            mission.transition(MissionStatus.READY, "bounded retry selected")
        else:
            mission.transition(MissionStatus.FAILED_RETRY_EXHAUSTED, "recovery budget exhausted")
        return self.store.save(mission)

    def run_to_completion(self, mission_id: str, *, max_slices: int | None = None, heartbeat: Callable[[], None] | None = None) -> Mission:
        mission = self._load(mission_id)
        limit = max_slices or mission.max_iterations
        if not mission.is_terminal:
            # B3-C5-D: one fresh execution run identity per completion run.
            # MissionExecutionBoundary reads this live run id into every
            # slice-path proof, so a proof issued in one run can never
            # validate or execute in a later run of the same mission.
            mission.progress["execution_run_id"] = "run-" + hashlib.sha256((mission.mission_id + ":" + mission.request_id + ":" + uuid.uuid4().hex).encode()).hexdigest()[:20]
            self.store.save(mission)
        for _ in range(limit):
            if heartbeat is not None:
                heartbeat()
            mission = self.run_slice(mission_id)
            if mission.is_terminal:
                return mission
        return self._load(mission_id)


__all__ = ["MissionRuntime"]
