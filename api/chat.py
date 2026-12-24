from __future__ import annotations

import json
import uuid
from typing import Any, Iterator

from agent.task import TaskStatus
from agent.task_manager import TaskManager
from agent.mission_task_adapter import MissionTaskAdapter
from agent.agent_core import AgentCore
from agent.mission import MissionStatus
from core.db import add_conversation_message, conversation_info, conversation_messages, ensure_conversation
from core.engine import RUNTIME
from security import owner_password


# B3-H3/H4 (Session 81, Finding D containment): client authority-input
# firewall for the canonical API mission-creation path. The bridge creation
# path already derives its snapshot allowlist exclusively from the canonical
# ExecutionPlan inside the Owner budget (Session 75). The api/chat path fed
# client-supplied payload fields straight into run_owner_mission, where
# completion_criteria became the deterministic GoalVerification contract and
# scope_context fields became the mission snapshot boundaries (workspace_root,
# allowed_networks, allowed_credentials, forbidden_actions, scope): an API
# caller could define the goal criteria and the workspace/network/credential
# boundaries of its own mission. Goal criteria and trust boundaries are
# authority: their source is the Owner Policy / mission contract, never the
# client payload. The chat path therefore rejects them fail-closed BEFORE any
# conversation persistence, provider call, or mission creation, and accepts
# only the narrowing-only Owner declaration (owner_allowed_tools) plus
# identifiers that are resolved against Owner-minted scope state downstream.
_CHAT_SCOPE_CONTEXT_ALLOWED_KEYS = frozenset({
    "owner_allowed_tools",  # narrowing-only Owner declaration (INV-SCOPE-2)
    "target_id",            # identifier, resolved against scope snapshots
    "scope_snapshot_id",    # identifier, resolved against scope snapshots
    "program_id",           # identifier, resolved against scope snapshots
    "url",                  # identifier, resolved against scope snapshots
    "method",               # identifier, resolved against scope snapshots
    "redirect_chain",       # identifier, resolved against scope snapshots
})
_CHAT_REJECTED_AUTHORITY_KEYS = ("completion_criteria", "workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope")


def _owner_session(owner_session_token: str) -> dict[str, Any]:
    session = owner_password.resolve_session(owner_session_token)
    if session is None or session.get("auth_method") != "username_password":
        raise PermissionError("owner authentication required")
    return session


def _runtime() -> MissionTaskAdapter:
    return MissionTaskAdapter(RUNTIME.router)


def _agent_core() -> AgentCore:
    return AgentCore(RUNTIME.router)


def _sanitize_chat_mission_inputs(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Fail-closed client authority-input firewall (B3-H3/H4, Finding D).

    Returns the narrowed, identifier-only scope_context for the canonical
    mission creation, or None. Rejections happen before any persistence,
    provider call, or mission creation:

    - completion_criteria is never a client input: the deterministic goal
      verification contract is derived from the mission contract, and a
      client-supplied value is rejected outright (no silent ignore);
    - scope_context may only carry the narrowing-only Owner declaration and
      identifier keys. Any boundary or authority-shaped key (workspace_root,
      allowed_networks, allowed_credentials, forbidden_actions, scope, ...)
      is rejected: the snapshot trust boundaries are Owner Policy territory.
    """
    if payload.get("completion_criteria") is not None:
        raise PermissionError("completion_criteria is not a client authority input; goal criteria are derived from the mission contract")
    scope_context = payload.get("scope_context")
    if scope_context is None:
        return None
    if not isinstance(scope_context, dict):
        raise PermissionError("scope_context must be a dict")
    rejected = sorted(set(scope_context) - _CHAT_SCOPE_CONTEXT_ALLOWED_KEYS)
    if rejected:
        raise PermissionError("scope_context carries client authority boundaries that are not accepted: " + ", ".join(rejected))
    return dict(scope_context)


def _task_public(task) -> dict[str, Any]:
    value = task.to_dict()
    value["events"] = task.execution_state.get("events", [])
    return value


def _conversation_id(payload: dict[str, Any]) -> str:
    conversation_id = str(payload.get("conversation_id") or uuid.uuid4().hex).strip()
    if len(conversation_id) > 128 or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for c in conversation_id):
        raise ValueError("invalid_conversation_id")
    return conversation_id


def create_task(payload: dict[str, Any], *, owner_session_token: str, run: bool = True) -> dict[str, Any]:
    text = str(payload.get("text", payload.get("objective", ""))).strip()
    if not text:
        raise ValueError("text_required")
    conversation_id = _conversation_id(payload)
    owner = _owner_session(owner_session_token)
    task_runtime = _runtime()
    # B3-H3/H4 (Session 83, Finding D containment): the task-creation endpoint
    # runs the same shared client authority-input firewall as chat() before any
    # persistence, provider call, or mission creation. The canonical mission
    # path behind MissionTaskAdapter derives goal criteria and snapshot trust
    # boundaries from the mission contract and Owner Policy, never from the
    # client payload.
    sanitized_scope_context = _sanitize_chat_mission_inputs(payload)
    task = task_runtime.create_task(conversation_id, text, owner_session_token=owner_session_token, owner_session_id=owner["session_id"], authentication_method="username_password", scope_context=sanitized_scope_context, run=run)
    return {"task": _task_public(task)}


def resume_task(task_id: str, *, owner_session_token: str, run: bool = True) -> dict[str, Any]:
    task = TaskManager.get_task(task_id)
    if task is None:
        raise KeyError("unknown_task")
    if run:
        task = _runtime().resume_task(task_id, owner_session_token=owner_session_token)
    return {"task": _task_public(task)}


def pause_task(task_id: str, *, owner_session_token: str) -> dict[str, Any]:
    owner = _owner_session(owner_session_token)
    task = TaskManager.get_task(task_id)
    if task is None:
        raise KeyError("unknown_task")
    if task.owner_session_id and task.owner_session_id != owner["session_id"]:
        raise PermissionError("task access denied")
    task.request_pause()
    task.update_status(TaskStatus.PAUSED)
    TaskManager.update_task(task)
    return {"task": _task_public(task)}


def cancel_task(task_id: str, *, owner_session_token: str) -> dict[str, Any]:
    owner = _owner_session(owner_session_token)
    task = TaskManager.get_task(task_id)
    if task is None:
        raise KeyError("unknown_task")
    if task.owner_session_id and task.owner_session_id != owner["session_id"]:
        raise PermissionError("task access denied")
    task.request_cancel()
    task.update_status(TaskStatus.CANCELLED)
    TaskManager.update_task(task)
    return {"task": _task_public(task)}


def chat(payload: dict[str, Any], *, owner_session_token: str) -> dict[str, Any]:
    text = str(payload.get("text", "")).strip()
    if not text:
        raise ValueError("text_required")
    conversation_id = _conversation_id(payload)
    # All chat modes now enter the same durable MissionRuntime.  The legacy
    # task/core-engine branch remains available only through the explicit task
    # compatibility endpoints below; it is not a chat execution path.
    owner = _owner_session(owner_session_token)
    # B3-H3/H4 (Session 81, Finding D containment): the client never defines
    # goal criteria or trust boundaries. This runs before any conversation
    # persistence, provider call, or mission creation.
    sanitized_scope_context = _sanitize_chat_mission_inputs(payload)
    core = _agent_core()
    ensure_conversation(conversation_id, owner["session_id"])
    add_conversation_message(conversation_id, "user", text)
    mission = core.resume_mission(str(payload["mission_id"]), owner_session_token=owner_session_token) if payload.get("mission_id") else core.run_owner_mission(
        text,
        owner_session_token=owner_session_token,
        request_id=str(payload.get("request_id") or uuid.uuid4().hex),
        scope_context=sanitized_scope_context,
    )
    answer = str(mission.progress.get("last_model_content") or "")
    if answer:
        try:
            parsed = json.loads(answer)
            if isinstance(parsed, dict):
                answer = str(parsed.get("content", parsed.get("answer", answer)))
        except json.JSONDecodeError:
            pass
    if not answer:
        initial = mission.progress.get("initial_model_response") or {}
        answer = str(initial.get("content", "") or "")
        try:
            parsed = json.loads(answer)
            if isinstance(parsed, dict):
                answer = str(parsed.get("content", parsed.get("answer", answer)))
        except json.JSONDecodeError:
            pass
    answer = answer or "Mission " + mission.status.value
    add_conversation_message(conversation_id, "assistant", answer, {"mission_id": mission.mission_id, "status": mission.status.value, "request_id": mission.request_id})
    activity = list(mission.trajectory)
    for action in mission.action_history:
        if action.get("status") == "completed":
            activity.append({"event": "tool.completed", "tool": action.get("step_id"), "action_id": action.get("action_id")})
    return {
        "conversation_id": conversation_id,
        "answer": answer,
        "mission_id": mission.mission_id,
        "status": mission.status.value,
        "activity": activity,
        "mission": mission.to_dict(),
    }


def get_session(conversation_id: str) -> dict[str, Any] | None:
    info = conversation_info(conversation_id)
    if info is None:
        return None
    info["messages"] = conversation_messages(conversation_id)
    info["tasks"] = [_task_public(task) for task in TaskManager.get_tasks_by_conversation(conversation_id)]
    return info


def stream(payload: dict[str, Any], *, owner_session_token: str) -> Iterator[dict[str, Any]]:
    yield {"event": "started", "data": {"conversation_id": payload.get("conversation_id")}}
    result = chat(payload, owner_session_token=owner_session_token)
    for activity in result.get("activity", []):
        event_name = activity.get("event", "tool_activity") if isinstance(activity, dict) else "tool_activity"
        yield {"event": event_name, "data": activity}
    yield {"event": "completed", "data": result}


def task_stream(task_id: str, *, owner_session_token: str) -> Iterator[dict[str, Any]]:
    result = resume_task(task_id, owner_session_token=owner_session_token, run=True)
    for event in result["task"].get("events", []):
        yield {"event": event["event"], "data": event}
    yield {"event": "task.completed", "data": result}


def sse(event: dict[str, Any]) -> bytes:
    return (f"event: {event['event']}\ndata: {json.dumps(event['data'], ensure_ascii=False)}\n\n").encode("utf-8")
