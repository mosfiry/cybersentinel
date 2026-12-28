from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlparse
from core.config import (
    BRIDGE_HOST,
    BRIDGE_PORT,
    BRIDGE_TOKEN,
    PUBLIC_SESSION_COOKIE,
    PUBLIC_SESSION_TTL_SECONDS,
    PUBLIC_WEB_ENABLED,
    PUBLIC_WEB_ORIGIN,
    DB_PATH,
)
from core.engine import RUNTIME, status
from core.lifecycle import get as get_lifecycle, request_cancel
from core.db import events_for_request, reasoning_for_request
import security.owner_password as owner_password
from security.owner_password import login as owner_password_login, logout as owner_password_logout
from api.chat import chat, get_session, sse, stream, task_stream, create_task, resume_task, pause_task, cancel_task, _sanitize_chat_mission_inputs
from agent.task_manager import TaskManager
from tools.registry import tool_definitions
from core.version import PRODUCT_NAME, SERVER_VERSION, VERSION
from security.public_session import DEFAULT_PUBLIC_SESSIONS
from api.missions import MissionService
from agent.mission_worker import MissionQueue, MissionScheduler
from agent.mission_runtime import MissionRuntime
from agent.mission import MissionStore
from agent.agent_core import AgentCore, _CALLER_BOUNDARY_KEYS, _verify_scope_identity
from agent.planning import Plan, PlanStep
from security.mission_authorization import MissionAuthorizationSnapshot
from security.scope_store import get_snapshot

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "web"
MIME = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "application/javascript; charset=utf-8"}


def _handle_client_plan_mission(payload: dict, *, mission_service, snapshot_factory):
    """B3-H3/H4 (Session 82, Finding D containment): the direct bridge
    mission-creation path runs the SAME shared client authority-input firewall
    as the canonical chat path, BEFORE any plan parsing, snapshot derivation,
    or mission persistence:

    - completion_criteria is never a client input: the deterministic
      GoalVerification contract derives from the mission contract. A
      client-supplied value is rejected outright; when the payload is clean
      the mission keeps Mission.create's default empty criteria, identical to
      every mission created without it.
    - scope_context may only carry the narrowing-only Owner declaration
      (owner_allowed_tools) plus identifier keys resolved against Owner-minted
      scope state downstream. Any boundary or authority-shaped key
      (workspace_root, allowed_networks, allowed_credentials,
      forbidden_actions, scope, ...) is rejected fail-closed: the snapshot
      trust boundaries are Owner Policy territory, never this client's own
      inputs. With a clean payload the snapshot boundaries take their
      restrictive defaults (cwd workspace root, empty network/credential
      allowances).
    """
    # Shared firewall: this is the exact sanitizer the canonical chat path
    # uses (Session 81); importing it keeps one authority-input contract for
    # every client-facing mission-creation entrypoint.
    sanitized_scope_context = _sanitize_chat_mission_inputs(payload)
    # B3-H3/H4 (Session 86, Finding D containment): the client scope_snapshot
    # persistence surface is verified, not trusted. The sanitized scope
    # identifiers (target_id/program_id/url/method/redirect_chain) are
    # verified against the resolved Owner-minted scope snapshot BEFORE any
    # mission persistence, authorization-snapshot derivation, or plan
    # binding: execution-shaped identifiers that cannot be verified are
    # rejected fail-closed, and a declared scope_snapshot_id that does not
    # resolve is rejected exactly like the owner-direct path. This is the
    # same _verify_scope_identity contract run_owner_mission enforces, so
    # both client-facing creation entrypoints share one identity contract;
    # the registry scope resolver remains the deep-defense re-check at
    # execution time.
    resolved_scope_snapshot = None
    if isinstance(sanitized_scope_context, dict) and sanitized_scope_context.get("scope_snapshot_id"):
        resolved_scope_snapshot = get_snapshot(sanitized_scope_context["scope_snapshot_id"])
        if resolved_scope_snapshot is None:
            raise PermissionError("invalid_scope_context")
    _verify_scope_identity(sanitized_scope_context, resolved_scope_snapshot)
    objective = str(payload.get("objective") or payload.get("text") or "").strip()
    if not objective:
        raise ValueError("objective_required")
    raw_plan = payload["plan"]
    raw_steps = raw_plan.get("steps", [])
    steps = tuple(PlanStep(step_id=str(item["step_id"]), objective=str(item.get("objective", item["step_id"])), prerequisites=tuple(item.get("prerequisites", ())), action=str(item.get("action", "")), expected_observation=str(item.get("expected_observation", "")), authorization_requirement=str(item.get("authorization_requirement", "owner")), scope_requirement=str(item.get("scope_requirement", "")), retry_policy=dict(item.get("retry_policy", {})), verification=tuple(item.get("verification", ()))) for item in raw_steps)
    plan = Plan(version=int(raw_plan.get("version", 1)), objective=objective, assumptions=tuple(raw_plan.get("assumptions", ())), steps=steps, dependencies=tuple(raw_plan.get("dependencies", ())), completion_criteria=tuple(raw_plan.get("completion_criteria", ())), risk=str(raw_plan.get("risk", "unknown")), created_from=str(raw_plan.get("created_from", "api")))
    owner_identity = "owner-password-session"
    mission = mission_service.create_mission(
        objective,
        objective,
        plan,
        owner_identity_ref=owner_identity,
        scope_snapshot=sanitized_scope_context,
        authorization_snapshot_factory=snapshot_factory(owner_identity, sanitized_scope_context),
    )
    return mission


class Handler(BaseHTTPRequestHandler):
    server_version = SERVER_VERSION

    def _send(self, code, payload, ctype="application/json; charset=utf-8", headers=None):
        raw = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def _bridge_auth(self):
        return bool(BRIDGE_TOKEN) and self.headers.get("X-CyberSentinel-Token", "") == BRIDGE_TOKEN

    def _static(self, name):
        p = (WEB / name).resolve()
        if WEB.resolve() not in p.parents or not p.is_file() or p.suffix not in MIME:
            return self._send(404, {"ok": False, "error": "not_found"})
        return self._send(200, p.read_bytes(), MIME[p.suffix])

    def _read_json(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n > 32768:
            raise ValueError("request_too_large")
        return json.loads(self.rfile.read(n) or b"{}")

    def _chat_auth(self):
        return self.headers.get("X-CyberSentinel-Owner-Session", "")

    def _owner_session(self):
        session = owner_password.resolve_session(self._chat_auth())
        if session is None or session.get("auth_method") != "username_password":
            return None
        return session

    def _mission_service(self) -> MissionService:
        core = AgentCore(RUNTIME.router, db_path=DB_PATH.with_name("missions.sqlite3"))
        runtime = MissionRuntime(core.store, executor=core._executor, require_authorization_snapshot=True)
        queue = MissionQueue(DB_PATH.with_name("mission_queue.sqlite3"))
        scheduler = MissionScheduler(DB_PATH.with_name("mission_scheduler.sqlite3"), queue)
        return MissionService(runtime, queue, scheduler)

    def _mission_owner(self):
        if not self._bridge_auth():
            self._send(401, {"ok": False, "error": "bridge authentication required"})
            return None
        owner_session = self._owner_session()
        if owner_session is None:
            self._send(403, {"ok": False, "error": "owner authentication required"})
            return None
        return owner_session

    def _mission_snapshot_factory(self, owner_identity: str, scope_context: dict | None = None):
        scope_context = scope_context or {}
        # Session 87 (B3-H3/H4, Finding D containment): authorization snapshot
        # boundaries are Owner Policy territory and never caller-defined. The
        # shared client authority-input firewall already rejects these keys;
        # this guard fails closed even if a future caller bypasses the
        # sanitizer, and the boundaries below take their restrictive policy
        # defaults unconditionally.
        for boundary_key in _CALLER_BOUNDARY_KEYS:
            if boundary_key in scope_context:
                raise PermissionError(f"authorization boundaries are not caller-defined: {boundary_key}")
        target = str(scope_context.get("target_id") or "api-target")
        # Session 87: the workspace boundary is a policy default, never caller-defined.
        root = str(Path.cwd().resolve())
        def factory(mission):
            # B3-H3: the client-supplied legacy Plan/PlanStep representation is
            # never authority. The Owner-minted allowlist is the tool-name set
            # of the canonical ExecutionPlan derived ONLY through the trusted
            # adapter (Owner Policy budget, optionally narrowed by the Owner
            # declaration, intersected with the validated plan steps). A plan
            # that cannot enter any canonical ExecutionPlan within the Owner
            # budget fails closed before any snapshot, mission, or executor
            # exists; unknown or out-of-budget steps are dropped/narrowed at
            # derivation (B3-H4), never granted.
            from security.execution_plan_runtime import bind_execution_plan, legacy_plan_effective_tools
            from security.owner_budget import OwnerAuthorizedToolBudget
            owner_budget = OwnerAuthorizedToolBudget.from_owner_declaration(
                scope_context,
                policy_version="api-owner-policy",
                owner_approval=owner_identity,
            )
            effective_tools, derived_plan = legacy_plan_effective_tools(
                owner_budget, mission.plan, request_id=str(getattr(mission, "request_id", "") or "")
            )
            if derived_plan is None or not effective_tools:
                raise PermissionError(
                    "plan_outside_owner_budget: the submitted plan cannot enter a "
                    "canonical ExecutionPlan within the Owner budget; mission "
                    "creation fails closed (B3-H3)"
                )
            # The derived canonical plan is bound as the mission plan identity
            # at creation, so every later proof binds the canonical
            # ExecutionPlan, never the legacy Plan fingerprint.
            bind_execution_plan(mission, derived_plan)
            actions = tuple(effective_tools)
            return MissionAuthorizationSnapshot.create(owner_identity=owner_identity, mission_id=mission.mission_id, target_identity=target, scope=("workspace",), allowed_actions=actions, forbidden_actions=(), allowed_tools=actions, time_window={"timezone": "UTC"}, max_duration=max(300, mission.max_iterations * 60), rate_limits={action: 10 for action in actions}, network_boundary={"allowed": ()}, data_boundary={"allowed": (target,)}, credential_boundary={"allowed": ()}, workspace_boundary={"root": root}, policy_version="api-owner-policy", owner_approval=owner_identity)
        return factory

    def _public_enabled(self):
        return PUBLIC_WEB_ENABLED

    def _public_origin_allowed(self):
        origin = self.headers.get("Origin", "").strip()
        return not origin or (PUBLIC_WEB_ORIGIN and origin == PUBLIC_WEB_ORIGIN)

    def _public_cookie(self):
        cookie = SimpleCookie()
        cookie.load(self.headers.get("Cookie", ""))
        morsel = cookie.get(PUBLIC_SESSION_COOKIE)
        return morsel.value if morsel else ""

    def _public_guard(self, *, csrf=True):
        if not self._public_enabled():
            self._send(404, {"ok": False, "error": "public_boundary_disabled"})
            return None
        if not self._public_origin_allowed():
            self._send(403, {"ok": False, "error": "origin_not_allowed"})
            return None
        try:
            if csrf:
                return DEFAULT_PUBLIC_SESSIONS.validate(self._public_cookie(), self.headers.get("X-CSRF-Token"))
            session = DEFAULT_PUBLIC_SESSIONS.get(self._public_cookie())
            if session is None:
                raise PermissionError("public session required")
            return session
        except PermissionError as exc:
            self._send(401, {"ok": False, "error": str(exc)})
            return None

    def _public_cookie_header(self, session_id, max_age):
        return f"{PUBLIC_SESSION_COOKIE}={session_id}; Max-Age={max_age}; Path=/; HttpOnly; Secure; SameSite=Lax"

    def _send_sse(self, events):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        for event in events:
            self.wfile.write(sse(event))
            self.wfile.flush()

    def do_GET(self):
        if self.path == "/api/health":
            return self._send(200, {"ok": True, "service": PRODUCT_NAME, "version": VERSION})
        if self.path == "/api/public/health":
            if not self._public_enabled() or not self._public_origin_allowed():
                return self._send(404, {"ok": False, "error": "not_found"})
            return self._send(200, {"ok": True, "service": PRODUCT_NAME, "version": VERSION})
        if self.path == "/":
            return self._static("index.html")
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/missions/"):
            auth = self._mission_owner()
            if auth is None:
                return
            parts = parsed.path[len("/api/missions/"):].split("/")
            mission_id, action = parts[0], parts[1] if len(parts) > 1 else "status"
            try:
                service = self._mission_service()
                values = {"status": service.status, "timeline": service.timeline, "evidence": service.evidence, "artifacts": service.artifacts, "logs": service.logs}
                if action not in values:
                    return self._send(404, {"ok": False, "error": "unknown_mission_action"})
                return self._send(200, {"ok": True, "mission_id": mission_id, action: values[action](mission_id)})
            except KeyError:
                return self._send(404, {"ok": False, "error": "unknown_mission"})
        if parsed.path == "/api/tools":
            if not self._bridge_auth():
                return self._send(401, {"ok": False, "error": "bridge authentication required"})
            return self._send(200, {"ok": True, "tools": tool_definitions()})
        if parsed.path.startswith("/api/session/"):
            if not self._bridge_auth():
                return self._send(401, {"ok": False, "error": "bridge authentication required"})
            session_id = parsed.path[len("/api/session/"):]
            if self._owner_session() is None:
                return self._send(403, {"ok": False, "error": "owner authentication required"})
            value = get_session(session_id)
            return self._send(200 if value else 404, {"ok": bool(value), "session": value} if value else {"ok": False, "error": "unknown_session"})
        if parsed.path == "/api/chat/stream":
            if not self._bridge_auth():
                return self._send(401, {"ok": False, "error": "bridge authentication required"})
            query = parse_qs(parsed.query)
            payload = {"text": query.get("text", [""])[0], "conversation_id": query.get("conversation_id", [""])[0]}
            owner_session = self._owner_session()
            if owner_session is None:
                return self._send(403, {"ok": False, "error": "owner authentication required"})
            return self._send_sse(stream(payload, owner_session_token=owner_session["session_id"]))
        if parsed.path.startswith("/api/tasks/"):
            if not self._bridge_auth():
                return self._send(401, {"ok": False, "error": "bridge authentication required"})
            owner_session = self._owner_session()
            if owner_session is None:
                return self._send(403, {"ok": False, "error": "owner authentication required"})
            task_id = parsed.path[len("/api/tasks/"):]
            if task_id.endswith("/stream"):
                task_id = task_id[:-len("/stream")].rstrip("/")
                task = TaskManager.get_task(task_id)
                if task is None:
                    return self._send(404, {"ok": False, "error": "unknown_task"})
                return self._send_sse(task_stream(task_id, owner_session_token=self._chat_auth()))
            task = TaskManager.get_task(task_id)
            if task is None:
                return self._send(404, {"ok": False, "error": "unknown_task"})
            if task.owner_session_id and task.owner_session_id != owner_session["session_id"]:
                return self._send(403, {"ok": False, "error": "task access denied"})
            return self._send(200, {"ok": True, "task": task.to_dict()})
        if self.path in {"/app.js", "/style.css"}:
            return self._static(self.path[1:])
        if self.path.startswith("/static/"):
            return self._static(self.path[8:])
        if self.path == "/api/status":
            if not self._bridge_auth():
                return self._send(401, {"ok": False, "error": "bridge authentication required"})
            return self._send(200, status())
        if self.path.startswith("/api/execution/"):
            if not self._bridge_auth():
                return self._send(401, {"ok": False, "error": "bridge authentication required"})
            request_id = self.path[len("/api/execution/"):]
            record = get_lifecycle(request_id)
            if record is None:
                return self._send(404, {"ok": False, "error": "unknown_request_id"})
            return self._send(200, {"ok": True, "request_id": request_id, "lifecycle": record.__dict__, "events": events_for_request(request_id)})
        if self.path.startswith("/api/reasoning/"):
            if not self._bridge_auth():
                return self._send(401, {"ok": False, "error": "bridge authentication required"})
            if self._owner_session() is None:
                return self._send(403, {"ok": False, "error": "owner authentication required"})
            request_id = self.path[len("/api/reasoning/"):]
            memory = reasoning_for_request(request_id)
            if memory is None:
                return self._send(404, {"ok": False, "error": "unknown_reasoning_request"})
            return self._send(200, {"ok": True, "request_id": request_id, "memory": memory})
        return self._send(404, {"ok": False, "error": "not_found"})

    def do_POST(self):
        if self.path == "/api/missions":
            auth = self._mission_owner()
            if auth is None:
                return
            try:
                payload = self._read_json()
                if isinstance(payload.get("plan"), dict):
                    # B3-H3/H4 (Session 82, Finding D containment): the shared
                    # client authority-input firewall runs inside the handler
                    # before any plan parsing, snapshot derivation, or mission
                    # persistence; PermissionError surfaces as a clean 403.
                    mission = _handle_client_plan_mission(
                        payload,
                        mission_service=self._mission_service(),
                        snapshot_factory=self._mission_snapshot_factory,
                    )
                    return self._send(201, {"ok": True, "mission": mission, "mission_id": mission["mission_id"], "status": mission["status"]})
                result = chat(payload, owner_session_token=auth["session_id"])
                return self._send(201, {"ok": True, "mission": result.get("mission"), "mission_id": result.get("mission_id"), "status": result.get("status")})
            except PermissionError as exc:
                return self._send(403, {"ok": False, "error": str(exc)})
            except (ValueError, KeyError) as exc:
                return self._send(400, {"ok": False, "error": str(exc)})
        if self.path.startswith("/api/missions/"):
            auth = self._mission_owner()
            if auth is None:
                return
            parts = self.path[len("/api/missions/"):].split("/")
            mission_id, action = parts[0], parts[1] if len(parts) > 1 else "start"
            try:
                service = self._mission_service()
                if action == "start" or action == "resume":
                    result = service.start_mission(mission_id) if action == "start" else service.resume_mission(mission_id)
                    return self._send(200, {"ok": True, "mission": result})
                if action == "pause":
                    return self._send(200, {"ok": True, "mission": service.pause_mission(mission_id)})
                if action == "cancel":
                    return self._send(200, {"ok": True, "mission": service.cancel_mission(mission_id)})
                if action == "schedule":
                    payload = self._read_json()
                    return self._send(201, {"ok": True, "schedule": service.schedule_mission(mission_id, run_at=str(payload["run_at"]), interval_seconds=payload.get("interval_seconds"), retry_limit=int(payload.get("retry_limit", 0)))})
                return self._send(404, {"ok": False, "error": "unknown_mission_action"})
            except PermissionError as exc:
                return self._send(403, {"ok": False, "error": str(exc)})
            except (ValueError, KeyError) as exc:
                return self._send(400, {"ok": False, "error": str(exc)})
        if self.path == "/api/public/session":
            if not self._public_enabled() or not self._public_origin_allowed():
                return self._send(404, {"ok": False, "error": "public_boundary_disabled"})
            session = DEFAULT_PUBLIC_SESSIONS.create()
            return self._send(201, {"ok": True, "session": session.public()}, headers={"Set-Cookie": self._public_cookie_header(session.session_id, PUBLIC_SESSION_TTL_SECONDS)})
        if self.path == "/api/public/logout":
            session = self._public_guard(csrf=False)
            if session is None:
                return
            DEFAULT_PUBLIC_SESSIONS.revoke(session.session_id)
            return self._send(200, {"ok": True}, headers={"Set-Cookie": self._public_cookie_header("", 0)})
        if self.path == "/api/public/chat":
            session = self._public_guard(csrf=True)
            if session is None:
                return
            # Public session identity is deliberately not Owner authority.
            # Do not call the internal chat path until an Owner-approved
            # identity-to-Owner mapping exists.
            return self._send(403, {"ok": False, "error": "owner_authorization_required"})
        if not self._bridge_auth():
            return self._send(401, {"ok": False, "error": "bridge authentication required"})
        if self.path == "/api/auth/login":
            # Canonical human Owner authentication: username + password only.
            # Generic 403 on ANY failure: never reveal whether the username exists.
            try:
                payload = self._read_json()
                session = owner_password_login(
                    str(payload.get("username", "")), str(payload.get("password", ""))
                )
            except Exception:
                return self._send(403, {"ok": False, "error": "invalid_credentials"})
            return self._send(200, {"ok": True, "session": session})
        if self.path == "/api/auth/logout":
            # Authenticated logout: revocation requires proof of possession of
            # the session token itself (the X-CyberSentinel-Owner-Session
            # header). A body-supplied session_id is never consulted, so no
            # unauthenticated caller can revoke an Owner session (the
            # revocation-DoS is closed; without a live session this fails
            # closed with 403).
            owner_session = self._owner_session()
            if owner_session is None:
                return self._send(403, {"ok": False, "error": "owner authentication required"})
            owner_password_logout(owner_session["session_id"])
            return self._send(200, {"ok": True})
        if self.path == "/api/chat":
            try:
                payload = self._read_json()
                owner_session = self._owner_session()
                if owner_session is None:
                    raise PermissionError("owner authentication required")
                result = chat(payload, owner_session_token=owner_session["session_id"])
                return self._send(200, {"ok": True, **result})
            except PermissionError as exc:
                return self._send(403, {"ok": False, "error": str(exc)})
            except ValueError as exc:
                return self._send(400, {"ok": False, "error": str(exc)})
            except Exception:
                return self._send(500, {"ok": False, "error": "chat_failed"})
        if self.path == "/api/tasks":
            try:
                payload = self._read_json()
                owner_session = self._owner_session()
                if owner_session is None:
                    raise PermissionError("owner authentication required")
                result = create_task(payload, owner_session_token=owner_session["session_id"], run=bool(payload.get("run", True)))
                return self._send(201, {"ok": True, **result})
            except PermissionError as exc:
                return self._send(403, {"ok": False, "error": str(exc)})
            except (ValueError, KeyError) as exc:
                return self._send(400, {"ok": False, "error": str(exc)})
        if self.path.startswith("/api/tasks/"):
            try:
                task_id, action = self.path[len("/api/tasks/"):].split("/", 1)
                owner_session = self._owner_session()
                if owner_session is None:
                    raise PermissionError("owner authentication required")
                if action == "resume":
                    result = resume_task(task_id, owner_session_token=owner_session["session_id"], run=True)
                elif action == "pause":
                    result = pause_task(task_id, owner_session_token=owner_session["session_id"])
                elif action == "cancel":
                    result = cancel_task(task_id, owner_session_token=owner_session["session_id"])
                else:
                    return self._send(404, {"ok": False, "error": "unknown_task_action"})
                return self._send(200, {"ok": True, **result})
            except PermissionError as exc:
                return self._send(403, {"ok": False, "error": str(exc)})
            except (ValueError, KeyError) as exc:
                return self._send(400, {"ok": False, "error": str(exc)})
        if self.path == "/api/cancel":
            try:
                n = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(n) or b"{}")
                request_id = str(data.get("request_id", "")).strip()
                if not request_id:
                    return self._send(400, {"ok": False, "error": "request_id_required"})
                record = request_cancel(request_id)
                return self._send(200, {"ok": True, "request_id": request_id, "lifecycle": record.status, "cancel_requested": record.cancel_requested})
            except ValueError:
                return self._send(404, {"ok": False, "error": "unknown_request_id"})
        if self.path != "/api/command":
            return self._send(404, {"ok": False, "error": "not_found"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if n > 32768:
                return self._send(413, {"ok": False, "error": "request_too_large"})
            data = json.loads(self.rfile.read(n) or b"{}")
            text = str(data.get("text", "")).strip()
            if not text:
                return self._send(400, {"ok": False, "error": "text_required"})
            request_id = str(data.get("request_id", self.headers.get("X-CyberSentinel-Request-ID", ""))).strip()
            if request_id and (len(request_id) > 128 or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for c in request_id)):
                return self._send(400, {"ok": False, "error": "invalid_request_id"})
            owner_session = self._owner_session()
            if owner_session is None:
                return self._send(403, {"ok": False, "error": "owner authentication required"})
            result = chat(
                {**data, "text": text, "request_id": request_id or None},
                owner_session_token=owner_session["session_id"],
            )
            return self._send(200, {"ok": True, **result})
        except Exception:
            return self._send(400, {"ok": False, "error": "invalid_request"})

    def log_message(self, fmt, *args):
        print("[bridge]", fmt % args)


def main():
    if not BRIDGE_TOKEN:
        raise SystemExit("BRIDGE_TOKEN is required in .env")
    server = ThreadingHTTPServer((BRIDGE_HOST, BRIDGE_PORT), Handler)
    print(f"{PRODUCT_NAME} {VERSION}: http://{BRIDGE_HOST}:{BRIDGE_PORT}")
    print("Local-only defensive engine, threat intelligence, planner and audit enabled.")
    server.serve_forever()


if __name__ == "__main__":
    main()
