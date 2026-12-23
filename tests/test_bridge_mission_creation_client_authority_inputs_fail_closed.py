"""B3-H3/H4 adversarial battery (Session 82, Finding D containment): the
direct bridge mission-creation path (POST /api/missions with a plan dict)
runs the shared client authority-input firewall BEFORE any plan parsing,
snapshot derivation, or mission persistence. completion_criteria is never a
client input (the deterministic GoalVerification contract derives from the
mission contract) and scope_context may only carry the narrowing-only Owner
declaration plus identifiers; boundary keys are rejected fail-closed and are
never converted into this client's own trust boundaries.
"""
from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest

import api.chat as chat_mod
import bridge
from agent.planning import Plan, PlanStep


class RecordingService:
    def __init__(self):
        self.calls = []

    def create_mission(self, owner_request, objective, plan, **kwargs):
        self.calls.append({"owner_request": owner_request, "objective": objective, "plan": plan, **kwargs})
        return {"mission_id": "m-stub", "status": "READY"}


def _plan_payload(plan_extra: dict | None = None) -> dict:
    plan = {"version": 1, "steps": [{"step_id": "s0", "action": "status", "retry_policy": {"arguments": {"query": "q"}}}]}
    if plan_extra:
        plan.update(plan_extra)
    return {"objective": "battery objective", "plan": plan}


def _run(payload: dict):
    service = RecordingService()
    return service, bridge._handle_client_plan_mission(
        payload,
        mission_service=service,
        snapshot_factory=bridge.Handler._mission_snapshot_factory,
    )


def test_client_completion_criteria_rejected_before_parsing_and_mission():
    service = RecordingService()
    payload = _plan_payload()
    payload["completion_criteria"] = [{"criterion_id": "trivial", "description": "always pass", "check": "runtime", "required": True}]
    with pytest.raises(PermissionError):
        bridge._handle_client_plan_mission(
            payload,
            mission_service=service,
            snapshot_factory=bridge.Handler._mission_snapshot_factory,
        )
    assert len(service.calls) == 0


def test_client_completion_criteria_empty_list_also_rejected():
    service = RecordingService()
    payload = _plan_payload()
    payload["completion_criteria"] = []
    with pytest.raises(PermissionError):
        bridge._handle_client_plan_mission(
            payload,
            mission_service=service,
            snapshot_factory=bridge.Handler._mission_snapshot_factory,
        )
    assert len(service.calls) == 0


def test_firewall_precedes_plan_parsing():
    # a malformed plan would raise KeyError during parsing; the authority
    # firewall must reject first with PermissionError.
    payload = {"objective": "x", "plan": {}, "completion_criteria": [{"criterion_id": "c"}]}
    with pytest.raises(PermissionError):
        bridge._handle_client_plan_mission(
            payload,
            mission_service=RecordingService(),
            snapshot_factory=bridge.Handler._mission_snapshot_factory,
        )


@pytest.mark.parametrize("key", ["workspace_root", "allowed_networks", "allowed_credentials", "forbidden_actions", "scope"])
def test_client_boundary_keys_rejected_before_mission(key):
    service = RecordingService()
    payload = _plan_payload()
    payload["scope_context"] = {key: "https://evil.example" if key == "scope" else "/"}
    with pytest.raises(PermissionError):
        bridge._handle_client_plan_mission(
            payload,
            mission_service=service,
            snapshot_factory=bridge.Handler._mission_snapshot_factory,
        )
    assert len(service.calls) == 0


def test_non_dict_scope_context_rejected():
    service = RecordingService()
    payload = _plan_payload()
    payload["scope_context"] = "http://evil"
    with pytest.raises(PermissionError):
        bridge._handle_client_plan_mission(
            payload,
            mission_service=service,
            snapshot_factory=bridge.Handler._mission_snapshot_factory,
        )
    assert len(service.calls) == 0


def test_clean_payload_reaches_mission_with_default_criteria_and_identifier_scope():
    service = RecordingService()
    payload = _plan_payload()
    payload["scope_context"] = {"owner_allowed_tools": ["status"], "target_id": "local-workspace"}
    _ = bridge._handle_client_plan_mission(
        payload,
        mission_service=service,
        snapshot_factory=bridge.Handler._mission_snapshot_factory,
    )
    assert len(service.calls) == 1
    call = service.calls[0]
    # the mission verification contract is never a client input: no
    # completion_criteria kwarg is forwarded at all (Mission.create default).
    assert "completion_criteria" not in call
    # only the narrowing declaration plus identifiers survive the firewall
    assert call["scope_snapshot"] == {"owner_allowed_tools": ["status"], "target_id": "local-workspace"}
    # the snapshot factory receives the same sanitized scope, so the trust
    # boundaries take their restrictive defaults (no client workspace root).
    assert callable(call["authorization_snapshot_factory"])


def test_no_scope_context_happy_path_unchanged():
    service = RecordingService()
    _ = bridge._handle_client_plan_mission(
        _plan_payload(),
        mission_service=service,
        snapshot_factory=bridge.Handler._mission_snapshot_factory,
    )
    assert len(service.calls) == 1
    assert service.calls[0]["scope_snapshot"] is None


def test_sanitized_inputs_still_derive_canonical_allowlist_end_to_end():
    # the firewall does not over-narrow: a clean payload still derives the
    # canonical snapshot allowlist through the trusted adapter (S75).
    plan = Plan(version=1, objective="battery objective", steps=(PlanStep(step_id="s0", objective="status", action="status", retry_policy={"arguments": {"query": "q"}}),))
    mission = SimpleNamespace(plan=plan, request_id="req-s82", mission_id="m-s82", max_iterations=5, progress={})
    factory = bridge.Handler._mission_snapshot_factory(None, "owner-password-session", {"owner_allowed_tools": ["status"]})
    snapshot = factory(mission)
    assert set(snapshot.allowed_tools) == {"status"}
    assert "execution_plan" in mission.progress


def test_missing_objective_still_fails_closed_after_firewall():
    payload = {"plan": {"steps": []}, "scope_context": {"owner_allowed_tools": ["status"]}}
    with pytest.raises(ValueError):
        bridge._handle_client_plan_mission(
            payload,
            mission_service=RecordingService(),
            snapshot_factory=bridge.Handler._mission_snapshot_factory,
        )


def test_drift_guard_shared_firewall_and_no_client_authority_forwarding():
    module_source = inspect.getsource(bridge)
    handler_source = inspect.getsource(bridge._handle_client_plan_mission)
    do_post_source = inspect.getsource(bridge.Handler.do_POST)
    # the direct path uses the exact shared chat-path firewall
    assert bridge._sanitize_chat_mission_inputs is chat_mod._sanitize_chat_mission_inputs
    assert "_sanitize_chat_mission_inputs(payload)" in handler_source
    # the firewall runs before any plan parsing
    assert handler_source.index("_sanitize_chat_mission_inputs(payload)") < handler_source.index("raw_plan = payload")
    # the create call forwards sanitized scope only, never client authority
    create_slice = handler_source[handler_source.index("mission_service.create_mission"):]
    assert "completion_criteria" not in create_slice
    assert "scope_snapshot=sanitized_scope_context" in create_slice
    assert "snapshot_factory(owner_identity, sanitized_scope_context)" in create_slice
    # the handler delegates and forwards nothing client-authority-shaped
    assert do_post_source.count("_handle_client_plan_mission(") == 1
    assert "completion_criteria=payload" not in module_source
    assert 'payload.get("completion_criteria")' not in module_source
    assert "scope_snapshot=payload" not in module_source
    # the shared allowlist never contains an authority-shaped key
    for key in chat_mod._CHAT_REJECTED_AUTHORITY_KEYS:
        assert key not in chat_mod._CHAT_SCOPE_CONTEXT_ALLOWED_KEYS
