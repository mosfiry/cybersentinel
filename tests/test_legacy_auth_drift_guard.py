"""Adversarial battery: repo-wide legacy-authentication drift guards.

The owner authentication migration (Mission 1, merged in PR #20) removed
every legacy Owner authentication mechanism from the production tree:
client-supplied owner claims (owner_authenticated, role=owner, is_owner),
OWNER_TOKEN / verify_owner / owner-challenge token exchange, and the magic
"Owner" phrase never authenticate anyone. Owner identity comes exclusively
from a server-side username+password session (scrypt verifier, resolved via
security.owner_password.resolve_session with authentication_method
"username_password"; BRIDGE_TOKEN is a transport credential only).

These tests are drift guards: they fail if a future edit reintroduces any
legacy authentication symbol into a production module, or removes the
canonical session-resolution marks from the bridge and the password layer.
"""
from __future__ import annotations

import inspect
from pathlib import Path

import bridge as bridge_module
import security.owner_password as owner_password


REPO_ROOT = Path(__file__).resolve().parents[1]

# Production trees walked by the repo-wide scan (mirrors the canonical-plan
# drift-guard battery: tests/docs/diagnostics/scripts are not production).
_EXCLUDED_TOP_LEVELS = {".git", "tests", "docs", "diagnostics", "scripts", "venv", ".venv"}

# Legacy authentication mechanisms that must NEVER reappear in production.
LEGACY_AUTH_SYMBOLS = (
    "OWNER_TOKEN",
    "owner_token",
    "verify_owner",
    "owner_challenge",
    "require_owner_token",
    "owner_phrase",
    "X-CyberSentinel-Owner-Token",
)


def _iter_production_python_files():
    for path in sorted(REPO_ROOT.rglob("*.py")):
        rel = path.relative_to(REPO_ROOT)
        parts = rel.parts
        if not parts or parts[0] in _EXCLUDED_TOP_LEVELS:
            continue
        yield rel, path.read_text(encoding="utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Repo-wide containment: legacy auth symbols never reach production
# ---------------------------------------------------------------------------


def test_no_legacy_auth_symbol_in_any_production_module():
    violations = []
    for rel, text in _iter_production_python_files():
        lowered = text.lower()
        for symbol in LEGACY_AUTH_SYMBOLS:
            if symbol.lower() in lowered:
                violations.append("{0}: {1}".format(rel, symbol))
    assert violations == [], (
        "legacy authentication symbols reappeared in production: " + ", ".join(violations)
    )


def test_no_legacy_auth_symbol_in_workflows_or_env_examples():
    violations = []
    for pattern in (".github/workflows/*.yml", ".env.example", ".env.agent.example"):
        for path in sorted(REPO_ROOT.glob(pattern)):
            text = path.read_text(encoding="utf-8", errors="replace").lower()
            for symbol in LEGACY_AUTH_SYMBOLS:
                if symbol.lower() in text:
                    violations.append("{0}: {1}".format(path.relative_to(REPO_ROOT), symbol))
    assert violations == []


# ---------------------------------------------------------------------------
# Canonical marks: the username+password session path stays intact
# ---------------------------------------------------------------------------


def test_bridge_owner_paths_resolve_through_the_server_side_session():
    source = inspect.getsource(bridge_module)
    assert "resolve_session" in source, "the bridge must resolve sessions server-side"
    assert "username_password" in source, "session resolution must pin the canonical auth method"
    assert "X-CyberSentinel-Owner-Session" in source, (
        "the Owner session must travel in its dedicated header"
    )


def test_owner_password_layer_is_a_scrypt_verifier_with_session_resolution():
    source = inspect.getsource(owner_password)
    assert "scrypt" in source, "the password verifier must stay memory-hard (scrypt)"
    assert "resolve_session" in source, "session resolution must live in the password layer"
    assert "username_password" in source, "the canonical authentication method must be pinned"


def test_owner_password_never_materializes_a_plaintext_password_key():
    source = inspect.getsource(owner_password)
    for marker in ('"password":', "'password':"):
        assert marker not in source, (
            "plaintext password key {0} must never be materialized".format(marker)
        )
    # the verifier contract: only hashes/verifiers cross the boundary
    assert ("verifier" in source.lower()) or ("hash" in source.lower()), (
        "the password layer must deal in verifiers/hashes, never raw secrets"
    )
