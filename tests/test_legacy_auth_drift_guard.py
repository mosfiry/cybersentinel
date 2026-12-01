"""Adversarial battery: repo-wide legacy-authentication audit + drift guards.

Target end state (owner authentication contract): username+password is the
ONLY human Owner authentication; client-supplied owner claims, OWNER_TOKEN /
verify_owner / owner-challenge token exchange, and the magic "Owner" phrase
never authenticate anyone; the password is stored only as a memory-hard
(scrypt) verifier.

AUDIT FINDING (session 54, 2026-11-30): the security/b3-four-layer-intent
engineering branch still carries the PRE-migration authentication tree. The
migration was merged to main in PR #20, but this branch was never refreshed
onto it: security/owner_password.py does not exist here, and the legacy
mechanism is functionally live (security/owner_policy.py defines
OWNER_TOKEN/require_owner_token/owner_phrase + verify_owner;
security/owner_session.py carries owner-challenge; agent/agent_core.py
imports verify_owner and authenticates with owner_token). Earlier
verification sessions relied on GitHub code search, which indexes the
default branch, and therefore misreported this branch as clean.

These tests encode the audit so it cannot regress silently: the walk tests
are strict xfail with the finding as the reason. The moment the branch is
refreshed onto the migrated main tree, they start XPASSING and strict=True
turns that into a CI failure — forcing the checkpoint (and the finding) to
be closed out in the same change.
"""
from __future__ import annotations

from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]

# Production trees walked by the repo-wide scan (mirrors the canonical-plan
# drift-guard battery: tests/docs/diagnostics/scripts are not production).
_EXCLUDED_TOP_LEVELS = {".git", "tests", "docs", "diagnostics", "scripts", "venv", ".venv"}

# Legacy authentication mechanisms that must NEVER exist functionally.
LEGACY_AUTH_SYMBOLS = (
    "OWNER_TOKEN",
    "owner_token",
    "verify_owner",
    "owner_challenge",
    "require_owner_token",
    "owner_phrase",
    "X-CyberSentinel-Owner-Token",
)

# The documented audit finding: this branch predates the owner-password
# migration merged to main in PR #20.
BRANCH_PREDATES_OWNER_PASSWORD_MIGRATION = (
    "security/b3-four-layer-intent still carries the pre-migration auth tree "
    "(legacy OWNER_TOKEN/verify_owner/owner-challenge functionally live; "
    "security/owner_password.py absent). Refresh the branch onto the migrated "
    "main (PR #20), then remove these xfail marks and keep the walk green."
)

xfail_predates_migration = pytest.mark.xfail(
    strict=True, reason=BRANCH_PREDATES_OWNER_PASSWORD_MIGRATION
)


def _iter_production_python_files():
    for path in sorted(REPO_ROOT.rglob("*.py")):
        rel = path.relative_to(REPO_ROOT)
        parts = rel.parts
        if not parts or parts[0] in _EXCLUDED_TOP_LEVELS:
            continue
        yield rel, path.relative_to(REPO_ROOT), path.read_text(encoding="utf-8", errors="replace")


@xfail_predates_migration
def test_no_legacy_auth_symbol_in_any_production_module():
    violations = []
    for _path, rel, text in _iter_production_python_files():
        lowered = text.lower()
        for symbol in LEGACY_AUTH_SYMBOLS:
            if symbol.lower() in lowered:
                violations.append("{0}: {1}".format(rel, symbol))
    assert violations == [], (
        "legacy authentication symbols reappeared in production: " + ", ".join(violations)
    )


@xfail_predates_migration
def test_no_legacy_auth_symbol_in_workflows_or_env_examples():
    violations = []
    for pattern in (".github/workflows/*.yml", ".env.example", ".env.agent.example"):
        for path in sorted(REPO_ROOT.glob(pattern)):
            text = path.read_text(encoding="utf-8", errors="replace").lower()
            for symbol in LEGACY_AUTH_SYMBOLS:
                if symbol.lower() in text:
                    violations.append("{0}: {1}".format(path.relative_to(REPO_ROOT), symbol))
    assert violations == []


def test_audit_finding_is_recorded_in_this_module():
    # the finding must stay machine-readable: the module itself carries the
    # documented reason, and the xfail marks must remain strict.
    source = Path(__file__).read_text(encoding="utf-8")
    assert "strict=True" in source
    assert "PR #20" in source
    assert "security/owner_password.py absent" in source
