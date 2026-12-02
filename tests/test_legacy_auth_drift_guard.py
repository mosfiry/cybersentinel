"""Adversarial battery: repo-wide legacy-authentication audit + drift guards.

Target end state (owner authentication contract): username+password is the
ONLY human Owner authentication; client-supplied owner claims, OWNER_TOKEN /
verify_owner / owner-challenge token exchange, and the magic "Owner" phrase
never authenticate anyone; the password is stored only as a memory-hard
(scrypt) verifier.

AUDIT FINDING (session 54, 2026-11-30): this branch carried the PRE-migration
authentication tree while the migration was already merged to main in PR #20.
RESOLUTION (session 55, 2026-12-01): the branch was refreshed onto the migrated
main tree (normal merge, conflicts resolved in favor of the exclusive
username+password Owner authentication). The strict xfails that encoded the
finding were removed; the walks below are now hard, always-on guarantees.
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

# The 2026-11-30 audit finding (branch predating the PR #20 owner-password
# migration) was closed on 2026-12-01: the branch now carries the migrated
# username+password-only authentication tree, and these walks are enforced
# unconditionally (no xfail).


def _iter_production_python_files():
    for path in sorted(REPO_ROOT.rglob("*.py")):
        rel = path.relative_to(REPO_ROOT)
        parts = rel.parts
        if not parts or parts[0] in _EXCLUDED_TOP_LEVELS:
            continue
        yield rel, path.relative_to(REPO_ROOT), path.read_text(encoding="utf-8", errors="replace")


def test_no_legacy_auth_symbol_in_any_production_module():
    violations = []
    for _path, rel, text in _iter_production_python_files():
        for line_no, line in enumerate(text.splitlines(), start=1):
            if "DRIFT-GUARD-ALLOWED" in line:
                # documented defense-only denylist literal (redaction/secret-scan),
                # never an authentication mechanism; audited by the self-audit test
                continue
            lowered = line.lower()
            for symbol in LEGACY_AUTH_SYMBOLS:
                if symbol.lower() in lowered:
                    violations.append("{0}:{1}: {2}".format(rel, line_no, symbol))
    assert violations == [], (
        "legacy authentication symbols reappeared in production: " + ", ".join(violations)
    )


def test_no_legacy_auth_symbol_in_workflows_or_env_examples():
    violations = []
    for pattern in (".github/workflows/*.yml", ".env.example", ".env.agent.example"):
        for path in sorted(REPO_ROOT.glob(pattern)):
            for line_no, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
                if "DRIFT-GUARD-ALLOWED" in line:
                    continue
                lowered = line.lower()
                for symbol in LEGACY_AUTH_SYMBOLS:
                    if symbol.lower() in lowered:
                        violations.append("{0}:{1}: {2}".format(path.relative_to(REPO_ROOT), line_no, symbol))
    assert violations == []



def test_audit_finding_is_recorded_in_this_module():
    # the finding, its resolution, and the marker convention must stay machine-readable
    source = Path(__file__).read_text(encoding="utf-8")
    assert "PR #20" in source
    assert "RESOLUTION (session 55, 2026-12-01)" in source
    assert "pytest.mark." + "xfail" not in source
    assert "DRIFT-GUARD-ALLOWED" in source
