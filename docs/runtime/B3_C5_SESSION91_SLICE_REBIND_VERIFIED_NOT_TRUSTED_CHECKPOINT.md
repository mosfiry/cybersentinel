# B3-C5 Session 91 — Slice re-bind decision verified, not trusted (B3-H2)

Date: 2027-01-01. Branch: `security/b3-four-layer-intent`. Base: docs head `2aa41f94a47c`
(marker `diagnostics/ci-2aa41f94a47c.md` = SUCCESS, 2070 passed / 2 skipped, read directly).
Mission 1 remains closed (owner bootstrap is local-only; the Owner was never asked for a password).

## Discovery

The canonical plan binding family (Sessions 73/79/80) closed the verbatim
stored-fingerprint trust reads on the VALIDATION side (proof TOCTOU gate) and
the DERIVATION side (canonical identity). One verbatim read survived: the
SLICE re-bind decision in `MissionRuntime.run_slice`:

    if not isinstance(stored_plan, dict) or stored_plan.get("plan_fingerprint") != canonical_plan.plan_fingerprint:
        bind_execution_plan(mission, canonical_plan)

A tampered or forged stored binding that PRESERVED the `plan_fingerprint`
field escaped re-binding to ground truth; the verified derivation-side
identity then returned "", so no MISSION_BOUND proof could ever be minted for
that mission (identity confusion stuck instead of ground-truth restoration).

## Honest threat framing (no overclaim)

The entry authorization gate (`validate_stored_execution_plan` inside
`_mission_authorization`) already rejects every unreadable binding
fail-closed BEFORE the slice body runs (AUTHORIZATION_BLOCKED, handler_calls
== 0). The surface was therefore LATENT: no live bypass, no widening, no
execution. This unit closes the surface itself, the same way Sessions 84/87
closed latent authority surfaces with no live caller.

## Production closure

`agent/mission_runtime.py` (commits `7466391ee295` + import fix `5a7e17dbccc5`):
the re-bind decision now verifies CONTENT, not the field: the stored binding
is re-bound to the freshly derived canonical plan unless
`reconstruct_execution_plan(stored_plan)` succeeds AND its recomputed
fingerprint equals the canonical plan fingerprint. Any reconstruction failure
(`ExecutionPlanError`, `ExecutionPlanRuntimeError`, `ActionIntentError`,
`TaskIntentError`, `KeyError`, `TypeError`, `ValueError`,
`PermissionError`) re-binds to ground truth. Pure narrowing of the trust
surface: honest missions bind self-consistent plans, so honest behavior is
byte-identical; the plan gate and every proof derivation keep using
`canonical_plan`, never the stored dict.

## Battery

`tests/test_slice_rebind_decision_verified_not_trusted.py` (commit `4f289cf8aeb2`):

1. honest binding equal to the canonical plan is NOT re-bound (no history churn);
2. honest stale binding (model-loop per-turn plan) is re-bound to the fresh
   canonical plan and the verified identity is restored;
3. after re-binding, a MISSION_BOUND proof derives AND validates;
4. fingerprint-only stub is blocked at the entry gate (handler_calls == 0);
5. tampered content with a preserved fingerprint field never executes
   (handler_calls == 0) and the tampered dict is never read as authority;
6. an out-of-budget tool is never resurrected by the re-bind path;
7. drift guard: the verbatim field-only comparison must not return and the
   content-verified decision must stay in place.

## Adversarial second pass

- No widening: the re-bind target is always the freshly derived canonical
  plan (Owner budget intersect validated current legacy step); a stored
  foreign plan can never become the binding while its fingerprint differs,
  and a field-preserving forgery is re-bound or blocked, never trusted.
- Entry gate precedence untouched: `_mission_authorization` still runs first.
- Replan paths still drop the binding entirely (`progress.pop`).
- Model-loop per-turn binding path (`_turn_execution_plan`) untouched.
- Registry, proof layer, boundary layer untouched.

## CI status

Not yet observed at session end (known marker publication race): the
production, battery, and docs commits await the external CI run; the next
session must read `diagnostics/ci-<sha12>.md` for
`5a7e17dbccc5`/`4f289cf8aeb2` (and this docs commit) before any further
production change, and fix any failure without hiding it.

## Deferred

- Root `CHECKPOINT.md` append for Session 91 (byte-exact append requires a
  full re-fetch; deferred to the next session, which must verify CI markers
  first and then append the SESSION 91 entry with the canonical tail).

## Invariants

S57..S67 + S69 + S72..S90 + S91 (slice re-bind decision is content-verified:
only a full canonical reconstruction equal to the freshly derived plan
preserves a binding; any reconstruction failure re-binds to ground truth;
nothing widens) PROVEN by battery, pending CI confirmation.
