# CI run 2edd000ffd23
result: FAILURE

## pytest failed (exit 1)
........................................................................ [  3%]
........................................................................ [  7%]
........................................................................ [ 11%]
...............................................F........................ [ 15%]
........................................................................ [ 19%]
........................................................................ [ 22%]
........................................................................ [ 26%]
........................................................................ [ 30%]
........................................................................ [ 34%]
........................................................................ [ 38%]
........................................................................ [ 42%]
........................................................................ [ 45%]
........................................................................ [ 49%]
........................................................................ [ 53%]
........................................................................ [ 57%]
........................................................................ [ 61%]
........................................................................ [ 64%]
........................................................................ [ 68%]
........................................................................ [ 72%]
...................s.................................................... [ 76%]
........................................................................ [ 80%]
........................................................................ [ 84%]
........................................................................ [ 87%]
........................................................................ [ 91%]
........................................................................ [ 95%]
........................................................................ [ 99%]
............                                                             [100%]
=================================== FAILURES ===================================
_________ test_pure_registered_turn_executes_on_compatibility_snapshot _________

tmp_path = PosixPath('/tmp/pytest-of-runner/pytest-0/test_pure_registered_turn_exec0')
monkeypatch = <_pytest.monkeypatch.MonkeyPatch object at 0x7fcb70231c50>

    def test_pure_registered_turn_executes_on_compatibility_snapshot(tmp_path, monkeypatch):
        """The registered-only budget reconstruction unblocks pure-registered
        turns on compatibility-era snapshots: the in-budget tool derives, gates,
        and executes normally."""
        calls = _recording_registry(monkeypatch)
        runtime = _runtime(tmp_path, _compat_snapshot_factory())
        mission = _mission(runtime, state_dir=tmp_path)
    
        result = runtime.run_model_loop(
            mission.mission_id,
            ScriptedProposer(mission.mission_id, [[("status", {"query": "in-budget"}, "a1", "call_1")]]),
            tools=[],
            max_turns=3,
        )
    
>       assert result.status is MissionStatus.GOAL_COMPLETED
E       AssertionError: assert <MissionStatus.READY: 'READY'> is <MissionStatus.GOAL_COMPLETED: 'GOAL_COMPLETED'>
E        +  where <MissionStatus.READY: 'READY'> = Mission(mission_id='69bebb5aba1e46ec8526806fd7b21133', owner_request='req-test', objective='objective', status=<Missio...overy_events=[], semantic_intent={}, integrity_hash='ee1aea7857245a815fd771158a2abbf4614f3b2d7d4434beb080bf5cdc19cf1c').status
E        +  and   <MissionStatus.GOAL_COMPLETED: 'GOAL_COMPLETED'> = MissionStatus.GOAL_COMPLETED

tests/test_b3_h4_registered_budget_derivation_fail_closed.py:109: AssertionError
=========================== short test summary info ============================
FAILED tests/test_b3_h4_registered_budget_derivation_fail_closed.py::test_pure_registered_turn_executes_on_compatibility_snapshot - AssertionError: assert <MissionStatus.READY: 'READY'> is <MissionStatus.GOAL_COMPLETED: 'GOAL_COMPLETED'>
 +  where <MissionStatus.READY: 'READY'> = Mission(mission_id='69bebb5aba1e46ec8526806fd7b21133', owner_request='req-test', objective='objective', status=<Missio...overy_events=[], semantic_intent={}, integrity_hash='ee1aea7857245a815fd771158a2abbf4614f3b2d7d4434beb080bf5cdc19cf1c').status
 +  and   <MissionStatus.GOAL_COMPLETED: 'GOAL_COMPLETED'> = MissionStatus.GOAL_COMPLETED
1 failed, 1882 passed, 1 skipped in 35.94s
