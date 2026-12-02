# CI run d3233bfebe6a
result: FAILURE

## pytest failed (exit 1)
 unsupported Owner authentication method
FAILED tests/test_execution_proof_boundary.py::test_execution_class_mismatch_owner_direct_proof_in_mission_bound_call - ValueError: unsupported Owner authentication method
FAILED tests/test_execution_proof_boundary.py::test_registry_binds_proof_to_the_supplied_authorization_decision - ValueError: unsupported Owner authentication method
FAILED tests/test_failure_recovery_replan.py::test_tool_exception_is_ambiguous_and_requires_recovery - ValueError: unsupported Owner authentication method
FAILED tests/test_failure_recovery_replan.py::test_tool_timeout_is_ambiguous_and_requires_recovery - ValueError: unsupported Owner authentication method
FAILED tests/test_failure_recovery_replan.py::test_reconcile_not_executed_permits_exactly_one_safe_retry - ValueError: unsupported Owner authentication method
FAILED tests/test_failure_recovery_replan.py::test_reconcile_executed_records_evidence_without_replay - ValueError: unsupported Owner authentication method
FAILED tests/test_failure_recovery_replan.py::test_deterministic_failed_result_is_failure_observation_not_evidence - ValueError: unsupported Owner authentication method
FAILED tests/test_intelligence_fusion_runtime.py::test_native_runtime_parallel_calls_have_independent_results - ValueError: unsupported Owner authentication method
FAILED tests/test_long_horizon_deterministic.py::test_long_horizon_trajectory_records_full_reasoning_lifecycle - ValueError: unsupported Owner authentication method
FAILED tests/test_native_model_protocol.py::test_native_loop_executes_tool_then_models_again - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_effective_tools_are_owner_budget_intersection_model_request - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_owner_budget_defaults_to_owner_policy_grant - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_1_unknown_model_tool_never_enters_scope - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested0-granted0-expected0] - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested1-granted1-expected1] - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested2-granted2-expected2] - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested3-granted3-expected3] - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_2_to_b1_5_unauthorized_tools_never_enter_snapshot[requested4-granted4-expected4] - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_no_runtime_authority_minting_from_model_request - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_6_forbidden_action_blocks_budget_authorized_tool - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_7_renamed_or_malformed_model_tools_never_enter_scope - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_8_resume_reuses_documented_authorization_state - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_9_cross_mission_replay_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_b1_10_post_authorization_mutation_fails_closed - ValueError: unsupported Owner authentication method
FAILED tests/test_owner_budget_authorization.py::test_empty_effective_scope_denies_at_snapshot_and_proof - ValueError: unsupported Owner authentication method
FAILED tests/test_phase5e_runtime.py::test_task_backed_runtime_persists_multi_slice_context_memory_and_events - ValueError: unsupported Owner authentication method
FAILED tests/test_phase5e_runtime.py::test_duplicate_tool_call_id_is_idempotent - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_closure_characterization.py::test_b2_typed_owner_context_still_authorizes - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_closure_characterization.py::test_b1_owner_budget_intersection_is_enforced - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_closure_characterization.py::test_b1_resume_cannot_mint_authorization_from_model_plan - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c4_dict_owner_evidence_rejected_in_context - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c4_typed_context_mints_valid_decision - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c6_tampered_proof_signature_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c6_foreign_decision_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c7_typed_context_authorizes_with_signed_decision - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c8_run_project_tests_fails_closed_without_governed_mission - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c8_execution_class_confusion_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c9_intent_dict_is_not_owner_evidence - ValueError: unsupported Owner authentication method
FAILED tests/test_r1_intent_characterization.py::test_r1c10_model_plan_defines_entire_tool_budget_hazard - ValueError: unsupported Owner authentication method
FAILED tests/test_security_characterization.py::test_a2_observation_without_criterion_falls_back_to_first_criterion - ValueError: unsupported Owner authentication method
FAILED tests/test_security_characterization.py::test_d_client_scope_and_criteria_become_mission_authority - ValueError: unsupported Owner authentication method
FAILED tests/test_security_characterization.py::test_d_client_allowed_targets_govern_scope_boundary - ValueError: unsupported Owner authentication method
FAILED tests/test_security_characterization.py::test_d_agentcore_snapshot_factory_mirrors_client_scope_context - ValueError: unsupported Owner authentication method
FAILED tests/test_snapshot_gated_model_loop.py::test_model_loop_executes_owner_authorized_tool - ValueError: unsupported Owner authentication method
FAILED tests/test_snapshot_gated_model_loop.py::test_parallel_calls_gated_per_proposal - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_adapter.py::test_stage_b_owner_direct_execution_allowed - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_adapter.py::test_stage_b_owner_direct_without_decision_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_adapter.py::test_stage_b_owner_direct_with_mission_binding_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_adapter.py::test_stage_b_owner_direct_with_unbound_decision_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_adapter.py::test_stage_b_class_confusion_proof_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_adapter.py::test_stage_b_every_rejected_request_never_invokes_handler_nor_registry - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_class_confusion_owner_direct_proof_on_mission_bound_request - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_owner_direct_execution_allowed - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_owner_direct_without_decision_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_owner_direct_with_mission_binding_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_owner_direct_with_unbound_decision_rejected - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_boundary_4_authorized_is_not_proof_valid - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_adapter_stage_c.py::test_stage_c_every_rejected_request_never_invokes_handler_nor_registry - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_continuity.py::test_duplicate_tool_call_id_is_rejected_prior_result_is_authoritative - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_continuity.py::test_parallel_results_fold_deterministically - ValueError: unsupported Owner authentication method
FAILED tests/test_tool_continuity.py::test_parallel_tool_exception_requires_reconciliation - assert 0 == 2
 +  where 0 = len([])
FAILED tests/test_v44_architecture.py::test_registry_has_schema_and_per_tool_policy - ValueError: unsupported Owner authentication method
FAILED tests/test_v46_lifecycle.py::test_tool_timeout_is_explicit - ValueError: unsupported Owner authentication method
ERROR tests/test_b3_c5_final_hardening.py::test_agent_core_slice_executor_passes_live_execution_run_id_to_registry - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_b3_c5_owner_direct_binding.py::test_owner_direct_mission_binds_canonical_execution_plan_at_creation - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_b3_c5_owner_direct_binding.py::test_owner_direct_stored_plan_fingerprint_tamper_is_detected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_b3_c5_owner_direct_binding.py::test_owner_direct_stored_plan_tamper_cannot_widen_authority - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_b3_c5_owner_direct_binding.py::test_owner_direct_unknown_tool_plan_stays_unbound_and_fails_closed - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_offensive_bridge.py::test_live_network_reachability_scope_authorized - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_offensive_bridge.py::test_out_of_scope_host_is_rejected_before_execution - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_offensive_bridge.py::test_scope_expansion_via_target_id_smuggling_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_offensive_bridge.py::test_tool_output_is_observation_not_authority - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_live_bridge_reachability_scope_authorized - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_live_dry_run_never_executes - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_dns_execution_without_owner_decision_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_out_of_scope_host_is_rejected_before_execution - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_observed_dns_address_never_widens_scope - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_dns_lookup.py::test_decision_issued_for_another_tool_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_port_observation.py::test_live_bridge_reachability_scope_authorized - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_port_observation.py::test_live_dry_run_never_executes - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_port_observation.py::test_port_execution_without_owner_decision_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_port_observation.py::test_model_supplied_arbitrary_hostname_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_port_observation.py::test_dns_derived_ip_target_is_not_authorized - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_port_observation.py::test_wrong_port_outside_scope_asset_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_port_observation.py::test_observed_banner_never_widens_scope - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_port_observation.py::test_decision_issued_for_another_tool_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_port_observation.py::test_tampered_plan_hash_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tech_fingerprint.py::test_live_bridge_reachability_scope_authorized - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tech_fingerprint.py::test_live_dry_run_never_executes - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tech_fingerprint.py::test_fingerprint_without_owner_decision_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tech_fingerprint.py::test_model_supplied_arbitrary_hostname_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tech_fingerprint.py::test_observed_body_never_widens_scope - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tech_fingerprint.py::test_decision_issued_for_another_tool_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tech_fingerprint.py::test_tampered_plan_hash_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_live_bridge_reachability_scope_authorized - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_live_dry_run_never_executes - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_tls_execution_without_owner_decision_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_model_supplied_arbitrary_hostname_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_dns_derived_ip_target_is_not_authorized - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_wrong_port_outside_scope_asset_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_observed_certificate_san_never_widens_scope - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_decision_issued_for_another_tool_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
ERROR tests/test_scoped_tls_observation.py::test_tampered_plan_hash_is_rejected - AttributeError: <module 'security.owner_policy' from '/home/runner/work/cybersentinel/cybersentinel/security/owner_policy.py'> has no attribute 'OWNER_TOKEN'
102 failed, 1560 passed, 1 skipped, 40 errors in 33.17s
