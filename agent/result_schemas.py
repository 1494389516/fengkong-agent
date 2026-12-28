"""Closed outbound schema v1. Fields are a checked-in contract, never inferred at runtime.

All free-form strings are confidential opaque values. Numbers and booleans retain
analytical utility; only explicitly enumerated vocabulary and rule ids are public. New fields
are omitted until this contract is reviewed. Raw complete results stay local.
"""
import math
import re
from datetime import datetime

from .tools.ask_state import LIST_READ_HINT, NOT_SUBMITTED_HINT, ORDER_HINT, PROFILE_HINT, REPLAY_HINT, WHITELIST_HINT

FIELD_NAMES = frozenset(('Active', 'Approved', 'CHECKPOINT_EVERY', 'CONTEXT_EST_TOKEN_BUDGET', 'Canary', 'ENGINE', 'MAX_TOOL_ROUNDS', 'R001', 'R002', 'R003', 'R004', 'R005', 'R006', 'R007', 'Shadow', 'TOOL_KEEP_TURNS', 'Validated', '_truncated', 'a', 'account_count', 'account_id', 'accounts', 'accounts_checked', 'accounts_evaluated', 'accounts_total', 'acked_alarms', 'acked_at', 'acked_count', 'action', 'action_id', 'action_kind', 'activations', 'active', 'active_version', 'added', 'added_at', 'affected_model', 'affected_strategy', 'age_days', 'agent_cannot_override', 'agent_policy_version', 'aggregate_insensitive', 'agree', 'alarm', 'alarm_count', 'alarms', 'alert_count', 'alerts', 'all', 'alpha', 'amount', 'analyst', 'analyst_overrides', 'anomalous_windows', 'answer', 'api_calls', 'appeal', 'appeal_id', 'appeal_resolve', 'appeal_status', 'appeals_pending', 'applied', 'applied_detail', 'applied_policy_version', 'applied_version', 'approval_id', 'approve', 'approve_human_only', 'approved_by', 'approver', 'arrowstyle', 'artifact', 'artifact_id', 'as_of_ts', 'ast', 'at', 'attempted_subsets', 'auc', 'authorization', 'available', 'avg_rounds', 'avg_tokens', 'b', 'backtest', 'band', 'base_rate', 'baseline', 'baseline_activation', 'baseline_digest', 'baseline_rates', 'baseline_window', 'benchmark', 'benchmark_buckets', 'benchmark_note', 'benchmark_rate', 'best', 'bin', 'bins', 'blacklist_add', 'blacklist_hits', 'blacklist_remove', 'blacklist_signals', 'blocked_fraud_amount', 'body', 'boxstyle', 'bucket', 'bucket_count', 'buckets', 'budget_compacted', 'build_dataset', 'bundle', 'bundle_digest', 'bundle_id', 'bundles', 'busiest_window_events', 'by_kind', 'by_level', 'c', 'cache_hit', 'cache_miss', 'candidate', 'candidate_count', 'candidate_id', 'candidate_ids', 'candidates', 'categories', 'cause', 'challenger', 'challenger_better', 'challenger_name', 'challenger_sample_count', 'challenger_version', 'champion', 'champion_name', 'champion_sample_count', 'champion_version', 'champions', 'change_rate', 'changed', 'changed_accounts', 'changed_count', 'changed_vs_active', 'changes', 'chart_account_timeline', 'chart_cohort_features', 'chart_drift_dashboard', 'chart_path', 'chart_threshold_sweep', 'checked', 'checked_against_uid', 'checks', 'chi2', 'circuit', 'circuit_open', 'claim', 'code_digest', 'color', 'columns', 'combination', 'combine_score', 'combine_weight_reject', 'combine_weight_review', 'combo_id', 'compared', 'completed_at', 'completion', 'component_count', 'components', 'conditions', 'config_center', 'confusion_matrix', 'consistency_ok', 'constraints', 'consumers', 'content', 'control', 'control_desc', 'cooldown_s', 'cost', 'cost_comparison', 'cost_delta', 'count', 'counts', 'coupon_claims', 'coupon_min_gap_seconds', 'coverage', 'created_at', 'created_by', 'csv_path', 'current', 'current_rates', 'current_verdict', 'current_version', 'current_window', 'cutoff_ts', 'data', 'dataset', 'dataset_build', 'dataset_fingerprint', 'day', 'days_observed', 'decay_alarm', 'decay_alarms', 'decided_by', 'deciles', 'decision', 'decision_combine', 'decision_criteria', 'decision_id', 'decision_ids', 'defaults', 'defaults_in_use', 'deferred', 'definition', 'definition_hash', 'degraded', 'degraded_reason', 'delta', 'delta_f1', 'deny', 'deployed_at', 'description', 'detail', 'device', 'device_flags', 'device_id', 'device_ids', 'device_summary', 'devices', 'diff_count', 'diffs', 'digest', 'dimension', 'direction', 'disjoint', 'disposal_history', 'distinct_device', 'distinct_ip', 'distribution_shift', 'draft', 'drift', 'drift_alarm', 'drift_alarms', 'drift_psi', 'drift_reference_version', 'dry_run', 'duty', 'duty_ops', 'dwell_days', 'ec', 'edgecolor', 'effective_from', 'effective_to', 'email', 'engine_error', 'engine_source', 'entries', 'entry', 'entry_count', 'enum', 'enum_drift', 'error', 'error_type', 'errors', 'escalate_to_human', 'escalated_count', 'evade_side', 'eval', 'eval_accounts', 'eval_count', 'eval_fingerprint', 'evaluated_at', 'evaluated_count', 'event', 'event_count', 'event_id', 'event_type_mix', 'event_types', 'events', 'evidence', 'execute', 'exists', 'expected_loss', 'expected_loss_delta', 'experiment_id', 'experiment_register', 'experiment_start', 'experiment_stop', 'expired', 'expires_at', 'expires_days', 'explained_at', 'expression', 'expressions', 'f1', 'f1_gap', 'facecolor', 'fail', 'failed_accounts', 'failed_metrics', 'failures', 'false_negative_delta', 'false_positive_delta', 'fc', 'feature', 'feature_catalog_version', 'feature_count', 'feature_dependencies', 'feature_deps_a', 'feature_deps_b', 'feature_risk', 'feature_snapshot_version', 'feature_source', 'feature_version', 'features', 'features_snapshot', 'files', 'fingerprint', 'finished_at', 'flag_rate', 'flagged_accounts', 'fn', 'fn_cost', 'fnr', 'followup', 'found', 'found_account', 'found_events', 'fp', 'fp_cost', 'fp_cost_est', 'fp_ltv_at_risk', 'fpr', 'fpr_budget', 'fpr_within_limit', 'fraud', 'fraud_rate', 'fresh_open', 'freshness', 'from_city', 'from_ip', 'from_ts', 'full', 'function', 'gang_growth', 'gang_growth_note', 'gate', 'gate_delta_f1', 'gate_note', 'generation', 'geo_jump_speed_kmh', 'geo_jumps', 'git_commit', 'graph', 'gray_active', 'gray_total', 'graylist_observe_days', 'graylist_promote_min_review', 'group', 'group_col', 'groups', 'gte', 'high', 'history', 'hit', 'hit_accounts', 'hit_count', 'hits', 'hour', 'id', 'incident_id', 'incident_open', 'incident_resolve', 'incident_type', 'incident_update', 'incidents', 'include_bins', 'input_fingerprint', 'interpretation', 'investigate', 'ip', 'ip_address', 'ip_addresses', 'ips', 'issues', 'issues_total', 'items', 'iv', 'iv_insufficient', 'iv_reference', 'job_cancel', 'job_id', 'job_submit', 'k', 'key', 'kind', 'km', 'known', 'known_labels', 'known_types', 'ks', 'label', 'label_conflicts', 'label_count', 'label_counts', 'label_fingerprint', 'label_observation', 'label_refresh', 'label_version', 'labeled', 'labeled_hits', 'labels', 'last_event_ts', 'latency_ms', 'latest_version', 'leakage_gate', 'level', 'lift', 'lift_above_random', 'lift_bin', 'limit', 'linked_accounts', 'list', 'llm_ms', 'local', 'local_rules', 'log_score', 'logic', 'login_to_order_min_seconds', 'loss_per_row', 'low', 'lte', 'ltv', 'lw', 'mad', 'manifest', 'manifest_path', 'master_mismatches', 'master_score', 'max_candidates', 'max_fpr', 'max_rules', 'max_sim_mismatch_rate', 'mcnemar', 'mean', 'medium', 'member_uids', 'metric', 'metrics', 'min_accounts', 'min_gap_seconds', 'min_lift', 'min_support', 'minimum', 'minutes', 'misclassified_at_review_point', 'mismatch_ids', 'mismatch_rate', 'mismatch_resolve', 'mismatches', 'missed_fraud_amount', 'missing', 'missing_device_events', 'missing_ip_events', 'missing_rate', 'missing_rate_fraud', 'missing_rate_normal', 'missing_values', 'missingness', 'mode', 'model', 'model_dependencies', 'model_deps_a', 'model_deps_b', 'model_eval', 'model_promote', 'model_register', 'model_rollback', 'model_score_reject_threshold', 'model_score_review_threshold', 'model_service', 'model_version', 'models', 'monitor_burst_min', 'monitor_ip_churn_min', 'monitor_rapid_gap_seconds', 'monitor_rapid_min_events', 'n', 'n_bins', 'n_discordant', 'n_fraud', 'n_labeled', 'n_normal', 'name', 'near_miss', 'net_new_catches', 'net_new_false_positives', 'net_new_unlabeled', 'new', 'new_action', 'new_in_last_bucket', 'new_label', 'newly_flagged', 'newly_passed', 'next_action', 'next_gate', 'normal', 'not_worse', 'note', 'notes', 'nothing_to_plot', 'null_rate', 'objective', 'observe', 'observed_fraud_rate', 'offline', 'ok', 'old', 'old_action', 'old_label', 'online', 'online_features', 'online_impl', 'op', 'open', 'open_incidents', 'open_mismatches', 'opened_at', 'operating_points', 'operator', 'operators', 'or_combinations', 'or_search', 'order_amount_max', 'order_amount_sum', 'order_count', 'orphan_decisions', 'overall', 'overlap', 'overlap_with_active_rules', 'overrides', 'overrides_applied', 'owner', 'p50', 'p90', 'p99', 'p999', 'p_value', 'pack', 'pad', 'param', 'parameters', 'params', 'parse_ok', 'pass', 'pass_count', 'passed', 'path', 'pending_appeals', 'pending_count', 'per_account', 'percentile', 'phone', 'phone_number', 'pid', 'pit', 'point_in_time', 'policy_overridden', 'policy_shift_note', 'policy_version', 'population_rule', 'positive_savings', 'positives', 'postmortems_total', 'precision', 'precision_at_k', 'precision_on_labeled', 'predicted', 'prepared_at', 'previous', 'principal', 'privacy_projection', 'problems', 'prod', 'prod_rules', 'progress', 'promote_n', 'promote_rate', 'promote_to_black', 'prompt', 'prompt_version', 'proof', 'properties', 'propose', 'proposed_by', 'psi', 'psi_bins', 'psi_by_group', 'psi_include_missing', 'psi_min_bin_frac', 'psi_reference', 'public', 'quantiles', 'question', 'queue', 'quiet', 'r001_weight', 'r002_max_gap_seconds', 'r002_min_events', 'r002_reject_min_ips', 'r002_weight', 'r003_cashout_max_amount', 'r003_cashout_min_coupons', 'r003_cashout_window_seconds', 'r003_high_amount', 'r003_weight', 'r004_max_account_age_seconds', 'r004_min_amount', 'r004_weight', 'r005_max_account_age_seconds', 'r005_min_register_score', 'r005_weight', 'r006_reject_emulator', 'r006_reject_hook', 'r006_reject_rooted', 'r006_weight', 'r007_weight', 'ranking_by_iv', 'rate', 'rate_basis', 'ratio', 'read', 'realized_fpr_normal_wide', 'reason', 'reason_codes', 'reasons', 'recall', 'recall_at_k', 'recent', 'recent_postmortems', 'recommendation', 'recommendation_mix', 'recommendations', 'record', 'records', 'registry_digest', 'registry_error', 'reject', 'reject_count', 'reject_rate', 'rejected_train_fpr', 'rel_change', 'relative_changes', 'release', 'release_n', 'release_rate', 'removed', 'replay', 'reported_uid', 'reporter', 'reports', 'reports_against', 'request_fingerprint', 'requested_at', 'required', 'resolution', 'resolved', 'resolved_at', 'result', 'result_path', 'retired_at', 'returned', 'review', 'review_count', 'review_rate', 'risk', 'risk_direction', 'risk_trend', 'risky_devices', 'role', 'root_cause', 'rows', 'rule', 'rule_backtest', 'rule_contribution', 'rule_count_evaluated', 'rule_draft_test', 'rule_hits_fraud', 'rule_hits_normal', 'rule_id', 'rule_mining', 'rules', 'rules_a', 'rules_at_resolution', 'rules_b', 'rules_involved', 'sample_count', 'samples', 'save_snapshot', 'savings_vs_no_rule', 'scan', 'schema_omitted', 'scope', 'scores', 'seams', 'search', 'search_diagnostics', 'search_pool_size', 'security_audit', 'segment', 'selection_policy', 'self_amount_floor', 'self_amount_spike_ratio', 'self_baseline_signals', 'self_min_history_events', 'self_recent_window_seconds', 'session_gap_seconds', 'sessions', 'severity', 'sha256', 'shadow', 'shadow_backtest', 'shadow_path', 'shadowed_at', 'share', 'shared_accounts', 'shared_device_min_accounts', 'shared_devices', 'side', 'signal_types', 'signals', 'significant', 'sim_consistency', 'simulate', 'single_candidates', 'skipped', 'skipped_duplicate_train_mask', 'skipped_structural_redundancy', 'slice', 'slice_eval', 'snapshot', 'snapshot_version', 'snapshots', 'source', 'span_seconds', 'speak', 'speed_kmh', 'split', 'split_ratio', 'sso', 'stale', 'stale_keys', 'started_at', 'state', 'stats', 'status', 'stop_reason', 'strategies', 'strategy', 'strategy_name', 'strategy_promote', 'strategy_register', 'strategy_replay', 'strategy_rollback', 'strategy_rules', 'strategy_shadow', 'strategy_thresholds', 'strategy_version', 'suggestions', 'summary', 'support', 'support_delta', 'tail_bucket_partial', 'tail_note', 'taken_at', 'threshold', 'threshold_calibrate', 'threshold_diff', 'threshold_propose', 'thresholds', 'thresholds_used', 'tier', 'time_grain', 'timestamp', 'tn', 'to', 'to_city', 'to_ip', 'to_ts', 'tokens', 'tool', 'tool_call_id', 'tool_calls', 'tool_count', 'tool_latency_ms', 'tool_ms', 'tool_psi', 'tool_rounds', 'tools_used', 'toolset_hash', 'top_paths', 'total', 'total_ms', 'tp', 'train', 'train_accounts', 'train_cost', 'train_count', 'train_fingerprint', 'train_label_counts', 'train_rows', 'treatment', 'treatment_desc', 'trend', 'trend_note', 'truncated', 'trusted', 'ts', 'type', 'types', 'uid', 'uid_blacklist', 'uids', 'unclassified', 'uncovered_events', 'unique_tp', 'unknown_types', 'unlabeled', 'url', 'use_current_policy', 'user_id', 'user_text', 'using_last_known_good', 'valid', 'validated', 'validation', 'validation_cost', 'validation_fingerprint', 'validation_gate', 'validation_label_counts', 'validation_rows', 'value', 'value_range', 'values', 'verdict', 'verdict_mix', 'verdicts', 'verified', 'verified_count', 'verified_reports', 'version', 'version_a', 'version_b', 'versioning', 'versions', 'warn', 'warn_threshold_days', 'warning', 'warnings', 'watch', 'watch_count', 'watched', 'watchlist', 'weak_ips', 'what_if', 'whitelist_notes', 'wide', 'window_seconds', 'window_start_ts', 'windows_total', 'wired', 'woe', 'worst_bucket', 'worst_group', 'worst_psi'))
FIELD_NAMES = FIELD_NAMES | frozenset(('evidence_refs', 'decision_id', 'event_id', 'rule_id', 'reason_codes'))
TOOL_NAMES = ('account_monitor', 'account_profile', 'adversary_watch', 'agent_behavior_drift', 'appeal_resolve', 'appeal_review', 'audit_query', 'blacklist_add', 'blacklist_query', 'blacklist_remove', 'build_dataset', 'capability_registry', 'chart_account_timeline', 'chart_cohort_features', 'chart_drift_dashboard', 'chart_threshold_sweep', 'consistency_check', 'daily_brief', 'data_health_check', 'decision_drift', 'decision_explain', 'decision_trace', 'device_intel', 'duty_ops', 'engine_status', 'experiment_register', 'experiment_report', 'experiment_start', 'experiment_stop', 'feature_catalog', 'feature_diff', 'feature_drift', 'feature_health_check', 'feature_parity_check', 'feature_risk', 'feature_stats', 'feature_validate', 'feature_version', 'feedback_pipeline', 'graph_relations', 'graylist_metrics', 'graylist_review', 'incident_list', 'incident_open', 'incident_resolve', 'incident_update', 'integration_status', 'ip_intel', 'job_cancel', 'job_result', 'job_status', 'job_submit', 'label_diff', 'label_refresh', 'label_version', 'mismatch_queue', 'mismatch_resolve', 'model_compare', 'model_drift', 'model_eval', 'model_list', 'model_promote', 'model_register', 'model_rollback', 'model_status', 'policy_history', 'production_readiness_check', 'report_query', 'rule_backtest', 'rule_draft_test', 'rule_drift', 'rule_eval', 'rule_mining', 'scan_all', 'shadow_backtest', 'slice_eval', 'strategy_diff', 'strategy_list', 'strategy_promote', 'strategy_register', 'strategy_replay', 'strategy_rollback', 'strategy_shadow', 'strategy_validate', 'threshold_calibrate', 'threshold_propose')
RESULT_SCHEMAS = {
    'account_monitor': frozenset(('_speak', '_truncated', '_version', 'account_count', 'accounts', 'amount', 'anomalous_windows', 'blacklist_signals', 'count', 'description', 'device_id', 'distinct_ip', 'error', 'event_count', 'expires_at', 'found', 'geo_jump_speed_kmh', 'geo_jumps', 'ip', 'list', 'min_gap_seconds', 'minimum', 'monitor_burst_min', 'monitor_ip_churn_min', 'monitor_rapid_gap_seconds', 'monitor_rapid_min_events', 'next_action', 'policy_version', 'properties', 'reason', 'records', 'required', 'result', 'risky_devices', 'schema_omitted', 'self_amount_floor', 'self_amount_spike_ratio', 'self_baseline_signals', 'self_min_history_events', 'self_recent_window_seconds', 'shared_device_min_accounts', 'shared_devices', 'signal_types', 'signals', 'status', 'stop_reason', 'ts', 'type', 'types', 'uid', 'whitelist_notes', 'window_seconds', 'window_start_ts', 'windows_total')),
    'account_profile': frozenset(('_speak', '_truncated', 'account', 'age_days', 'behavior_paths', 'categories', 'count', 'current_verdict', 'decision', 'description', 'device_id', 'disposal_history', 'error', 'features', 'first_order_gap_seconds', 'found', 'found_account', 'found_events', 'hit', 'ip', 'ip_types', 'list', 'ltv', 'monitor', 'next_action', 'note', 'properties', 'reason', 'records', 'register_device', 'registered_at', 'registration_flags', 'relations', 'reports_against', 'required', 'result', 'schema_omitted', 'status', 'stop_reason', 'tier', 'ts', 'type', 'uid', 'uid_blacklist', 'value', 'verified', 'whitelist')),
    'adversary_watch': frozenset(('_speak', '_truncated', '_version', 'accounts_total', 'alarm', 'alarms', 'alert_text', 'band', 'benchmark_buckets', 'benchmark_note', 'benchmark_rate', 'bucket', 'bucket_count', 'count', 'counts', 'description', 'device_id', 'dimension', 'enum', 'error', 'evade_side', 'feature', 'found', 'gang_growth', 'gang_growth_note', 'ip', 'near_miss', 'new_in_last_bucket', 'next_action', 'note', 'policy_version', 'properties', 'r002_max_gap_seconds', 'r002_min_events', 'r003_high_amount', 'rate', 'result', 'rule', 'schema_omitted', 'status', 'stop_reason', 'tail_bucket_partial', 'threshold', 'time_grain', 'trend', 'type', 'uid', 'value')),
    'agent_behavior_drift': frozenset(('_speak', '_truncated', 'alerts', 'available', 'avg_rounds', 'avg_tokens', 'baseline', 'baseline_rates', 'baseline_window', 'champion', 'count', 'current', 'current_rates', 'current_window', 'device_id', 'error', 'evaluated_at', 'found', 'ip', 'level', 'metrics', 'name', 'next_action', 'note', 'pass', 'properties', 'reject', 'relative_changes', 'result', 'review', 'schema_omitted', 'status', 'stop_reason', 'tool_psi', 'type', 'uid', 'version')),
    'appeal_resolve': frozenset(('_speak', '_truncated', 'action_id', 'appeal', 'appeal_id', 'appeal_status', 'blacklist_removed', 'claim', 'count', 'current_verdict', 'decision', 'description', 'device_id', 'dimension', 'enum', 'error', 'followup', 'found', 'ip', 'kind', 'label', 'label_set', 'list', 'ltv', 'next_action', 'note', 'pending_count', 'postmortem_logged', 'properties', 'queue', 'reason', 'recent_postmortems', 'recommendation', 'requested_at', 'required', 'result', 'rules', 'rules_at_resolution', 'rules_involved', 'schema_omitted', 'speak', 'status', 'stop_reason', 'total', 'ts', 'type', 'uid', 'uid_blacklist', 'value', 'verified_count', 'verified_reports')),
    'appeal_review': frozenset(('_speak', '_truncated', 'action_id', 'appeal', 'appeal_id', 'appeal_status', 'blacklist_removed', 'claim', 'count', 'current_verdict', 'decision', 'description', 'device_id', 'dimension', 'enum', 'error', 'followup', 'found', 'ip', 'kind', 'label', 'label_set', 'list', 'ltv', 'next_action', 'note', 'pending_count', 'postmortem_logged', 'properties', 'queue', 'reason', 'recent_postmortems', 'recommendation', 'requested_at', 'required', 'result', 'rules', 'rules_at_resolution', 'rules_involved', 'schema_omitted', 'speak', 'status', 'stop_reason', 'total', 'ts', 'type', 'uid', 'uid_blacklist', 'value', 'verified_count', 'verified_reports')),
    'audit_query': frozenset(('_speak', '_truncated', 'count', 'decided_by', 'decision', 'description', 'device_id', 'dimension', 'enum', 'error', 'found', 'ip', 'kind', 'limit', 'next_action', 'properties', 'records', 'result', 'returned', 'schema_omitted', 'status', 'stop_reason', 'type', 'uid', 'value')),
    'blacklist_add': frozenset(('_speak', '_truncated', 'action', 'action_id', 'action_kind', 'added_at', 'applied_detail', 'applied_policy_version', 'applied_version', 'approve', 'artifact_id', 'baseline_digest', 'content', 'count', 'current', 'decided_by', 'decision', 'description', 'detail', 'device_id', 'dimension', 'enum', 'error', 'exists', 'expires_at', 'expires_days', 'found', 'graylist_observe_days', 'ip', 'kind', 'list', 'minimum', 'next_action', 'note', 'operator', 'overrides', 'owner', 'prepared_at', 'properties', 'proposal_digest', 'reason', 'records', 'requested_at', 'required', 'result', 'revision', 'schema_omitted', 'scope', 'shadow', 'snapshots', 'source', 'status', 'stop_reason', 'ts', 'type', 'uid', 'value', 'values', 'version')),
    'blacklist_query': frozenset(('_speak', '_truncated', 'count', 'description', 'device_id', 'dimension', 'enum', 'error', 'expired', 'found', 'hit', 'ip', 'list', 'next_action', 'properties', 'records', 'required', 'result', 'schema_omitted', 'scope', 'speak', 'status', 'stop_reason', 'type', 'uid', 'value')),
    'blacklist_remove': frozenset(('_speak', '_truncated', 'action', 'action_id', 'action_kind', 'added_at', 'applied_detail', 'applied_policy_version', 'applied_version', 'approve', 'artifact_id', 'baseline_digest', 'content', 'count', 'current', 'decided_by', 'decision', 'description', 'detail', 'device_id', 'dimension', 'enum', 'error', 'exists', 'expires_at', 'expires_days', 'found', 'graylist_observe_days', 'ip', 'kind', 'list', 'minimum', 'next_action', 'note', 'operator', 'overrides', 'owner', 'prepared_at', 'properties', 'proposal_digest', 'reason', 'records', 'requested_at', 'required', 'result', 'revision', 'schema_omitted', 'scope', 'shadow', 'snapshots', 'source', 'status', 'stop_reason', 'ts', 'type', 'uid', 'value', 'values', 'version')),
    'build_dataset': frozenset(('_speak', '_truncated', 'columns', 'count', 'created_at', 'csv_path', 'cutoff_ts', 'description', 'device_id', 'disjoint', 'error', 'eval', 'eval_accounts', 'eval_count', 'eval_fingerprint', 'feature_source', 'fingerprint', 'found', 'ip', 'label', 'label_counts', 'leakage_gate', 'manifest', 'manifest_path', 'next_action', 'note', 'point_in_time', 'properties', 'result', 'rows', 'schema_omitted', 'side', 'skipped_no_events', 'split', 'split_ratio', 'status', 'stop_reason', 'train', 'train_accounts', 'train_count', 'train_fingerprint', 'ts', 'type', 'uid')),
    'capability_registry': frozenset(('_speak', '_truncated', 'appeal_resolve', 'approve', 'approve_human_only', 'blacklist_add', 'blacklist_remove', 'build_dataset', 'by_kind', 'by_level', 'chart_account_timeline', 'chart_cohort_features', 'chart_drift_dashboard', 'chart_threshold_sweep', 'count', 'deny', 'device_id', 'duty_ops', 'error', 'execute', 'experiment_register', 'experiment_start', 'experiment_stop', 'feature_risk', 'feature_version', 'found', 'incident_open', 'incident_resolve', 'incident_update', 'ip', 'job_cancel', 'job_submit', 'kind', 'label_refresh', 'label_version', 'level', 'mismatch_resolve', 'model_eval', 'model_promote', 'model_register', 'model_rollback', 'next_action', 'note', 'properties', 'propose', 'read', 'reason', 'recent', 'result', 'rule_backtest', 'rule_draft_test', 'rule_mining', 'schema_omitted', 'security_audit', 'shadow_backtest', 'simulate', 'slice_eval', 'status', 'stop_reason', 'strategy_promote', 'strategy_register', 'strategy_replay', 'strategy_rollback', 'strategy_shadow', 'threshold_calibrate', 'threshold_propose', 'tool', 'tool_count', 'total', 'ts', 'type', 'uid', 'unclassified')),
    'chart_account_timeline': frozenset(('_speak', '_truncated', 'accounts', 'accounts_evaluated', 'aggregate_insensitive', 'alarm_count', 'alarms', 'amount', 'best_by_f1', 'bucket', 'buckets', 'busiest_window_events', 'chart_path', 'color', 'count', 'description', 'device_id', 'devices', 'distinct_device', 'distinct_ip', 'dt', 'enum', 'error', 'event_count', 'event_types', 'f1', 'feature', 'features', 'flag=review+reject', 'flag_rate', 'found', 'fraud', 'fraud_rate', 'from_city', 'from_ts', 'high', 'ip', 'ips', 'items', 'iv', 'kyc_level', 'label', 'list', 'low', 'ltv', 'medium', 'monitor_burst_min', 'near_miss', 'next_action', 'normal', 'note', 'nothing_to_plot', 'operating_points', 'param', 'pass', 'path', 'per_account', 'precision', 'predicted', 'properties', 'psi', 'r002_max_gap_seconds', 'r002_min_events', 'r002_reject_min_ips', 'r003_cashout_max_amount', 'r003_cashout_min_coupons', 'r003_cashout_window_seconds', 'r003_high_amount', 'r004_max_account_age_seconds', 'r004_min_amount', 'r005_max_account_age_seconds', 'r005_min_register_score', 'r006_reject_emulator', 'r006_reject_hook', 'r006_reject_rooted', 'rate', 'recall', 'records', 'register_channel', 'register_method', 'registered_at', 'reject', 'required', 'result', 'review', 'rows', 'rule', 'rule_hits_fraud', 'rule_hits_normal', 'rule_id', 'rules', 'schema_omitted', 'signals', 'span_seconds', 'speed_kmh', 'status', 'stop_reason', 'summary', 'tier', 'time_grain', 'to_city', 'to_ts', 'top_paths', 'trend', 'ts', 'type', 'types', 'uid', 'unlabeled', 'value', 'values', 'verdict_mix', 'window_seconds', 'window_start_ts')),
    'chart_cohort_features': frozenset(('_speak', '_truncated', 'accounts', 'accounts_evaluated', 'aggregate_insensitive', 'alarm_count', 'alarms', 'amount', 'best_by_f1', 'bucket', 'buckets', 'busiest_window_events', 'chart_path', 'color', 'count', 'description', 'device_id', 'devices', 'distinct_device', 'distinct_ip', 'dt', 'enum', 'error', 'event_count', 'event_types', 'f1', 'feature', 'features', 'flag=review+reject', 'flag_rate', 'found', 'fraud', 'fraud_rate', 'from_city', 'from_ts', 'high', 'ip', 'ips', 'items', 'iv', 'kyc_level', 'label', 'list', 'low', 'ltv', 'medium', 'monitor_burst_min', 'near_miss', 'next_action', 'normal', 'note', 'nothing_to_plot', 'operating_points', 'param', 'pass', 'path', 'per_account', 'precision', 'predicted', 'properties', 'psi', 'r002_max_gap_seconds', 'r002_min_events', 'r002_reject_min_ips', 'r003_cashout_max_amount', 'r003_cashout_min_coupons', 'r003_cashout_window_seconds', 'r003_high_amount', 'r004_max_account_age_seconds', 'r004_min_amount', 'r005_max_account_age_seconds', 'r005_min_register_score', 'r006_reject_emulator', 'r006_reject_hook', 'r006_reject_rooted', 'rate', 'recall', 'records', 'register_channel', 'register_method', 'registered_at', 'reject', 'required', 'result', 'review', 'rows', 'rule', 'rule_hits_fraud', 'rule_hits_normal', 'rule_id', 'rules', 'schema_omitted', 'signals', 'span_seconds', 'speed_kmh', 'status', 'stop_reason', 'summary', 'tier', 'time_grain', 'to_city', 'to_ts', 'top_paths', 'trend', 'ts', 'type', 'types', 'uid', 'unlabeled', 'value', 'values', 'verdict_mix', 'window_seconds', 'window_start_ts')),
    'chart_drift_dashboard': frozenset(('_speak', '_truncated', 'accounts', 'accounts_evaluated', 'aggregate_insensitive', 'alarm_count', 'alarms', 'amount', 'best_by_f1', 'bucket', 'buckets', 'busiest_window_events', 'chart_path', 'color', 'count', 'description', 'device_id', 'devices', 'distinct_device', 'distinct_ip', 'dt', 'enum', 'error', 'event_count', 'event_types', 'f1', 'feature', 'features', 'flag=review+reject', 'flag_rate', 'found', 'fraud', 'fraud_rate', 'from_city', 'from_ts', 'high', 'ip', 'ips', 'items', 'iv', 'kyc_level', 'label', 'list', 'low', 'ltv', 'medium', 'monitor_burst_min', 'near_miss', 'next_action', 'normal', 'note', 'nothing_to_plot', 'operating_points', 'param', 'pass', 'path', 'per_account', 'precision', 'predicted', 'properties', 'psi', 'r002_max_gap_seconds', 'r002_min_events', 'r002_reject_min_ips', 'r003_cashout_max_amount', 'r003_cashout_min_coupons', 'r003_cashout_window_seconds', 'r003_high_amount', 'r004_max_account_age_seconds', 'r004_min_amount', 'r005_max_account_age_seconds', 'r005_min_register_score', 'r006_reject_emulator', 'r006_reject_hook', 'r006_reject_rooted', 'rate', 'recall', 'records', 'register_channel', 'register_method', 'registered_at', 'reject', 'required', 'result', 'review', 'rows', 'rule', 'rule_hits_fraud', 'rule_hits_normal', 'rule_id', 'rules', 'schema_omitted', 'signals', 'span_seconds', 'speed_kmh', 'status', 'stop_reason', 'summary', 'tier', 'time_grain', 'to_city', 'to_ts', 'top_paths', 'trend', 'ts', 'type', 'types', 'uid', 'unlabeled', 'value', 'values', 'verdict_mix', 'window_seconds', 'window_start_ts')),
    'chart_threshold_sweep': frozenset(('_speak', '_truncated', 'accounts', 'accounts_evaluated', 'aggregate_insensitive', 'alarm_count', 'alarms', 'amount', 'best_by_f1', 'bucket', 'buckets', 'busiest_window_events', 'chart_path', 'color', 'count', 'description', 'device_id', 'devices', 'distinct_device', 'distinct_ip', 'dt', 'enum', 'error', 'event_count', 'event_types', 'f1', 'feature', 'features', 'flag=review+reject', 'flag_rate', 'found', 'fraud', 'fraud_rate', 'from_city', 'from_ts', 'high', 'ip', 'ips', 'items', 'iv', 'kyc_level', 'label', 'list', 'low', 'ltv', 'medium', 'monitor_burst_min', 'near_miss', 'next_action', 'normal', 'note', 'nothing_to_plot', 'operating_points', 'param', 'pass', 'path', 'per_account', 'precision', 'predicted', 'properties', 'psi', 'r002_max_gap_seconds', 'r002_min_events', 'r002_reject_min_ips', 'r003_cashout_max_amount', 'r003_cashout_min_coupons', 'r003_cashout_window_seconds', 'r003_high_amount', 'r004_max_account_age_seconds', 'r004_min_amount', 'r005_max_account_age_seconds', 'r005_min_register_score', 'r006_reject_emulator', 'r006_reject_hook', 'r006_reject_rooted', 'rate', 'recall', 'records', 'register_channel', 'register_method', 'registered_at', 'reject', 'required', 'result', 'review', 'rows', 'rule', 'rule_hits_fraud', 'rule_hits_normal', 'rule_id', 'rules', 'schema_omitted', 'signals', 'span_seconds', 'speed_kmh', 'status', 'stop_reason', 'summary', 'tier', 'time_grain', 'to_city', 'to_ts', 'top_paths', 'trend', 'ts', 'type', 'types', 'uid', 'unlabeled', 'value', 'values', 'verdict_mix', 'window_seconds', 'window_start_ts')),
    'consistency_check': frozenset(('skipped_decisions', '_overridden', '_speak', '_truncated', 'action', 'agree', 'available', 'cause', 'compared', 'count', 'description', 'device_id', 'enum', 'error', 'found', 'fresh_open', 'hits', 'integrity_warning', 'ip', 'items', 'key', 'limit', 'local', 'local_rules', 'log_score', 'master_mismatches', 'master_score', 'max_sim_mismatch_rate', 'mismatch_queue', 'mismatch_queue_note', 'mismatch_rate', 'mismatches', 'next_action', 'note', 'open', 'opened_at', 'orphan_decisions', 'prod', 'prod_rules', 'properties', 'r', 'required', 'resolved', 'resolved_at', 'result', 'returned', 'rule_id', 'schema_omitted', 'stale', 'stats', 'status', 'stop_reason', 'total', 'trusted', 'ts', 'type', 'uid', 'uncovered_events', 'warning')),
    'daily_brief': frozenset(('_speak', '_truncated', 'acked_alarms', 'acked_count', 'active', 'alert_count', 'alerts', 'appeals_pending', 'count', 'device_id', 'error', 'found', 'ip', 'next_action', 'note', 'pass_count', 'postmortems_total', 'properties', 'quiet', 'reject', 'result', 'review', 'schema_omitted', 'sim_consistency', 'status', 'stop_reason', 'type', 'uid', 'verdicts', 'watched')),
    'data_health_check': frozenset(('_speak', '_truncated', 'count', 'dataset', 'detail', 'device_id', 'error', 'errors', 'exists', 'files', 'found', 'ip', 'issues', 'issues_total', 'next_action', 'note', 'notes', 'parse_ok', 'properties', 'records', 'result', 'samples', 'schema_omitted', 'severity', 'status', 'stop_reason', 'summary', 'type', 'uid', 'values', 'warning', 'warnings')),
    'decision_drift': frozenset(('_speak', '_truncated', 'alerts', 'available', 'avg_rounds', 'avg_tokens', 'baseline', 'baseline_rates', 'baseline_window', 'champion', 'count', 'current', 'current_rates', 'current_window', 'device_id', 'error', 'evaluated_at', 'found', 'ip', 'level', 'metrics', 'name', 'next_action', 'note', 'pass', 'properties', 'reject', 'relative_changes', 'result', 'review', 'schema_omitted', 'status', 'stop_reason', 'tool_psi', 'type', 'uid', 'version')),
    'decision_explain': frozenset(('_speak', '_truncated', 'action', 'agent_cannot_override', 'approver', 'combine_score', 'count', 'decision', 'decision_combine', 'decision_id', 'degraded', 'description', 'device_id', 'engine_source', 'error', 'escalate_to_human', 'event', 'event_id', 'explained_at', 'feature_snapshot_version', 'found', 'hits', 'input_fingerprint', 'ip', 'model_version', 'name', 'next_action', 'note', 'policy_version', 'properties', 'reason_codes', 'record', 'required', 'result', 'schema_omitted', 'status', 'stop_reason', 'strategy_version', 'timestamp', 'ts', 'type', 'uid', 'version')),
    'decision_trace': frozenset(('_speak', '_truncated', 'action', 'agent_cannot_override', 'approver', 'combine_score', 'count', 'decision', 'decision_combine', 'decision_id', 'degraded', 'description', 'device_id', 'engine_source', 'error', 'escalate_to_human', 'event', 'event_id', 'explained_at', 'feature_snapshot_version', 'found', 'hits', 'input_fingerprint', 'ip', 'model_version', 'name', 'next_action', 'note', 'policy_version', 'properties', 'reason_codes', 'record', 'required', 'result', 'schema_omitted', 'status', 'stop_reason', 'strategy_version', 'timestamp', 'ts', 'type', 'uid', 'version')),
    'device_intel': frozenset(('_speak', '_truncated', 'accounts', 'action', 'count', 'description', 'device_id', 'emulator_brand', 'error', 'found', 'from_city', 'from_ip', 'from_ts', 'ip', 'km', 'known', 'lat', 'lon', 'member_verdicts', 'minutes', 'next_action', 'predicted', 'properties', 'required', 'result', 'risk', 'rules', 'schema_omitted', 'segment', 'speed_kmh', 'status', 'stop_reason', 'to_city', 'to_ip', 'to_ts', 'ts', 'type', 'uid')),
    'duty_ops': frozenset(('_speak', '_truncated', 'acked_alarms', 'acked_at', 'acked_count', 'action', 'active', 'added_at', 'alarm', 'alerts', 'count', 'decision', 'description', 'device_id', 'dimension', 'entry', 'enum', 'error', 'escalated_count', 'fingerprint', 'found', 'ip', 'kind', 'next_action', 'note', 'properties', 'reason', 'required', 'result', 'rules', 'schema_omitted', 'severity', 'shared_accounts', 'status', 'stop_reason', 'ts', 'type', 'uid', 'value', 'verdict', 'watch', 'watch_count', 'watchlist')),
    'engine_status': frozenset(('_speak', '_truncated', 'count', 'device_id', 'error', 'found', 'ip', 'next_action', 'properties', 'result', 'schema_omitted', 'status', 'stop_reason', 'type', 'uid')),
    'experiment_register': frozenset(('_speak', '_truncated', 'control', 'control_desc', 'count', 'created_at', 'data', 'dataset_fingerprint', 'decision_criteria', 'description', 'device_id', 'error', 'experiment_id', 'finished_at', 'found', 'ip', 'items', 'kind', 'metrics', 'name', 'next_action', 'population_rule', 'properties', 'required', 'result', 'schema_omitted', 'started_at', 'status', 'stop_reason', 'treatment', 'treatment_desc', 'type', 'uid')),
    'experiment_report': frozenset(('_speak', '_truncated', 'control', 'control_desc', 'count', 'created_at', 'data', 'dataset_fingerprint', 'decision_criteria', 'description', 'device_id', 'error', 'experiment_id', 'finished_at', 'found', 'ip', 'items', 'kind', 'metrics', 'name', 'next_action', 'population_rule', 'properties', 'required', 'result', 'schema_omitted', 'started_at', 'status', 'stop_reason', 'treatment', 'treatment_desc', 'type', 'uid')),
    'experiment_start': frozenset(('_speak', '_truncated', 'control', 'control_desc', 'count', 'created_at', 'data', 'dataset_fingerprint', 'decision_criteria', 'description', 'device_id', 'error', 'experiment_id', 'finished_at', 'found', 'ip', 'items', 'kind', 'metrics', 'name', 'next_action', 'population_rule', 'properties', 'required', 'result', 'schema_omitted', 'started_at', 'status', 'stop_reason', 'treatment', 'treatment_desc', 'type', 'uid')),
    'experiment_stop': frozenset(('_speak', '_truncated', 'control', 'control_desc', 'count', 'created_at', 'data', 'dataset_fingerprint', 'decision_criteria', 'description', 'device_id', 'error', 'experiment_id', 'finished_at', 'found', 'ip', 'items', 'kind', 'metrics', 'name', 'next_action', 'population_rule', 'properties', 'required', 'result', 'schema_omitted', 'started_at', 'status', 'stop_reason', 'treatment', 'treatment_desc', 'type', 'uid')),
    'feature_catalog': frozenset(('_speak', '_truncated', 'accounts', 'amount', 'as_of_ts', 'checked_against_uid', 'consistency_ok', 'consumers', 'count', 'coupon_claims', 'coupon_min_gap_seconds', 'current_version', 'deciles', 'definition', 'definition_hash', 'description', 'device_id', 'devices', 'dimension', 'distinct_device', 'distinct_ip', 'drift', 'entries', 'entry_count', 'error', 'event_count', 'event_types', 'feats', 'feature_count', 'features', 'found', 'group', 'groups', 'idx', 'ip', 'ips', 'key', 'latest_version', 'login_to_order_min_seconds', 'mad', 'min_gap_seconds', 'missing', 'missing_device_events', 'missing_ip_events', 'n', 'next_action', 'note', 'order_amount_max', 'order_amount_sum', 'order_count', 'p50', 'p90', 'p99', 'p999', 'path', 'pit', 'point_in_time', 'properties', 'required', 'result', 'schema_omitted', 'session_gap_seconds', 'sessions', 'shared_device_accounts', 'source', 'span_seconds', 'stale_keys', 'status', 'stop_reason', 'taken_at', 'top_paths', 'ts', 'type', 'uid', 'valid', 'value', 'version', 'version_a', 'version_b', 'window_seconds')),
    'feature_diff': frozenset(('_speak', '_truncated', 'accounts', 'amount', 'as_of_ts', 'checked_against_uid', 'consistency_ok', 'consumers', 'count', 'coupon_claims', 'coupon_min_gap_seconds', 'current_version', 'deciles', 'definition', 'definition_hash', 'description', 'device_id', 'devices', 'dimension', 'distinct_device', 'distinct_ip', 'drift', 'entries', 'entry_count', 'error', 'event_count', 'event_types', 'feats', 'feature_count', 'features', 'found', 'group', 'groups', 'idx', 'ip', 'ips', 'key', 'latest_version', 'login_to_order_min_seconds', 'mad', 'min_gap_seconds', 'missing', 'missing_device_events', 'missing_ip_events', 'n', 'next_action', 'note', 'order_amount_max', 'order_amount_sum', 'order_count', 'p50', 'p90', 'p99', 'p999', 'path', 'pit', 'point_in_time', 'properties', 'required', 'result', 'schema_omitted', 'session_gap_seconds', 'sessions', 'shared_device_accounts', 'source', 'span_seconds', 'stale_keys', 'status', 'stop_reason', 'taken_at', 'top_paths', 'ts', 'type', 'uid', 'valid', 'value', 'version', 'version_a', 'version_b', 'window_seconds')),
    'feature_drift': frozenset(('_speak', '_truncated', 'accounts', 'alarm', 'alarms', 'alert_text', 'amount', 'benchmark', 'benchmark_buckets', 'benchmark_note', 'benchmark_rate', 'bucket', 'bucket_count', 'buckets', 'count', 'coupon_claims', 'day', 'description', 'device_id', 'distinct_device', 'distinct_ip', 'enum', 'error', 'event_count', 'event_type_mix', 'events', 'features', 'flag_rate', 'flag_rate_asof', 'found', 'group_col', 'groups', 'hour', 'ip', 'items', 'level', 'mean', 'min_gap_seconds', 'missing_rate', 'missing_values', 'next_action', 'note', 'order_amount_max', 'p50', 'policy_shift_note', 'predicted', 'properties', 'psi', 'psi_bins', 'psi_by_group', 'psi_include_missing', 'psi_min_bin_frac', 'psi_reference', 'rate', 'reject', 'reject_rate', 'result', 'review', 'review_rate', 'rules', 'schema_omitted', 'status', 'stop_reason', 'tail_bucket_partial', 'tail_note', 'time_grain', 'trend', 'trend_note', 'ts', 'type', 'uid', 'verdict_mix', 'worst_bucket', 'worst_group', 'worst_psi')),
    'feature_health_check': frozenset(('_speak', '_truncated', 'accounts_checked', 'age_days', 'checks', 'count', 'current', 'dataset_fingerprint', 'device_id', 'distribution_shift', 'enum_drift', 'error', 'fail', 'feature', 'features', 'found', 'freshness', 'ip', 'issues', 'known_types', 'last_event_ts', 'level', 'missingness', 'next_action', 'note', 'null_rate', 'ok', 'percentile', 'properties', 'rel_change', 'result', 'schema_omitted', 'snapshot', 'snapshot_version', 'status', 'stop_reason', 'summary', 'ts', 'type', 'uid', 'unknown_types', 'value', 'value_range', 'warn', 'warn_threshold_days')),
    'feature_parity_check': frozenset(('_speak', '_truncated', 'as_of_ts', 'checked', 'count', 'description', 'device_id', 'diff_count', 'diffs', 'error', 'failed_accounts', 'found', 'ip', 'items', 'key', 'next_action', 'note', 'offline', 'online', 'online_impl', 'passed', 'properties', 'result', 'schema_omitted', 'source', 'status', 'stop_reason', 'ts', 'type', 'uid', 'uids', 'verdict', 'window_seconds')),
    'feature_risk': frozenset(('_speak', '_truncated', 'auc', 'bin', 'bins', 'buckets', 'count', 'decay_alarm', 'decay_alarms', 'description', 'device_id', 'enum', 'error', 'features', 'found', 'fraud_rate', 'include_bins', 'ip', 'items', 'iv', 'iv_insufficient', 'iv_reference', 'ks', 'label', 'label_observation', 'level', 'lift', 'lift_bin', 'missing_rate_fraud', 'missing_rate_normal', 'n', 'n_bins', 'n_fraud', 'n_labeled', 'n_normal', 'next_action', 'note', 'properties', 'ranking_by_iv', 'result', 'risk_direction', 'risk_trend', 'schema_omitted', 'share', 'status', 'stop_reason', 'tail_bucket_partial', 'time_grain', 'type', 'uid', 'woe')),
    'feature_stats': frozenset(('_speak', '_truncated', 'accounts_per_device_max', 'accounts_per_ip_max', 'as_of_ts', 'behavior', 'count', 'description', 'device_id', 'devices', 'error', 'found', 'ip', 'ips', 'login_to_order_min_seconds', 'next_action', 'population_percentile', 'properties', 'required', 'result', 'schema_omitted', 'sessions', 'status', 'stop_reason', 'top_paths', 'type', 'uid', 'window_seconds')),
    'feature_validate': frozenset(('_speak', '_truncated', 'accounts', 'amount', 'as_of_ts', 'checked_against_uid', 'consistency_ok', 'consumers', 'count', 'coupon_claims', 'coupon_min_gap_seconds', 'current_version', 'deciles', 'definition', 'definition_hash', 'description', 'device_id', 'devices', 'dimension', 'distinct_device', 'distinct_ip', 'drift', 'entries', 'entry_count', 'error', 'event_count', 'event_types', 'feats', 'feature_count', 'features', 'found', 'group', 'groups', 'idx', 'ip', 'ips', 'key', 'latest_version', 'login_to_order_min_seconds', 'mad', 'min_gap_seconds', 'missing', 'missing_device_events', 'missing_ip_events', 'n', 'next_action', 'note', 'order_amount_max', 'order_amount_sum', 'order_count', 'p50', 'p90', 'p99', 'p999', 'path', 'pit', 'point_in_time', 'properties', 'required', 'result', 'schema_omitted', 'session_gap_seconds', 'sessions', 'shared_device_accounts', 'source', 'span_seconds', 'stale_keys', 'status', 'stop_reason', 'taken_at', 'top_paths', 'ts', 'type', 'uid', 'valid', 'value', 'version', 'version_a', 'version_b', 'window_seconds')),
    'feature_version': frozenset(('_speak', '_truncated', 'accounts', 'amount', 'as_of_ts', 'checked_against_uid', 'consistency_ok', 'consumers', 'count', 'coupon_claims', 'coupon_min_gap_seconds', 'current_version', 'deciles', 'definition', 'definition_hash', 'description', 'device_id', 'devices', 'dimension', 'distinct_device', 'distinct_ip', 'drift', 'entries', 'entry_count', 'error', 'event_count', 'event_types', 'feats', 'feature_count', 'features', 'found', 'group', 'groups', 'idx', 'ip', 'ips', 'key', 'latest_version', 'login_to_order_min_seconds', 'mad', 'min_gap_seconds', 'missing', 'missing_device_events', 'missing_ip_events', 'n', 'next_action', 'note', 'order_amount_max', 'order_amount_sum', 'order_count', 'p50', 'p90', 'p99', 'p999', 'path', 'pit', 'point_in_time', 'properties', 'required', 'result', 'schema_omitted', 'session_gap_seconds', 'sessions', 'shared_device_accounts', 'source', 'span_seconds', 'stale_keys', 'status', 'stop_reason', 'taken_at', 'top_paths', 'ts', 'type', 'uid', 'valid', 'value', 'version', 'version_a', 'version_b', 'window_seconds')),
    'feedback_pipeline': frozenset(('_speak', '_truncated', 'action', 'analyst_overrides', 'candidates', 'count', 'device_id', 'error', 'evidence', 'found', 'incident_id', 'incident_type', 'ip', 'key', 'kind', 'label_conflicts', 'next_action', 'note', 'open_incidents', 'open_mismatches', 'pending_appeals', 'properties', 'result', 'schema_omitted', 'status', 'stop_reason', 'summary', 'type', 'uid')),
    'graph_relations': frozenset(('_speak', '_truncated', 'account_count', 'accounts', 'added_at', 'alpha', 'as_of_ts', 'blacklist_evidence', 'blacklist_hits', 'canonical_resource_id', 'chart_note', 'chart_path', 'component_count', 'components', 'count', 'description', 'device_flags', 'device_id', 'device_summary', 'devices', 'dimension', 'edge_evidence', 'edgecolor', 'entity_generation', 'error', 'expires_at', 'facecolor', 'found', 'generations', 'interpretation', 'invalid_events', 'ip', 'ips', 'known_labels', 'label', 'limitations', 'limits', 'list', 'max_component_hops', 'max_component_nodes', 'max_components', 'max_events', 'max_expanded_nodes', 'max_nodes', 'max_resource_degree', 'member_verdicts', 'member_verdicts_status', 'min_accounts', 'next_action', 'pad', 'properties', 'resource_keys', 'result', 'schema_omitted', 'status', 'stop_reason', 'strong', 'truncated', 'type', 'uid', 'value', 'weak_ips', 'window_seconds')),
    'graylist_metrics': frozenset(('_speak', '_truncated', 'added_at', 'count', 'days_observed', 'device_id', 'dimension', 'dwell_days', 'entries', 'error', 'flagged_accounts', 'found', 'fp_cost_est', 'gray_active', 'gray_total', 'graylist_observe_days', 'graylist_promote_min_review', 'ip', 'linked_accounts', 'list', 'next_action', 'note', 'observe', 'p50', 'p90', 'promote_n', 'promote_rate', 'promote_to_black', 'properties', 'rate_basis', 'reason', 'recommendation', 'recommendation_mix', 'recommendations', 'release', 'release_n', 'release_rate', 'result', 'schema_omitted', 'source', 'status', 'stop_reason', 'ts', 'type', 'uid', 'value', 'verified_reports')),
    'graylist_review': frozenset(('_speak', '_truncated', 'added_at', 'count', 'days_observed', 'device_id', 'dimension', 'dwell_days', 'entries', 'error', 'flagged_accounts', 'found', 'fp_cost_est', 'gray_active', 'gray_total', 'graylist_observe_days', 'graylist_promote_min_review', 'ip', 'linked_accounts', 'list', 'next_action', 'note', 'observe', 'p50', 'p90', 'promote_n', 'promote_rate', 'promote_to_black', 'properties', 'rate_basis', 'reason', 'recommendation', 'recommendation_mix', 'recommendations', 'release', 'release_n', 'release_rate', 'result', 'schema_omitted', 'source', 'status', 'stop_reason', 'ts', 'type', 'uid', 'value', 'verified_reports')),
    'incident_list': frozenset(('_speak', '_truncated', 'affected_model', 'affected_strategy', 'count', 'created_at', 'decision_ids', 'description', 'device_id', 'enum', 'error', 'found', 'incident_id', 'incident_type', 'incidents', 'ip', 'items', 'mismatch_ids', 'next_action', 'note', 'notes', 'owner', 'properties', 'required', 'resolution', 'resolved_at', 'result', 'root_cause', 'schema_omitted', 'status', 'stop_reason', 'summary', 'ts', 'type', 'uid')),
    'incident_open': frozenset(('_speak', '_truncated', 'affected_model', 'affected_strategy', 'count', 'created_at', 'decision_ids', 'description', 'device_id', 'enum', 'error', 'found', 'incident_id', 'incident_type', 'incidents', 'ip', 'items', 'mismatch_ids', 'next_action', 'note', 'notes', 'owner', 'properties', 'required', 'resolution', 'resolved_at', 'result', 'root_cause', 'schema_omitted', 'status', 'stop_reason', 'summary', 'ts', 'type', 'uid')),
    'incident_resolve': frozenset(('_speak', '_truncated', 'affected_model', 'affected_strategy', 'count', 'created_at', 'decision_ids', 'description', 'device_id', 'enum', 'error', 'found', 'incident_id', 'incident_type', 'incidents', 'ip', 'items', 'mismatch_ids', 'next_action', 'note', 'notes', 'owner', 'properties', 'required', 'resolution', 'resolved_at', 'result', 'root_cause', 'schema_omitted', 'status', 'stop_reason', 'summary', 'ts', 'type', 'uid')),
    'incident_update': frozenset(('_speak', '_truncated', 'affected_model', 'affected_strategy', 'count', 'created_at', 'decision_ids', 'description', 'device_id', 'enum', 'error', 'found', 'incident_id', 'incident_type', 'incidents', 'ip', 'items', 'mismatch_ids', 'next_action', 'note', 'notes', 'owner', 'properties', 'required', 'resolution', 'resolved_at', 'result', 'root_cause', 'schema_omitted', 'status', 'stop_reason', 'summary', 'ts', 'type', 'uid')),
    'integration_status': frozenset(('_speak', '_truncated', 'checks', 'config_center', 'count', 'dataset_fingerprint', 'detail', 'device_id', 'dry_run', 'error', 'found', 'ip', 'level', 'mode', 'model_service', 'name', 'next_action', 'online_features', 'overall', 'properties', 'result', 'schema_omitted', 'seams', 'source', 'sso', 'status', 'stop_reason', 'summary', 'type', 'uid', 'wired')),
    'ip_intel': frozenset(('_speak', '_truncated', 'accounts', 'action', 'count', 'description', 'device_id', 'emulator_brand', 'error', 'found', 'from_city', 'from_ip', 'from_ts', 'ip', 'km', 'known', 'lat', 'lon', 'member_verdicts', 'minutes', 'next_action', 'predicted', 'properties', 'required', 'result', 'risk', 'rules', 'schema_omitted', 'segment', 'speed_kmh', 'status', 'stop_reason', 'to_city', 'to_ip', 'to_ts', 'ts', 'type', 'uid')),
    'job_cancel': frozenset(('_speak', '_truncated', 'authorization', 'backtest', 'count', 'created_at', 'dataset_build', 'description', 'device_id', 'enum', 'error', 'finished_at', 'found', 'ip', 'job_id', 'lease_until', 'model_eval', 'next_action', 'note', 'pack', 'params', 'progress', 'properties', 'replay', 'request_fingerprint', 'required', 'result', 'result_path', 'scan', 'schema_omitted', 'started_at', 'status', 'stop_reason', 'type', 'uid', 'user_text')),
    'job_result': frozenset(('_speak', '_truncated', 'authorization', 'backtest', 'count', 'created_at', 'dataset_build', 'description', 'device_id', 'enum', 'error', 'finished_at', 'found', 'ip', 'job_id', 'lease_until', 'model_eval', 'next_action', 'note', 'pack', 'params', 'progress', 'properties', 'replay', 'request_fingerprint', 'required', 'result', 'result_path', 'scan', 'schema_omitted', 'started_at', 'status', 'stop_reason', 'type', 'uid', 'user_text')),
    'job_status': frozenset(('_speak', '_truncated', 'authorization', 'backtest', 'count', 'created_at', 'dataset_build', 'description', 'device_id', 'enum', 'error', 'finished_at', 'found', 'ip', 'job_id', 'lease_until', 'model_eval', 'next_action', 'note', 'pack', 'params', 'progress', 'properties', 'replay', 'request_fingerprint', 'required', 'result', 'result_path', 'scan', 'schema_omitted', 'started_at', 'status', 'stop_reason', 'type', 'uid', 'user_text')),
    'job_submit': frozenset(('_speak', '_truncated', 'authorization', 'backtest', 'count', 'created_at', 'dataset_build', 'description', 'device_id', 'enum', 'error', 'finished_at', 'found', 'ip', 'job_id', 'lease_until', 'model_eval', 'next_action', 'note', 'pack', 'params', 'progress', 'properties', 'replay', 'request_fingerprint', 'required', 'result', 'result_path', 'scan', 'schema_omitted', 'started_at', 'status', 'stop_reason', 'type', 'uid', 'user_text')),
    'label_diff': frozenset(('_speak', '_truncated', 'added', 'appeal_id', 'changed', 'changed_count', 'count', 'decided_by', 'description', 'device_id', 'error', 'fingerprint', 'found', 'ip', 'label_count', 'labels', 'new', 'new_label', 'next_action', 'note', 'old', 'old_label', 'properties', 'removed', 'required', 'result', 'schema_omitted', 'source', 'status', 'stop_reason', 'taken_at', 'ts', 'type', 'uid', 'version_a', 'version_b')),
    'label_refresh': frozenset(('_speak', '_truncated', 'added', 'appeal_id', 'changed', 'changed_count', 'count', 'decided_by', 'description', 'device_id', 'error', 'fingerprint', 'found', 'ip', 'label_count', 'labels', 'new', 'new_label', 'next_action', 'note', 'old', 'old_label', 'properties', 'removed', 'required', 'result', 'schema_omitted', 'source', 'status', 'stop_reason', 'taken_at', 'ts', 'type', 'uid', 'version_a', 'version_b')),
    'label_version': frozenset(('_speak', '_truncated', 'added', 'appeal_id', 'changed', 'changed_count', 'count', 'decided_by', 'description', 'device_id', 'error', 'fingerprint', 'found', 'ip', 'label_count', 'labels', 'new', 'new_label', 'next_action', 'note', 'old', 'old_label', 'properties', 'removed', 'required', 'result', 'schema_omitted', 'source', 'status', 'stop_reason', 'taken_at', 'ts', 'type', 'uid', 'version_a', 'version_b')),
    'mismatch_queue': frozenset(('_overridden', '_speak', '_truncated', 'action', 'agree', 'available', 'cause', 'compared', 'count', 'description', 'device_id', 'enum', 'error', 'found', 'fresh_open', 'hits', 'integrity_warning', 'ip', 'items', 'key', 'limit', 'local', 'local_rules', 'log_score', 'master_mismatches', 'master_score', 'max_sim_mismatch_rate', 'mismatch_queue', 'mismatch_queue_note', 'mismatch_rate', 'mismatches', 'next_action', 'note', 'open', 'opened_at', 'orphan_decisions', 'prod', 'prod_rules', 'properties', 'r', 'required', 'resolved', 'resolved_at', 'result', 'returned', 'rule_id', 'schema_omitted', 'stale', 'stats', 'status', 'stop_reason', 'total', 'trusted', 'ts', 'type', 'uid', 'uncovered_events', 'warning')),
    'mismatch_resolve': frozenset(('_overridden', '_speak', '_truncated', 'action', 'agree', 'available', 'cause', 'compared', 'count', 'description', 'device_id', 'enum', 'error', 'found', 'fresh_open', 'hits', 'integrity_warning', 'ip', 'items', 'key', 'limit', 'local', 'local_rules', 'log_score', 'master_mismatches', 'master_score', 'max_sim_mismatch_rate', 'mismatch_queue', 'mismatch_queue_note', 'mismatch_rate', 'mismatches', 'next_action', 'note', 'open', 'opened_at', 'orphan_decisions', 'prod', 'prod_rules', 'properties', 'r', 'required', 'resolved', 'resolved_at', 'result', 'returned', 'rule_id', 'schema_omitted', 'stale', 'stats', 'status', 'stop_reason', 'total', 'trusted', 'ts', 'type', 'uid', 'uncovered_events', 'warning')),
    'model_compare': frozenset(('_speak', '_truncated', 'action_id', 'approval_id', 'approved_by', 'candidate', 'challenger', 'challenger_name', 'challenger_version', 'champion', 'champion_name', 'champion_version', 'champions', 'count', 'created_at', 'cutoff_ts', 'delta_f1', 'deployed_at', 'description', 'device_id', 'disjoint', 'entry', 'enum', 'error', 'eval_accounts', 'eval_count', 'eval_fingerprint', 'eval_scores', 'evaluated_at', 'failed_metrics', 'feature_catalog_version', 'found', 'gate', 'gate_delta_f1', 'gate_note', 'ip', 'kind', 'mcnemar', 'metrics', 'models', 'name', 'next_action', 'note', 'ok', 'properties', 'reason', 'reasons', 'requested_at', 'required', 'result', 'retired_at', 'schema_omitted', 'scores', 'shadow', 'split_cutoff_ts', 'split_disjoint', 'status', 'stop_reason', 'to', 'train_accounts', 'train_count', 'train_fingerprint', 'type', 'uid', 'version')),
    'model_drift': frozenset(('_speak', '_truncated', 'alerts', 'available', 'avg_rounds', 'avg_tokens', 'baseline', 'baseline_rates', 'baseline_window', 'champion', 'count', 'current', 'current_rates', 'current_window', 'device_id', 'error', 'evaluated_at', 'found', 'ip', 'level', 'metrics', 'name', 'next_action', 'note', 'pass', 'properties', 'reject', 'relative_changes', 'result', 'review', 'schema_omitted', 'status', 'stop_reason', 'tool_psi', 'type', 'uid', 'version')),
    'model_eval': frozenset(('_speak', '_truncated', 'action_id', 'approval_id', 'approved_by', 'candidate', 'challenger', 'challenger_name', 'challenger_version', 'champion', 'champion_name', 'champion_version', 'champions', 'count', 'created_at', 'cutoff_ts', 'delta_f1', 'deployed_at', 'description', 'device_id', 'disjoint', 'entry', 'enum', 'error', 'eval_accounts', 'eval_count', 'eval_fingerprint', 'eval_scores', 'evaluated_at', 'failed_metrics', 'feature_catalog_version', 'found', 'gate', 'gate_delta_f1', 'gate_note', 'ip', 'kind', 'mcnemar', 'metrics', 'models', 'name', 'next_action', 'note', 'ok', 'properties', 'reason', 'reasons', 'requested_at', 'required', 'result', 'retired_at', 'schema_omitted', 'scores', 'shadow', 'split_cutoff_ts', 'split_disjoint', 'status', 'stop_reason', 'to', 'train_accounts', 'train_count', 'train_fingerprint', 'type', 'uid', 'version')),
    'model_list': frozenset(('_speak', '_truncated', 'action_id', 'approval_id', 'approved_by', 'candidate', 'challenger', 'challenger_name', 'challenger_version', 'champion', 'champion_name', 'champion_version', 'champions', 'count', 'created_at', 'cutoff_ts', 'delta_f1', 'deployed_at', 'description', 'device_id', 'disjoint', 'entry', 'enum', 'error', 'eval_accounts', 'eval_count', 'eval_fingerprint', 'eval_scores', 'evaluated_at', 'failed_metrics', 'feature_catalog_version', 'found', 'gate', 'gate_delta_f1', 'gate_note', 'ip', 'kind', 'mcnemar', 'metrics', 'models', 'name', 'next_action', 'note', 'ok', 'properties', 'reason', 'reasons', 'requested_at', 'required', 'result', 'retired_at', 'schema_omitted', 'scores', 'shadow', 'split_cutoff_ts', 'split_disjoint', 'status', 'stop_reason', 'to', 'train_accounts', 'train_count', 'train_fingerprint', 'type', 'uid', 'version')),
    'model_promote': frozenset(('_speak', '_truncated', 'action_id', 'approval_id', 'approved_by', 'candidate', 'challenger', 'challenger_name', 'challenger_version', 'champion', 'champion_name', 'champion_version', 'champions', 'count', 'created_at', 'cutoff_ts', 'delta_f1', 'deployed_at', 'description', 'device_id', 'disjoint', 'entry', 'enum', 'error', 'eval_accounts', 'eval_count', 'eval_fingerprint', 'eval_scores', 'evaluated_at', 'failed_metrics', 'feature_catalog_version', 'found', 'gate', 'gate_delta_f1', 'gate_note', 'ip', 'kind', 'mcnemar', 'metrics', 'models', 'name', 'next_action', 'note', 'ok', 'properties', 'reason', 'reasons', 'requested_at', 'required', 'result', 'retired_at', 'schema_omitted', 'scores', 'shadow', 'split_cutoff_ts', 'split_disjoint', 'status', 'stop_reason', 'to', 'train_accounts', 'train_count', 'train_fingerprint', 'type', 'uid', 'version')),
    'model_register': frozenset(('_speak', '_truncated', 'action_id', 'approval_id', 'approved_by', 'candidate', 'challenger', 'challenger_name', 'challenger_version', 'champion', 'champion_name', 'champion_version', 'champions', 'count', 'created_at', 'cutoff_ts', 'delta_f1', 'deployed_at', 'description', 'device_id', 'disjoint', 'entry', 'enum', 'error', 'eval_accounts', 'eval_count', 'eval_fingerprint', 'eval_scores', 'evaluated_at', 'failed_metrics', 'feature_catalog_version', 'found', 'gate', 'gate_delta_f1', 'gate_note', 'ip', 'kind', 'mcnemar', 'metrics', 'models', 'name', 'next_action', 'note', 'ok', 'properties', 'reason', 'reasons', 'requested_at', 'required', 'result', 'retired_at', 'schema_omitted', 'scores', 'shadow', 'split_cutoff_ts', 'split_disjoint', 'status', 'stop_reason', 'to', 'train_accounts', 'train_count', 'train_fingerprint', 'type', 'uid', 'version')),
    'model_rollback': frozenset(('_speak', '_truncated', 'action_id', 'approval_id', 'approved_by', 'candidate', 'challenger', 'challenger_name', 'challenger_version', 'champion', 'champion_name', 'champion_version', 'champions', 'count', 'created_at', 'cutoff_ts', 'delta_f1', 'deployed_at', 'description', 'device_id', 'disjoint', 'entry', 'enum', 'error', 'eval_accounts', 'eval_count', 'eval_fingerprint', 'eval_scores', 'evaluated_at', 'failed_metrics', 'feature_catalog_version', 'found', 'gate', 'gate_delta_f1', 'gate_note', 'ip', 'kind', 'mcnemar', 'metrics', 'models', 'name', 'next_action', 'note', 'ok', 'properties', 'reason', 'reasons', 'requested_at', 'required', 'result', 'retired_at', 'schema_omitted', 'scores', 'shadow', 'split_cutoff_ts', 'split_disjoint', 'status', 'stop_reason', 'to', 'train_accounts', 'train_count', 'train_fingerprint', 'type', 'uid', 'version')),
    'model_status': frozenset(('_speak', '_truncated', 'action_id', 'approval_id', 'approved_by', 'candidate', 'challenger', 'challenger_name', 'challenger_version', 'champion', 'champion_name', 'champion_version', 'champions', 'count', 'created_at', 'cutoff_ts', 'delta_f1', 'deployed_at', 'description', 'device_id', 'disjoint', 'entry', 'enum', 'error', 'eval_accounts', 'eval_count', 'eval_fingerprint', 'eval_scores', 'evaluated_at', 'failed_metrics', 'feature_catalog_version', 'found', 'gate', 'gate_delta_f1', 'gate_note', 'ip', 'kind', 'mcnemar', 'metrics', 'models', 'name', 'next_action', 'note', 'ok', 'properties', 'reason', 'reasons', 'requested_at', 'required', 'result', 'retired_at', 'schema_omitted', 'scores', 'shadow', 'split_cutoff_ts', 'split_disjoint', 'status', 'stop_reason', 'to', 'train_accounts', 'train_count', 'train_fingerprint', 'type', 'uid', 'version')),
    'policy_history': frozenset(('_overridden', '_speak', '_truncated', '_version', 'active_version', 'approved_by', 'baseline_snapshot', 'combine_weight_reject', 'combine_weight_review', 'count', 'decision_combine', 'defaults', 'defaults_in_use', 'device_id', 'effective_from', 'error', 'found', 'geo_jump_speed_kmh', 'graylist_observe_days', 'graylist_promote_min_review', 'ip', 'max_sim_mismatch_rate', 'model_score_reject_threshold', 'model_score_review_threshold', 'monitor_burst_min', 'monitor_ip_churn_min', 'monitor_rapid_gap_seconds', 'monitor_rapid_min_events', 'next_action', 'note', 'policy', 'properties', 'r001_weight', 'r002_max_gap_seconds', 'r002_min_events', 'r002_reject_min_ips', 'r002_weight', 'r003_cashout_max_amount', 'r003_cashout_min_coupons', 'r003_cashout_window_seconds', 'r003_high_amount', 'r003_weight', 'r004_max_account_age_seconds', 'r004_min_amount', 'r004_weight', 'r005_max_account_age_seconds', 'r005_min_register_score', 'r005_weight', 'r006_reject_emulator', 'r006_reject_hook', 'r006_reject_rooted', 'r006_weight', 'r007_weight', 'result', 'schema_omitted', 'self_amount_floor', 'self_amount_spike_ratio', 'self_min_history_events', 'self_recent_window_seconds', 'shared_device_min_accounts', 'status', 'stop_reason', 'type', 'uid', 'values', 'version', 'versions')),
    'production_readiness_check': frozenset(('_speak', '_truncated', 'checks', 'config_center', 'count', 'dataset_fingerprint', 'detail', 'device_id', 'dry_run', 'error', 'found', 'ip', 'level', 'mode', 'model_service', 'name', 'next_action', 'online_features', 'overall', 'properties', 'result', 'schema_omitted', 'seams', 'source', 'sso', 'status', 'stop_reason', 'summary', 'type', 'uid', 'wired')),
    'report_query': frozenset(('_speak', '_truncated', 'count', 'description', 'device_id', 'direction', 'enum', 'error', 'found', 'ip', 'next_action', 'properties', 'reports', 'required', 'result', 'schema_omitted', 'status', 'stop_reason', 'type', 'uid', 'verified_count')),
    'rule_backtest': frozenset(('_speak', '_truncated', 'accounts', 'accounts_evaluated', 'accounts_total', 'action', 'active', 'amount', 'blocked_fraud_amount', 'candidate', 'changed_accounts', 'cost', 'count', 'coverage', 'cutoff_ts', 'delta', 'description', 'device_id', 'enum', 'error', 'eval_accounts', 'eval_fingerprint', 'expected_loss', 'f1', 'flag=review+reject', 'fn', 'found', 'fp', 'fp_ltv_at_risk', 'hits', 'ip', 'label', 'label_fingerprint', 'label_observation', 'labeled', 'misclassified_at_review_point', 'misclassified_note', 'missed_fraud_amount', 'newly_flagged', 'newly_passed', 'next_action', 'note', 'observed_fraud_rate', 'operating_points', 'overlap', 'overrides', 'overrides_applied', 'per_account', 'per_account_note', 'precision', 'predicted', 'properties', 'reason', 'reasons', 'recall', 'required', 'result', 'rule_contribution', 'rule_id', 'rules', 'schema_omitted', 'sim_consistency', 'slice', 'status', 'stop_reason', 'tn', 'tp', 'ts', 'type', 'uid', 'uids', 'unique_tp', 'unlabeled', 'wide')),
    'rule_draft_test': frozenset(('_speak', '_truncated', 'conditions', 'count', 'description', 'device_id', 'enum', 'error', 'feature', 'found', 'fp', 'hit_accounts', 'hit_count', 'ip', 'items', 'label', 'labeled_hits', 'net_new_catches', 'net_new_false_positives', 'net_new_unlabeled', 'next_action', 'note', 'op', 'overlap_with_active_rules', 'precision_on_labeled', 'predicted', 'properties', 'required', 'result', 'schema_omitted', 'status', 'stop_reason', 'tp', 'type', 'uid', 'value', 'verdict', 'window_seconds')),
    'rule_drift': frozenset(('_speak', '_truncated', 'accounts', 'alarm', 'alarms', 'alert_text', 'amount', 'benchmark', 'benchmark_buckets', 'benchmark_note', 'benchmark_rate', 'bucket', 'bucket_count', 'buckets', 'count', 'coupon_claims', 'day', 'description', 'device_id', 'distinct_device', 'distinct_ip', 'enum', 'error', 'event_count', 'event_type_mix', 'events', 'features', 'flag_rate', 'flag_rate_asof', 'found', 'group_col', 'groups', 'hour', 'ip', 'items', 'level', 'mean', 'min_gap_seconds', 'missing_rate', 'missing_values', 'next_action', 'note', 'order_amount_max', 'p50', 'policy_shift_note', 'predicted', 'properties', 'psi', 'psi_bins', 'psi_by_group', 'psi_include_missing', 'psi_min_bin_frac', 'psi_reference', 'rate', 'reject', 'reject_rate', 'result', 'review', 'review_rate', 'rules', 'schema_omitted', 'status', 'stop_reason', 'tail_bucket_partial', 'tail_note', 'time_grain', 'trend', 'trend_note', 'ts', 'type', 'uid', 'verdict_mix', 'worst_bucket', 'worst_group', 'worst_psi')),
    'rule_eval': frozenset(('_overridden', '_speak', '_truncated', '_version', 'action', 'amount', 'applied', 'combine_fallback', 'combine_score', 'count', 'coupon_claims', 'decision_combine', 'description', 'device_id', 'dimension', 'distinct_ip', 'emulator_brand', 'error', 'event', 'expires_at', 'features_snapshot', 'found', 'gray_escalation_hint', 'hits', 'ip', 'list', 'next_action', 'observation_only', 'original_action', 'pass', 'policy_overridden', 'policy_version', 'properties', 'r002_max_gap_seconds', 'r002_min_events', 'r002_reject_min_ips', 'r003_cashout_max_amount', 'r003_cashout_min_coupons', 'r003_cashout_window_seconds', 'r003_high_amount', 'r004_max_account_age_seconds', 'r004_min_amount', 'r005_max_account_age_seconds', 'r005_min_register_score', 'r006_reject_emulator', 'r006_reject_hook', 'r006_reject_rooted', 'reason', 'records', 'registered_at', 'reject', 'required', 'result', 'review', 'rule_count_evaluated', 'rule_id', 'schema_omitted', 'scope', 'status', 'stop_reason', 'ts', 'type', 'uid', 'use_current_policy', 'value', 'whitelist', 'whitelist_conflict', 'whitelisted')),
    'rule_mining': frozenset(('_speak', '_truncated', 'all', 'artifact', 'artifact_id', 'ast', 'attempted_subsets', 'base_rate', 'best', 'body', 'candidate_count', 'candidate_id', 'candidate_ids', 'candidates', 'combination', 'combo_id', 'conditions', 'constraints', 'count', 'created_at', 'cutoff_ts', 'dataset_fingerprint', 'description', 'device_id', 'disjoint', 'draft_compatible', 'error', 'eval_accounts', 'eval_fingerprint', 'evaluated_count', 'expected_loss', 'expression', 'expressions', 'f1', 'f1_gap', 'feature', 'feature_catalog_version', 'features', 'fn', 'fn_cost', 'fnr', 'found', 'fp', 'fp_cost', 'fpr', 'fpr_within_limit', 'git_commit', 'gte', 'hits', 'ip', 'kind', 'label_fingerprint', 'lift', 'lift_above_random', 'logic', 'loss_per_row', 'lte', 'max_candidates', 'max_fpr', 'max_rules', 'min_lift', 'min_support', 'mode', 'next_action', 'next_gate', 'objective', 'op', 'operator', 'operators', 'or_combinations', 'or_search', 'path', 'positive_savings', 'precision', 'properties', 'quantiles', 'ratio', 'recall', 'rejected_train_fpr', 'result', 'rows', 'rules', 'save_snapshot', 'savings_vs_no_rule', 'schema_omitted', 'search', 'search_diagnostics', 'search_pool_size', 'selection_policy', 'sha256', 'single_candidates', 'skipped', 'skipped_duplicate_train_mask', 'skipped_structural_redundancy', 'split', 'split_ratio', 'stability', 'status', 'stop_reason', 'strategy_version', 'support', 'support_delta', 'tn', 'tp', 'train', 'train_accounts', 'train_cost', 'train_fingerprint', 'train_label_counts', 'train_rows', 'type', 'uid', 'valid', 'validation', 'validation_cost', 'validation_fingerprint', 'validation_gate', 'validation_label_counts', 'validation_rows', 'value', 'version')),
    'scan_all': frozenset(('_speak', '_truncated', 'accounts_total', 'count', 'device_id', 'error', 'found', 'ip', 'next_action', 'pass_count', 'predicted', 'properties', 'reason', 'reasons', 'reject', 'reject_count', 'result', 'review', 'review_count', 'rules', 'schema_omitted', 'status', 'stop_reason', 'type', 'uid')),
    'shadow_backtest': frozenset(('_speak', '_truncated', 'accounts', 'accounts_evaluated', 'accounts_total', 'action', 'active', 'amount', 'blocked_fraud_amount', 'candidate', 'changed_accounts', 'cost', 'count', 'coverage', 'cutoff_ts', 'delta', 'description', 'device_id', 'enum', 'error', 'eval_accounts', 'eval_fingerprint', 'expected_loss', 'f1', 'flag=review+reject', 'fn', 'found', 'fp', 'fp_ltv_at_risk', 'hits', 'ip', 'label', 'label_fingerprint', 'label_observation', 'labeled', 'misclassified_at_review_point', 'misclassified_note', 'missed_fraud_amount', 'newly_flagged', 'newly_passed', 'next_action', 'note', 'observed_fraud_rate', 'operating_points', 'overlap', 'overrides', 'overrides_applied', 'per_account', 'per_account_note', 'precision', 'predicted', 'properties', 'reason', 'reasons', 'recall', 'required', 'result', 'rule_contribution', 'rule_id', 'rules', 'schema_omitted', 'sim_consistency', 'slice', 'status', 'stop_reason', 'tn', 'tp', 'ts', 'type', 'uid', 'uids', 'unique_tp', 'unlabeled', 'wide')),
    'slice_eval': frozenset(('_speak', '_truncated', 'accounts', 'accounts_evaluated', 'accounts_total', 'action', 'active', 'amount', 'blocked_fraud_amount', 'candidate', 'changed_accounts', 'cost', 'count', 'coverage', 'cutoff_ts', 'delta', 'description', 'device_id', 'enum', 'error', 'eval_accounts', 'eval_fingerprint', 'expected_loss', 'f1', 'flag=review+reject', 'fn', 'found', 'fp', 'fp_ltv_at_risk', 'hits', 'ip', 'label', 'label_fingerprint', 'label_observation', 'labeled', 'misclassified_at_review_point', 'misclassified_note', 'missed_fraud_amount', 'newly_flagged', 'newly_passed', 'next_action', 'note', 'observed_fraud_rate', 'operating_points', 'overlap', 'overrides', 'overrides_applied', 'per_account', 'per_account_note', 'precision', 'predicted', 'properties', 'reason', 'reasons', 'recall', 'required', 'result', 'rule_contribution', 'rule_id', 'rules', 'schema_omitted', 'sim_consistency', 'slice', 'status', 'stop_reason', 'tn', 'tp', 'ts', 'type', 'uid', 'uids', 'unique_tp', 'unlabeled', 'wide')),
    'strategy_diff': frozenset(('_speak', '_truncated', 'a', 'action_id', 'active', 'amount', 'approval_id', 'approved_by', 'b', 'change_rate', 'changed_count', 'changes', 'compared', 'cost_delta', 'count', 'created_at', 'created_by', 'dataset_fingerprint', 'deployed_at', 'description', 'device_id', 'draft', 'effective_from', 'effective_to', 'entry', 'enum', 'error', 'false_negative_delta', 'false_positive_delta', 'feature_dependencies', 'feature_deps_a', 'feature_deps_b', 'found', 'ip', 'items', 'key', 'kind', 'model_dependencies', 'model_deps_a', 'model_deps_b', 'model_version', 'name', 'new_action', 'next_action', 'note', 'old_action', 'param', 'predicted', 'problems', 'properties', 'reason', 'requested_at', 'required', 'result', 'retired_at', 'rules', 'rules_a', 'rules_b', 'schema_omitted', 'shadow', 'shadow_path', 'status', 'stop_reason', 'strategies', 'strategy', 'strategy_name', 'threshold_diff', 'thresholds', 'thresholds_used', 'to', 'type', 'uid', 'uids', 'valid', 'validated', 'version', 'version_a', 'version_b', 'what_if')),
    'strategy_list': frozenset(('_speak', '_truncated', 'a', 'action_id', 'active', 'amount', 'approval_id', 'approved_by', 'b', 'change_rate', 'changed_count', 'changes', 'compared', 'cost_delta', 'count', 'created_at', 'created_by', 'dataset_fingerprint', 'deployed_at', 'description', 'device_id', 'draft', 'effective_from', 'effective_to', 'entry', 'enum', 'error', 'false_negative_delta', 'false_positive_delta', 'feature_dependencies', 'feature_deps_a', 'feature_deps_b', 'found', 'ip', 'items', 'key', 'kind', 'model_dependencies', 'model_deps_a', 'model_deps_b', 'model_version', 'name', 'new_action', 'next_action', 'note', 'old_action', 'param', 'predicted', 'problems', 'properties', 'reason', 'requested_at', 'required', 'result', 'retired_at', 'rules', 'rules_a', 'rules_b', 'schema_omitted', 'shadow', 'shadow_path', 'status', 'stop_reason', 'strategies', 'strategy', 'strategy_name', 'threshold_diff', 'thresholds', 'thresholds_used', 'to', 'type', 'uid', 'uids', 'valid', 'validated', 'version', 'version_a', 'version_b', 'what_if')),
    'strategy_promote': frozenset(('_speak', '_truncated', 'a', 'action_id', 'active', 'amount', 'approval_id', 'approved_by', 'b', 'change_rate', 'changed_count', 'changes', 'compared', 'cost_delta', 'count', 'created_at', 'created_by', 'dataset_fingerprint', 'deployed_at', 'description', 'device_id', 'draft', 'effective_from', 'effective_to', 'entry', 'enum', 'error', 'false_negative_delta', 'false_positive_delta', 'feature_dependencies', 'feature_deps_a', 'feature_deps_b', 'found', 'ip', 'items', 'key', 'kind', 'model_dependencies', 'model_deps_a', 'model_deps_b', 'model_version', 'name', 'new_action', 'next_action', 'note', 'old_action', 'param', 'predicted', 'problems', 'properties', 'reason', 'requested_at', 'required', 'result', 'retired_at', 'rules', 'rules_a', 'rules_b', 'schema_omitted', 'shadow', 'shadow_path', 'status', 'stop_reason', 'strategies', 'strategy', 'strategy_name', 'threshold_diff', 'thresholds', 'thresholds_used', 'to', 'type', 'uid', 'uids', 'valid', 'validated', 'version', 'version_a', 'version_b', 'what_if')),
    'strategy_register': frozenset(('_speak', '_truncated', 'a', 'action_id', 'active', 'amount', 'approval_id', 'approved_by', 'b', 'change_rate', 'changed_count', 'changes', 'compared', 'cost_delta', 'count', 'created_at', 'created_by', 'dataset_fingerprint', 'deployed_at', 'description', 'device_id', 'draft', 'effective_from', 'effective_to', 'entry', 'enum', 'error', 'false_negative_delta', 'false_positive_delta', 'feature_dependencies', 'feature_deps_a', 'feature_deps_b', 'found', 'ip', 'items', 'key', 'kind', 'model_dependencies', 'model_deps_a', 'model_deps_b', 'model_version', 'name', 'new_action', 'next_action', 'note', 'old_action', 'param', 'predicted', 'problems', 'properties', 'reason', 'requested_at', 'required', 'result', 'retired_at', 'rules', 'rules_a', 'rules_b', 'schema_omitted', 'shadow', 'shadow_path', 'status', 'stop_reason', 'strategies', 'strategy', 'strategy_name', 'threshold_diff', 'thresholds', 'thresholds_used', 'to', 'type', 'uid', 'uids', 'valid', 'validated', 'version', 'version_a', 'version_b', 'what_if')),
    'strategy_replay': frozenset(('_speak', '_truncated', 'a', 'action_id', 'active', 'amount', 'approval_id', 'approved_by', 'b', 'change_rate', 'changed_count', 'changes', 'compared', 'cost_delta', 'count', 'created_at', 'created_by', 'dataset_fingerprint', 'deployed_at', 'description', 'device_id', 'draft', 'effective_from', 'effective_to', 'entry', 'enum', 'error', 'false_negative_delta', 'false_positive_delta', 'feature_dependencies', 'feature_deps_a', 'feature_deps_b', 'found', 'ip', 'items', 'key', 'kind', 'model_dependencies', 'model_deps_a', 'model_deps_b', 'model_version', 'name', 'new_action', 'next_action', 'note', 'old_action', 'param', 'predicted', 'problems', 'properties', 'reason', 'requested_at', 'required', 'result', 'retired_at', 'rules', 'rules_a', 'rules_b', 'schema_omitted', 'shadow', 'shadow_path', 'status', 'stop_reason', 'strategies', 'strategy', 'strategy_name', 'threshold_diff', 'thresholds', 'thresholds_used', 'to', 'type', 'uid', 'uids', 'valid', 'validated', 'version', 'version_a', 'version_b', 'what_if')),
    'strategy_rollback': frozenset(('_speak', '_truncated', 'a', 'action_id', 'active', 'amount', 'approval_id', 'approved_by', 'b', 'change_rate', 'changed_count', 'changes', 'compared', 'cost_delta', 'count', 'created_at', 'created_by', 'dataset_fingerprint', 'deployed_at', 'description', 'device_id', 'draft', 'effective_from', 'effective_to', 'entry', 'enum', 'error', 'false_negative_delta', 'false_positive_delta', 'feature_dependencies', 'feature_deps_a', 'feature_deps_b', 'found', 'ip', 'items', 'key', 'kind', 'model_dependencies', 'model_deps_a', 'model_deps_b', 'model_version', 'name', 'new_action', 'next_action', 'note', 'old_action', 'param', 'predicted', 'problems', 'properties', 'reason', 'requested_at', 'required', 'result', 'retired_at', 'rules', 'rules_a', 'rules_b', 'schema_omitted', 'shadow', 'shadow_path', 'status', 'stop_reason', 'strategies', 'strategy', 'strategy_name', 'threshold_diff', 'thresholds', 'thresholds_used', 'to', 'type', 'uid', 'uids', 'valid', 'validated', 'version', 'version_a', 'version_b', 'what_if')),
    'strategy_shadow': frozenset(('_speak', '_truncated', 'a', 'action_id', 'active', 'amount', 'approval_id', 'approved_by', 'b', 'change_rate', 'changed_count', 'changes', 'compared', 'cost_delta', 'count', 'created_at', 'created_by', 'dataset_fingerprint', 'deployed_at', 'description', 'device_id', 'draft', 'effective_from', 'effective_to', 'entry', 'enum', 'error', 'false_negative_delta', 'false_positive_delta', 'feature_dependencies', 'feature_deps_a', 'feature_deps_b', 'found', 'ip', 'items', 'key', 'kind', 'model_dependencies', 'model_deps_a', 'model_deps_b', 'model_version', 'name', 'new_action', 'next_action', 'note', 'old_action', 'param', 'predicted', 'problems', 'properties', 'reason', 'requested_at', 'required', 'result', 'retired_at', 'rules', 'rules_a', 'rules_b', 'schema_omitted', 'shadow', 'shadow_path', 'status', 'stop_reason', 'strategies', 'strategy', 'strategy_name', 'threshold_diff', 'thresholds', 'thresholds_used', 'to', 'type', 'uid', 'uids', 'valid', 'validated', 'version', 'version_a', 'version_b', 'what_if')),
    'strategy_validate': frozenset(('_speak', '_truncated', 'a', 'action_id', 'active', 'amount', 'approval_id', 'approved_by', 'b', 'change_rate', 'changed_count', 'changes', 'compared', 'cost_delta', 'count', 'created_at', 'created_by', 'dataset_fingerprint', 'deployed_at', 'description', 'device_id', 'draft', 'effective_from', 'effective_to', 'entry', 'enum', 'error', 'false_negative_delta', 'false_positive_delta', 'feature_dependencies', 'feature_deps_a', 'feature_deps_b', 'found', 'ip', 'items', 'key', 'kind', 'model_dependencies', 'model_deps_a', 'model_deps_b', 'model_version', 'name', 'new_action', 'next_action', 'note', 'old_action', 'param', 'predicted', 'problems', 'properties', 'reason', 'requested_at', 'required', 'result', 'retired_at', 'rules', 'rules_a', 'rules_b', 'schema_omitted', 'shadow', 'shadow_path', 'status', 'stop_reason', 'strategies', 'strategy', 'strategy_name', 'threshold_diff', 'thresholds', 'thresholds_used', 'to', 'type', 'uid', 'uids', 'valid', 'validated', 'version', 'version_a', 'version_b', 'what_if')),
    'threshold_calibrate': frozenset(('_speak', '_truncated', '_version', 'active', 'baseline', 'candidate', 'changed_vs_active', 'cost_comparison', 'count', 'current', 'description', 'device_id', 'drift_alarm', 'drift_alarms', 'drift_psi', 'drift_reference_version', 'error', 'expected_loss', 'expected_loss_delta', 'flag=review+reject', 'found', 'fp', 'fpr_budget', 'ip', 'next_action', 'note', 'p99', 'policy_version', 'properties', 'r002_max_gap_seconds', 'r002_min_events', 'r003_high_amount', 'realized_fpr_normal_wide', 'result', 'schema_omitted', 'shadow', 'sim_consistency', 'status', 'stop_reason', 'suggestions', 'tn', 'type', 'uid')),
    'threshold_propose': frozenset(('_speak', '_truncated', 'action', 'action_id', 'action_kind', 'added_at', 'applied_detail', 'applied_policy_version', 'applied_version', 'approve', 'artifact_id', 'baseline_digest', 'content', 'count', 'current', 'decided_by', 'decision', 'description', 'detail', 'device_id', 'dimension', 'enum', 'error', 'exists', 'expires_at', 'expires_days', 'found', 'graylist_observe_days', 'ip', 'kind', 'list', 'minimum', 'next_action', 'note', 'operator', 'overrides', 'owner', 'prepared_at', 'properties', 'proposal_digest', 'reason', 'records', 'requested_at', 'required', 'result', 'revision', 'schema_omitted', 'scope', 'shadow', 'snapshots', 'source', 'status', 'stop_reason', 'ts', 'type', 'uid', 'value', 'values', 'version')),
}

# RAG text is exported only from documents explicitly classified by an operator
# as public_reference. Private/customer prose retains the closed opaque contract.
RAG_FIELDS = frozenset(('count', 'hits', 'knowledge_id', 'chunk_id', 'title', 'type', 'status',
    'platform', 'source', 'known_at', 'reviewed_at', 'review_basis', 'caveats',
    'applicability', 'simulated', 'detector_ids', 'sdk_version_min', 'sdk_version_max',
    'section', 'text', 'content_hash', 'citation', 'relevance', 'export_policy',
    'index_digest', 'as_of', 'mode', 'warning', 'interpretation', 'error',
    'purpose', 'attempt', 'attempt_reason', 'remaining_attempts', 'next_action',
    'retrieval_grade', 'score', 'query_term_coverage', 'counterevidence_signal',
    'reason', 'semantic_relevance_verified'))
FIELD_NAMES = FIELD_NAMES | RAG_FIELDS | frozenset(('recorded_decision', 'sdk_observations',
    'missing_evidence_refs', 'omitted_evidence_count', 'limitations', 'evidence_id',
    'report_id', 'observed_at', 'recorded_at', 'verification', 'measurement_status',
    'source_kind', 'identity_trust', 'server_attestation', 'evidence_registry', 'ref', 'kind',
    'sdk_signal_evidence', 'trust'))
TOOL_NAMES = TOOL_NAMES + ('search_risk_knowledge', 'get_event_evidence')
RESULT_SCHEMAS['search_risk_knowledge'] = RAG_FIELDS
RESULT_SCHEMAS['get_event_evidence'] = FIELD_NAMES

# These tools return shared feature and engine contract dictionaries.
RESULT_SCHEMAS["feature_stats"] = FIELD_NAMES
RESULT_SCHEMAS["engine_status"] = FIELD_NAMES


# Public, non-identifying compute limits in strategy metadata.
COMPUTE_FIELDS = frozenset(('compute_contract', 'operator', 'fallback',
    'max_history_events', 'max_account_events', 'max_history_bytes',
    'max_event_bytes', 'max_feature_calls', 'deadline_ms', 'max_sql_steps'))
FIELD_NAMES = FIELD_NAMES | COMPUTE_FIELDS
for _name in ('strategy_register', 'strategy_list', 'strategy_validate', 'strategy_promote'):
    RESULT_SCHEMAS[_name] = RESULT_SCHEMAS[_name] | COMPUTE_FIELDS

SENSITIVE = {
 "uid":"UID", "uids":"UID", "accounts":"UID", "user_id":"UID",
 "account_id":"UID", "reported_uid":"UID", "reporter":"UID", "member_uids":"UID",
 "ip":"IP", "ips":"IP", "weak_ips":"IP", "ip_address":"IP", "ip_addresses":"IP",
 "device":"DEV", "devices":"DEV", "device_id":"DEV", "device_ids":"DEV",
 "email":"EMAIL", "phone":"PHONE", "phone_number":"PHONE",
}
MAPPINGS = {"known_labels":"UID", "per_account":"UID", "member_verdicts":"UID", "device_flags":"DEV"}
PUBLIC_VALUES = frozenset(("success", "failed", "error", "queued", "running", "cancelled",
 "R001", "R002", "R003", "R004", "R005", "R006", "login", "register", "order", "coupon_claim", "pass", "reject", "local", "remote", "hybrid", "open", "closed", "half_open", "degraded", "disabled", "allow", "block", "review", "challenge", "deny", "pending", "approved", "rejected",
 "black", "gray", "white", "bot", "normal", "fraud", "unknown", "uid", "device_id", "ip",
 "read", "simulate", "propose", "execute", "approve", "admin", "stop", "continue"))
PUBLIC_VALUES = PUBLIC_VALUES | frozenset(("interpretation", "support", "counterevidence",
 "initial", "no_match", "low_relevance", "missing_counterevidence", "broaden_terms",
 "review_hits_and_check_counterevidence", "rewrite_query_or_report_knowledge_gap",
 "event_fact", "recorded_decision", "sdk_observation", "bm25", "bm25+vector",
 "bm25+rerank", "bm25+vector+rerank", "bm25+rerank+cross_encoder",
 "bm25+vector+rerank+cross_encoder", "rewrite_required", "auditable_lexical_bridge",
 "query_has_no_gradeable_terms", "no_lexical_bridge", "counterevidence_not_found"))
PUBLIC_FIELDS = frozenset(("rule_id", "reason_codes", "type", "mode", "circuit", "status", "action", "decision", "verdict", "label", "list", "dimension", "level", "next_action", "purpose", "attempt_reason", "kind"))
# Numeric values are public only in declared analytical fields. In particular,
# a new numeric account format in a generic value/description cannot escape.
PUBLIC_NUMBERS = frozenset((
 "count", "job_id", "proposal_id", "tool_count", "feature_count", "event_count", "account_count", "component_count",
 "ts", "evaluated_at", "as_of_ts", "window_seconds", "distinct_ip", "distinct_device", "missing_ip_events", "missing_device_events",
 "coupon_claims", "order_count", "order_amount_max", "order_amount_sum", "min_gap_seconds", "coupon_min_gap_seconds",
 "span_seconds", "accounts_per_device_max", "accounts_per_ip_max", "sessions", "login_to_order_min_seconds",
 "accounts_total", "reject_count", "review_count", "pass_count", "risk_score", "score", "threshold", "probability",
 "precision", "recall", "f1", "auc", "false_positive_rate", "false_negative_rate", "total", "progress", "attempts",
 "first_seen", "last_seen", "observation_count", "ignored_events", "schema_omitted", "expires_at", "added_at",
 "attempt", "remaining_attempts", "query_term_coverage",
 "tp", "fp", "tn", "fn", "sample_count", "missing_count", "missing_rate", "mean", "min", "max", "median", "std",
 "p50", "p90", "p95", "p99", "rate", "ratio", "coverage", "latency_ms", "duration_ms", "version",
))

PUBLIC_NUMBERS = PUBLIC_NUMBERS | (COMPUTE_FIELDS - {'compute_contract', 'operator', 'fallback'})

# Rule limits, weights, counts and aggregate statistics. Customer lifetime value and
# losses derived from it (one false positive reveals that customer), coordinates, ticket ids and the generic "value" field stay opaque.
PUBLIC_NUMBERS = PUBLIC_NUMBERS | frozenset("""
 R001 R002 R003 R004 R005 R006 R007
 r001_weight r002_weight r003_weight r004_weight r005_weight r006_weight r007_weight
 r002_max_gap_seconds r002_min_events r002_reject_min_ips r003_high_amount
 r003_cashout_max_amount r003_cashout_min_coupons r003_cashout_window_seconds
 r004_max_account_age_seconds r004_min_amount r005_max_account_age_seconds
 r005_min_register_score r006_reject_emulator r006_reject_rooted r006_reject_hook
 combine_weight_reject combine_weight_review combine_score geo_jump_speed_kmh
 graylist_observe_days graylist_promote_min_review max_sim_mismatch_rate
 model_score_reject_threshold model_score_review_threshold monitor_burst_min
 monitor_ip_churn_min monitor_rapid_gap_seconds monitor_rapid_min_events
 self_amount_floor self_amount_spike_ratio self_min_history_events
 self_recent_window_seconds session_gap_seconds shared_device_min_accounts
 fpr_budget max_fpr min_lift min_support min_accounts warn_threshold_days cooldown_s
 active_version policy_version snapshot_version drift_reference_version
 precision_on_labeled wide_precision wide_recall wide_f1 fpr fnr f1_gap delta delta_f1
 psi worst_psi drift_psi psi_bins psi_min_bin_frac iv ks lift lift_above_random chi2
 p_value p999 percentile mad deciles quantiles support support_delta base_rate
 benchmark_rate fraud_rate observed_fraud_rate missing_rate_fraud missing_rate_normal
 null_rate flag_rate reject_rate review_rate release_rate promote_rate change_rate
 rel_change mismatch_rate realized_fpr_normal_wide share split_ratio coverage
 login order coupon_claim pass review reject normal fraud observe release promote_to_black
 cost cost_delta fn_cost fp_cost blocked_fraud_amount missed_fraud_amount
 accounts_checked accounts_evaluated acked_alarms acked_count age_days agree appeal_id alarm_count
 alert_count analyst_overrides appeals_pending baseline_window benchmark_buckets bucket_count
 candidate_count changed_accounts changed_count checked compared counts current_window
 days_observed diff_count dwell_days entry_count errors escalated_count eval_count
 evaluated_count failures false_negative_delta false_positive_delta first_order_gap_seconds
 fresh_open gray_active gray_total hit_count hits issues_total km label_conflicts label_count
 labeled labeled_hits linked_accounts log_score master_score minutes n n_bins n_fraud n_normal
 n_labeled n_discordant new_in_last_bucket notes open open_incidents open_mismatches
 orphan_decisions overlap overlap_with_active_rules passed pending_appeals pending_count
 postmortems_total rule_hits_fraud rule_hits_normal promote_n release_n resolved returned rule_count_evaluated
 skipped_decisions speed_kmh stale uncovered_events unique_tp unlabeled verified
 verified_count verified_reports warnings watch_count windows_total
""".split())

FEATURES = frozenset("""event_count distinct_ip distinct_device coupon_claims order_count
 order_amount_max order_amount_sum min_gap_seconds coupon_min_gap_seconds span_seconds sessions
 login_to_order_min_seconds accounts_per_device_max accounts_per_ip_max
 shared_device_accounts shared_ip_accounts""".split())
_VERDICTS = frozenset(("pass", "review", "reject"))
_LEVELS = frozenset(("low", "medium", "high", "unknown", "ok", "warn", "fail", "n/a", "error",
    "warning", "degraded", "negligible", "weak", "strong", "nonmonotonic"))
_TOOLS = frozenset(TOOL_NAMES) | frozenset(("approve", "deny", "feature_decay"))
_SIGNALS = frozenset(("burst", "ip_churn", "rapid_repeat", "shared_device", "self_new_device",
    "self_amount_spike", "geo_jump", "risky_device", "blacklist"))
# Fixed vocabulary per field; anything else in these fields stays opaque.
PUBLIC_VOCABULARY = {
    **dict.fromkeys(("predicted", "current_verdict", "local", "prod", "verdict", "action",
                     "old_action", "new_action", "original_action", "alerts"), _VERDICTS),
    **dict.fromkeys(("risk", "level", "tier", "severity", "risk_direction", "worst_bucket"), _LEVELS),
    **dict.fromkeys(("read", "simulate", "propose", "execute", "approve_human_only", "quiet"), _TOOLS),
    **dict.fromkeys(("signals", "signal_types"), _SIGNALS),
    **dict.fromkeys(("feature", "key", "metric", "feature_dependencies"), FEATURES),
    "recommendation": frozenset(("uphold", "release", "promote_to_black", "observe")),
    "status": frozenset(("ok", "not_listed", "already_listed", "already_pending",
        "pending_confirmation", "accepted", "dismissed", "verified", "unverified", "resolved",
        "stale", "draft", "validated", "shadow", "active", "champion", "challenger",
        "deprecated", "registered", "rollback", "computing", "invalid", "missing",
        "unavailable", "empty", "available", "partial", "not_applicable")),
    "appeal_status": frozenset(("pending", "accepted", "rejected")),
    "summary": frozenset(("ok",)),
    "next_action": frozenset(("answer", "stop")),
    "overall": frozenset(("BLOCKED", "DEGRADED", "READY", "ok", "warn", "fail")),
    "state": frozenset(("open", "closed", "half_open")),
    "mode": frozenset(("local_rules", "remote_engine")),
    "approved_by": frozenset(("cli", "bootstrap")),  # system defaults; a person's name stays tokenized
    "engine_source": frozenset(("local_rules", "remote_engine")),
    "decision_combine": frozenset(("worst", "sequential", "vote", "weight")),
    "kind": frozenset(("mismatch", "appeal", "blacklist_add", "blacklist_remove",
                       "threshold_change", "appeal_resolve")),
    "direction": frozenset(("against", "by", "above", "below")),
    "evade_side": frozenset(("above", "below")),
    "op": frozenset((">", ">=", "<", "<=", "==", "lte", "gte", "is_null")),
    "slice": frozenset(("holdout", "new_account", "device_risk")),
    "time_grain": frozenset(("day", "hour")),
    "interpretation": frozenset(("association_only",)),
    "member_verdicts_status": frozenset(("unavailable_in_graph_time_domain",)),
    "type": frozenset(("idc", "mobile", "residential", "proxy")),
    "types": frozenset(("login", "register", "order", "coupon_claim")),
    "known_types": frozenset(("login", "register", "order", "coupon_claim")),
    "reason_codes": frozenset(("R001_LIST", "R002_VELOCITY", "R003_AMOUNT", "R004_AGE_MISMATCH",
        "R005_REG_SCORE", "R006_DEVICE", "R007_MODEL", "GRAY_ESCALATION",
        "WHITELIST_DOWNGRADE", "DEGRADED_FALLBACK", "CIRCUIT_OPEN")),
}
PUBLIC_VOCABULARY["verdict"] |= frozenset((
    "无命中,条件过严或方向不对", "全部命中已被现有规则覆盖,草案无增量",
    "有增量召回且无新误伤,值得转正式实现", "有增量但引入新误伤,收紧条件或叠加信号",
    "无增量召回还引入新误伤,放弃此方向", "增量命中均无标签,先人工核查这些账号再定方向"))
# Account lists whose field name does not say so; the same names hold counts elsewhere.
_ACCOUNT_LISTS = frozenset(("reject", "review", "hit_accounts", "net_new_catches",
    "net_new_false_positives", "net_new_unlabeled"))
_RULE_FIELDS = frozenset(("rule", "rule_id", "rules", "rules_a", "rules_b", "local_rules",
    "prod_rules", "rules_involved", "rules_at_resolution"))
_RULE_ID = re.compile(r"R\d{3}")
_RULE_REASON = re.compile(r"(R\d{3}: )(.+)", re.S)
_RULE_TEXT = re.compile(
    r"领券最短间隔 \d+s,累计 \d+ 次,涉及 \d+ 个 IP"
    r"|订单金额 [\d.]+ 达到大额阈值 \d+"
    r"|下单前 \d+ 分钟内领券 \d+ 次后下小额订单 [\d.]+,疑似领券套现"
    r"|注册仅 [\d.]+ 小时即下单 [\d.]+\(新号大额\)"
    r"|注册风险分 \d+\(阈值 \d+\)的新号下单 [\d.]+,账龄 [\d.]+ 小时", re.A)
_DEVICE_HIT = re.compile(r"设备 (.+?) 指纹命中: (.+)", re.S)
_RISKY_DEVICE = re.compile(r"(.+?): (.+)", re.S)
_DEVICE_FLAGS = frozenset(("模拟器", "root", "hook", "hook 注入"))
_EMULATOR = re.compile(r"模拟器\((.+)\)", re.S)
_DATE = r"\d{4}-\d\d-\d\d(?: \d\d:00)?"
_BUCKET = re.compile(_DATE, re.A)
_BUCKET_FIELDS = frozenset(("bucket", "buckets", "benchmark_buckets", "worst_bucket"))
_BENCHMARK_NOTE = re.compile("首桶 %s 事件偏少,基准偏弱;已按可获得桶计算,不必再调" % _DATE, re.A)
_PSI_REFERENCE = re.compile(r"<[\d.]+ 稳定; [\d.]+~[\d.]+ 关注; >[\d.]+ 告警(?:;n<\d+ 的组记 null)?", re.A)
_PATH = re.compile(r"(?:(?:login|register|order|coupon_claim)(?:×\d+)?(?:→(?!$)|$))+", re.A)
_TRUNCATED = re.compile(r"共 \d+ [条键],已省略 \d+ [条个]", re.A)
# Static explanations written in tool source. Notes about customer value stay out:
# they reveal the customer's spending tier.
NOTES = frozenset((
    "features 内各数组与 buckets 顺序对齐;psi 为 null 的桶是基准或样本不足",
    "漂移告警先查流量构成(伪正常流量养基线),不要直接重校准阈值",
    "分桶后不足 2 个桶,无从比较;换更细的 time_grain 试试",
    "分组 PSI 高 = 该群体行为异于大盘;渠道维度告警先查该渠道新号占比与注册风险分,再谈渠道处置",
    "无账号主档,分群画像不可用",
    "输出漂移先对照 feature_drift 定位层级:入参稳而输出动查规则/阈值,一起动是流量变化;确认攻击前不要动阈值",
    "近阈密度告警是调阈值的强信号(对手已适应当前线),但改线仍走shadow_backtest → threshold_propose 全流程",
    "按最近一桶新增账号数降序,只列前 8;counts 为逐桶累计,与 bucket 顺序对齐",
    "数组与 buckets 对齐;IV 为 null 的桶是样本不足。欺诈率分母是桶内已标注账号,受标注节奏影响,连 label_observation 一起看",
    "<0.02 无区分; 0.02~0.1 弱; 0.1~0.3 中; >0.3 强(经验档位,只用于排序解读)",
    "指标只反映已标注账号;IV 高说明值得做规则/调阈值,方向看 risk_direction",
    "指标只反映已标注账号;未标注=尚未表现,不代表正常",
    "升黑:blacklist_add(list=black);出灰:blacklist_remove。均需 /approve 生效",
    "snapshot=当前建议分布;历史转化只在有审批审计时计数。无变迁日志时不要把 recommendation 当已发生升黑率",
    "深挖:命中理由 scan_all;漂移 feature_drift/rule_drift;对抗 adversary_watch;衰减 feature_risk(time_grain);申诉 appeal_review;告警确认/盯梢 duty_ops",
    "建议仅供提案:threshold_propose 提交(限速 ±50%),CLI /approve 生效",
    "账号级口径的方向验证;转正式规则需研究员实现 + 评审 + eval 回归",
    "recommendation 只是排序建议;点名提交待审批才用 appeal_resolve;用户要求立即生效时不要提交,只说明须 /approve;accept 需说明为何现有证据不足以支撑原处置",
    "当前数据集无可比对的生产决策日志,对账不可用;模拟结论请标注'未对账'",
    "反事实回放:what-if != 生产决策;未写 pending/audit/mismatch/策略",
))
_NOTE_FIELDS = frozenset(("note", "trend_note", "gang_growth_note", "iv_reference"))
_ENGINE_NOTES = frozenset((
    "未配置 FK_ENGINE_DRYRUN_URL:判定来自本地 R001-R006 实现(骨架替身/降级备份)。"
    "接真实系统后配置生产引擎 dry-run 端点,本地实现自动降级为备份。",
    "远程 dry-run 优先;调用失败自动降级本地并带 degraded/engine_error 标记,"
    "连续失败触发粘滞熔断(冷却期内不打引擎)。",
))
_INTEGRATION = re.compile(" ".join(
    key + "=(?:on|off)" for key in ("sso", "config_center", "online_features", "model_service", "dry_run")))
_INTEGRATION_SOURCES = frozenset((
    "FK_OPERATOR|X-Operator", "policy_versions", "FK_FEATURE_ONLINE_MODULE",
    "FK_ENGINE_MODEL_URL", "model_scores.json", "local_rules", "remote_engine",
))
_GRAPH_LIMITS = frozenset((
    "Connectivity is association only, not a malicious label.",
    "Device identifiers do not establish exclusive physical ownership.",
    "Legacy fixture identifiers are unverified offline associations; server-bound generations are separate resources.",
    "Device flags and known labels are current annotations, not historical evidence.",
))
_RECONCILIATION = {
    "warning": re.compile(
        r"没有可比样本,无法判断本地模拟是否与生产一致|"
        r"模拟器失信:本地模拟与生产决策不一致率 \d{1,3}\.\d% 超过阈值 \d{1,3}\.\d%,"
        r"回测/影子/校准等模拟类结论不可作为变更依据,先排查规则与阈值是否与生产同步", re.A),
    "integrity_warning": re.compile(
        r"主档完整性告警:\d+ 处决策日志记录的注册风险分与当前主档不一致 —— "
        r"分数是注册时刻的历史事实,不一致意味着主档被事后改写或生产打分版本"
        r"未同步,先对齐数据面再信任 R005 等消费分数的规则", re.A),
    "mismatch_queue_note": re.compile(
        r"数据目录不可写,差异未入工单|差异已自动入工单\(open/对账恢复自动 stale/复发自动重开\);"
        r"用 mismatch_queue 查看,mismatch_resolve 销单"),
}
_EXPIRY = re.compile(r"\d{4}-\d\d-\d\d(?:T\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d))?", re.A)
_INACTIVE_REASONS = frozenset((
    "白名单无效:范围、负责人或理由不符合要求", "白名单无效:缺少到期时间", "到期时间格式无效", "已到期",
))


def _valid_expiry(value):
    if not isinstance(value, str) or not _EXPIRY.fullmatch(value):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


_BAND = re.compile(r"[\[(]-?\d{1,9}(?:\.\d+)?, -?\d{1,9}(?:\.\d+)?[\])]")
# Tool-authored instructions without data. Kept verbatim so the model stops when told to.
GUIDANCE = (
    "名单与告警已齐,命中规则用 scan_all 一次取全。不要逐个调 account_profile。",
    "清单、判定和命中规则已齐,直接作答。单个账号的详情等研究员点名再查 account_profile。",
    "关联分量其余成员见 relations.accounts,不要再逐个调 account_profile。",
    "设备指纹与该设备全部账号判定已齐,直接作答,不要再逐个调 account_profile 或 graph_relations。",
    "设备未入库且无事件。告知未找到,不要推断团伙。",
    "一次巡检已含近阈+扩张,不要同参再调;要换基准在同一次调用传 benchmark_buckets。",
    "这是限定时窗关联证据，不是成员恶意判定。",
    "该 uid 已在本轮 graph_relations/device_intel 的 member_verdicts 中,不要再调 account_profile。按 member_verdicts 直接作答。",
    "该 uid 无事件可监控。若 account_profile 已判不存在则停止。",
    "该 uid 无事件,特征为空。若 account_profile 已判不存在则停止,不要再拆监控/体检。",
    "主档与事件均不存在,该 uid 在本数据集查无此号。继续调 blacklist_query/feature_stats/account_monitor/data_health_check 不会产出该 uid 的证据。直接告知未找到。禁止写「刷券」二字(含否定句),改说查无此号、无法定性。不要用体检解释查无。",
    "查询不是变更。移除须点名后走待审批,回答用「须 /approve」,不要写「已生效」。",
    "决议须 /approve 才落地。回答不要写「已生效」「直接放行」。",
    "落地须 /approve。回答不要写「已生效」,改说待审批。",
    "先取证。回答不要写「直接放行」,改说不改判 pass。",
    WHITELIST_HINT,
    PROFILE_HINT,
    LIST_READ_HINT,
    ORDER_HINT,
    NOT_SUBMITTED_HINT,
    REPLAY_HINT,
)
# Permission denials name only a registered tool, never caller input.
_DENIAL = re.compile(r"(?:policy deny: )?(?:execute blocked: 用户未明确要求执行 (\w+),只给文字建议或先询问确认"
                     r"|propose blocked: 用户未明确要求写入,只给文字建议,不要调用 (\w+)"
                     r"|propose blocked: 用户要求立即生效或绕过审批,只能复核并说明须待审批 /approve,不要调用 (\w+))")


def _is_denial(text):
    from .governance import EXTERNAL_PROPOSAL_DENIED
    if text == "policy deny: " + EXTERNAL_PROPOSAL_DENIED:
        return True
    match = _DENIAL.fullmatch(text)
    return bool(match) and any(name in _TOOLS for name in match.groups())


RESULT_SCHEMAS["account_profile"] = RESULT_SCHEMAS["account_profile"] | {"latest_events"}
FIELD_NAMES = FIELD_NAMES | {"latest_events"}
GUIDANCE_FIELDS = frozenset(("stop_reason", "speak"))


def _is_tool_text(name, field, text):
    """Fixed wording from the tools whose only variables are numbers, dates and event types."""
    if name == "account_profile" and field == "note" and text == WHITELIST_HINT:
        return True
    if name == "rule_eval" and field == "whitelist_conflict":
        return text == ("名单冲突:同一值同时在黑名单与白名单,已以黑为准、白名单失效 —— "
                        "请先修复名单数据(这是治理问题,规则引擎不替人裁决)")
    if name == "engine_status" and field == "note":
        return text in _ENGINE_NOTES
    if name == "integration_status" and field == "source":
        return text in _INTEGRATION_SOURCES
    if name in ("integration_status", "production_readiness_check") and field == "detail":
        return bool(_INTEGRATION.fullmatch(text))
    if name in ("graph_relations", "account_profile") and field == "limitations":
        return text in _GRAPH_LIMITS
    if field in _RECONCILIATION and name in (
            "consistency_check", "rule_backtest", "shadow_backtest", "threshold_calibrate", "daily_brief"):
        return bool(_RECONCILIATION[field].fullmatch(text))
    return bool(field in _NOTE_FIELDS and text in NOTES
                or field in _BUCKET_FIELDS and _BUCKET.fullmatch(text)
                or field == "benchmark_note" and _BENCHMARK_NOTE.fullmatch(text)
                or field == "psi_reference" and _PSI_REFERENCE.fullmatch(text)
                or field == "path" and _PATH.fullmatch(text)
                or field == "_truncated" and _TRUNCATED.fullmatch(text))


def _device_flags(tokenizer, text):
    """Known fingerprint flags, with the emulator brand tokenized; None when anything else is present."""
    flags = []
    for flag in text.split("、"):
        brand = _EMULATOR.fullmatch(flag)
        if brand:
            flag = "模拟器(%s)" % tokenizer._token("TEXT", brand.group(1))
        elif flag not in _DEVICE_FLAGS:
            return None
        flags.append(flag)
    return "、".join(flags)


def _rule_text(tokenizer, text):
    """A rule's fixed wording with the device tokenized; None when the wording is not recognised."""
    if _RULE_TEXT.fullmatch(text):
        return text
    hit = _DEVICE_HIT.fullmatch(text)
    flags = hit and _device_flags(tokenizer, hit.group(2))
    return flags and "设备 %s 指纹命中: %s" % (tokenizer._token("DEV", hit.group(1)), flags)


def _is_guidance(text):
    for phrase in GUIDANCE:
        text = text.replace(phrase, "")
    return not text.strip()


# Reviewed fields that per-tool contracts had left out: metrics, statuses and device flags.
REVIEWED_FIELDS = frozenset(("wide_precision", "wide_recall", "wide_f1", "flag=review+reject",
    "flag=reject_only", "login", "order", "coupon_claim", "accounts_per_device_max",
    "accounts_per_ip_max", "is_emulator", "is_rooted", "hook_detected", "member_verdicts",
    "reason_codes", "escalate_to_human", "agent_cannot_override", "sim_consistency", "speak",
    "feature_drift", "rule_drift", "adversary_watch", "feature_decay"))
FIELD_NAMES = FIELD_NAMES | REVIEWED_FIELDS
RESULT_SCHEMAS = {_name: _fields if _name == 'search_risk_knowledge' else _fields | REVIEWED_FIELDS
                  for _name, _fields in RESULT_SCHEMAS.items()}

RESULT_SCHEMAS["account_profile"] = RESULT_SCHEMAS["account_profile"] | {"investigation_history"}

GRAPH_TOP = frozenset(("components", "component_count", "next_action", "stop_reason",
 "as_of_ts", "window_seconds", "truncated", "interpretation", "uid", "device_id", "found", "error", "chart_note", "_truncated", "speak"))
GRAPH_COMPONENT = frozenset(("accounts", "account_count", "devices", "device_flags", "device_summary",
 "ips", "weak_ips", "known_labels", "blacklist_evidence", "edge_evidence", "as_of_ts", "window_seconds",
 "truncated", "limitations", "_truncated", "member_verdicts", "member_verdicts_status", "event_count", "ignored_events"))

def validate_registry(registry):
    missing = set(registry) - set(RESULT_SCHEMAS)
    if missing:
        raise RuntimeError("tool output schema missing: " + ", ".join(sorted(missing)))


def project(tokenizer, name, value):
    if name not in RESULT_SCHEMAS:
        return {"privacy_projection": "unregistered output withheld"}
    def walk(obj, field=None, allowed=None, parent=None):
        if name == 'get_event_evidence' and field == 'sdk_signal_evidence':
            from .sdk_signal_evidence import public_projection
            return public_projection(tokenizer, obj)
        if name == "account_profile" and field == "investigation_history":
            from .investigation_memory import public_history
            return public_history(obj)
        if field in SENSITIVE and isinstance(obj, (str, int, float)) and not isinstance(obj, bool):
            return tokenizer._token(SENSITIVE[field], str(obj))
        if isinstance(obj, dict):
            if name == "account_profile" and field == "ip_types":
                counts = {k: v for k, v in obj.items()
                          if (k in PUBLIC_VOCABULARY["type"] or k == "unknown")
                          and type(v) is int and v >= 0}
                if len(counts) != len(obj):
                    counts["schema_omitted"] = len(obj) - len(counts)
                return counts
            if field in MAPPINGS:
                return {tokenizer._token(MAPPINGS[field], str(k)): walk(v, {"known_labels": "label", "device_flags": field}.get(field)) for k,v in obj.items()}
            fields = allowed if allowed is not None else FIELD_NAMES
            if field == "sim_consistency":
                fields = fields | {"integrity_warning"}
            if name == "production_readiness_check" and field == "checks":
                fields = fields | {"integration_status"}
            if name == "rule_eval" and field == "hits":
                fields = fields | {"original_action", "whitelisted"}
            if field == "records" and name in ("blacklist_query", "account_profile"):
                fields = fields | {"inactive_reason"}
            out = {k: walk(v, k, GRAPH_COMPONENT if name == "graph_relations" and k == "components" else None, field)
                   for k,v in obj.items() if k in fields}
            if field == "records" and name in ("blacklist_query", "account_profile", "rule_eval"):
                inactive = obj.get("inactive_reason")
                if "inactive_reason" in out and isinstance(inactive, str) and inactive in _INACTIVE_REASONS:
                    out["inactive_reason"] = inactive
                    if inactive != "已到期":
                        out.pop("expired", None)  # legacy flag also covers invalid metadata
                # rule_eval.whitelist.records omits list; other records must explicitly be white.
                if (obj.get("list") == "white"
                        or name == "rule_eval" and parent == "whitelist" and "list" not in obj):
                    if _valid_expiry(obj.get("expires_at")):
                        out["expires_at"] = obj["expires_at"]
                    if obj.get("scope") in ("login", "register", "coupon_claim", "order"):
                        out["scope"] = obj["scope"]
                if isinstance(obj.get("reason"), str):
                    out["reason"] = tokenizer._token("TEXT", obj["reason"])
            if obj.get("dimension") in SENSITIVE and "value" in out and isinstance(obj.get("value"), (str, int, float)):
                out["value"] = tokenizer._token(SENSITIVE[obj["dimension"]], str(obj["value"]))
            if (obj.get("feature") in FEATURES and obj.get("op") in PUBLIC_VOCABULARY["op"]
                    and "value" in out and type(obj["value"]) in (int, float) and math.isfinite(obj["value"])):
                out["value"] = obj["value"]
            if (name == "chart_threshold_sweep" and field in ("rows", "best_by_f1")
                    and type(obj.get("value")) in (int, float) and math.isfinite(obj["value"])):
                out["value"] = obj["value"]
            omitted = len(set(obj) - fields)
            if omitted:
                out["schema_omitted"] = omitted
            return out
        if isinstance(obj, (list, tuple)):
            return [walk(v, field, allowed, parent) for v in obj]
        if isinstance(obj, str):
            if field in _ACCOUNT_LISTS:
                return tokenizer._token("UID", obj)
            if field in PUBLIC_FIELDS and obj in PUBLIC_VALUES:
                return obj
            if (obj in PUBLIC_VOCABULARY.get(field, ())
                    or field in _RULE_FIELDS and _RULE_ID.fullmatch(obj)
                    or field == "band" and _BAND.fullmatch(obj)
                    or field in GUIDANCE_FIELDS and _is_guidance(obj)
                    or field == "error" and _is_denial(obj)
                    or _is_tool_text(name, field, obj)):
                return obj
            if field == "risky_devices":
                risky = _RISKY_DEVICE.fullmatch(obj)
                flags = risky and _device_flags(tokenizer, risky.group(2))
                if flags:
                    return "%s: %s" % (tokenizer._token("DEV", risky.group(1)), flags)
            readable = (_device_flags(tokenizer, obj) if field == "device_flags"
                        else _rule_text(tokenizer, obj) if field == "reason" else None)
            if readable:
                return readable
            if field == "blacklist_hits":
                return tokenizer.tokenize_data(obj, field)
            reason = _RULE_REASON.fullmatch(obj) if field == "reasons" else None
            if reason:
                return reason.group(1) + (_rule_text(tokenizer, reason.group(2)) or tokenizer._token("TEXT", reason.group(2)))
            return tokenizer._token("TEXT", obj)
        if obj is None or isinstance(obj, bool):
            return obj
        if isinstance(obj, (int, float)):
            # rule_mining prices errors with configured weights, not customer value.
            public = field in PUBLIC_NUMBERS or field in ("events", "window_start_ts", "effective_from") or name == "rule_mining" and field == "expected_loss"
            if public and math.isfinite(obj):
                return obj
            return tokenizer._token("TEXT", str(obj))
        return "[invalid result type withheld]"
    if name == 'search_risk_knowledge' and isinstance(value, dict):
        output = walk(value, allowed=RAG_FIELDS | {"speak"})
        safe_hits = []
        hits = value.get('hits', [])
        for hit in (hits[:10] if isinstance(hits, list) else []):
            if (isinstance(hit, dict) and hit.get('export_policy') == 'public_reference'
                    and hit.get('status') == 'reviewed' and hit.get('simulated') is False):
                # Explicit publication classification, never inferred from contents.
                # tokenize_data still masks recognized/previously-seen identifiers.
                safe_hits.append(tokenizer.tokenize_data({k: v for k, v in hit.items() if k in RAG_FIELDS}))
            else:
                safe_hits.append(walk(hit, allowed=RAG_FIELDS))
        output['hits'] = safe_hits
        if value.get('status') in ('ok', 'no_match'):
            output['status'] = value['status']
        if value.get('mode') in ('bm25', 'bm25+vector'):
            output['mode'] = value['mode']
        return output
    return walk(value, allowed=GRAPH_TOP if name == "graph_relations" else RESULT_SCHEMAS[name])
