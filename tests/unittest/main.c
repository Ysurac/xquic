/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <stdio.h>
#include <string.h>
#include <CUnit/Basic.h>
#include <CUnit/CUnit.h>

#include <xquic/xqc_configure.h>
#ifdef XQC_ENABLE_WEBTRANSPORT
#include "xqc_webtransport_h3_stream_test.h"
#include "xqc_webtransport_test.h"
#include "xqc_webtransport_msg_test.h"
#include "xqc_webtransport_version_test.h"
#endif

#include "xqc_random_test.h"
#include "xqc_test_log_test.h"
#include "xqc_reliable_reset_test.h"
#include "xqc_reset_stream_frame_test.h"
#include "xqc_pq_test.h"
#include "xqc_conn_test.h"
#include "xqc_engine_test.h"
#include "xqc_common_test.h"
#include "xqc_vint_test.h"
#ifdef XQC_ENABLE_MOQ
#include "xqc_loc_msf_test.h"
#include "xqc_moqt_codec_test.h"
#include "xqc_moqt_interop_test.h"
#include "xqc_moqt_quic_test.h"
#include "xqc_moqt_session_test.h"
#include "xqc_moqt_relay_test.h"
#ifdef XQC_ENABLE_WEBTRANSPORT
#include "xqc_moqt_webtransport_test.h"
#endif
#endif
#include "xqc_recv_record_test.h"
#include "xqc_reno_test.h"
#include "xqc_cubic_test.h"
#include "xqc_bbr2_test.h"
#ifdef XQC_ENABLE_BBR3
void xqc_test_bbr3(void);
void xqc_test_bbr3_options(void);
void xqc_test_bbr3_delay(void);
void xqc_test_bbr3_rapid(void);
void xqc_test_bbr3_loss(void);
void xqc_test_bbr3_mp(void);
void xqc_test_bbr3_trace(void);
void xqc_test_bbr3_events(void);
#endif
#include "xqc_bbr_test.h"
#include "xqc_bbr2_test.h"
#include "xqc_packet_test.h"
#include "xqc_stream_frame_test.h"
#include "xqc_process_frame_test.h"
#include "xqc_tp_test.h"
#include "xqc_tls_test.h"
#include "xqc_crypto_test.h"
#include "xqc_h3_test.h"
#include "xqc_h3_body_buf_test.h"
#include "xqc_hq_test.h"
#include "xqc_stable_test.h"
#include "xqc_dtable_test.h"
#include "utils/xqc_2d_hash_table_test.h"
#include "utils/xqc_ring_array_test.h"
#include "utils/xqc_ring_mem_test.h"
#include "utils/xqc_huffman_test.h"
#include "xqc_encoder_test.h"
#include "xqc_qpack_test.h"
#include "xqc_prefixed_str_test.h"
#include "xqc_cid_test.h"
#include "xqc_alloc_fail_test.h"
#include "xqc_id_hash_test.h"
#include "xqc_retry_test.h"
#include "xqc_datagram_test.h"
#include "xqc_h3_ext_test.h"
#include "xqc_galois_test.h"
#include "xqc_fec_scheme_test.h"
#include "xqc_fec_test.h"
#ifdef XQC_TEST_MOQ
#include "xqc_moq_test.h"
#endif
#include "xqc_ack_with_timestamp_test.h"
#include "xqc_masque_test.h"
#include "xqc_mp21_compliance_test.h"
#include "xqc_test_helpers.h"
#include "xqc_test_path_hard_cap.h"
#include "xqc_test_next_wakeup.h"
#include "xqc_set_conn_settings_test.h"
#include "xqc_crypto_frame_test.h"
#include "xqc_dos_e2e_test.h"
#include "xqc_wlb_test.h"
#include "xqc_wrr_test.h"
#include "xqc_redundant_test.h"
#include "xqc_dscp_test.h"
#include "xqc_scheduler_standby_test.h"
#include "xqc_conn_reapply_test.h"
#include "xqc_send_ctl_test.h"
#include "xqc_new_path_test.h"
#include "xqc_pmtud_test.h"
#include "xqc_path_outage_test.h"
#include "xqc_path_requeue_test.h"
#include "xqc_multipath_test.h"
#include "xqc_vn_test.h"
#include "xqc_frame_type_bit_test.h"
#include "xqc_applimit_test.h"
#include "xqc_flow_ctl_test.h"

static int
xqc_init_suite(void)
{
    return 0;
}
static int
xqc_clean_suite(void)
{
    return 0;
}

int
main(int argc, char *argv[])
{
    CU_pSuite pSuite = NULL;
    CU_pTest pTest = NULL;
    unsigned int failed_tests_count;

    if (argc > 2) {
        fprintf(stderr, "usage: %s [test-name]\n", argv[0]);
        return 2;
    }

    if (CU_initialize_registry() != CUE_SUCCESS) {
        printf("CU_initialize error\n");
        return (int)CU_get_error();
    }

    pSuite = CU_add_suite("libxquic_TestSuite", xqc_init_suite, xqc_clean_suite);
    if (NULL == pSuite) {
        CU_cleanup_registry();
        return (int)CU_get_error();
    }

    if (!CU_add_test(pSuite, "xqc_cid_test", xqc_test_cid)
        || !CU_add_test(pSuite, "xqc_test_log_write_text",
                        xqc_test_log_write_text)
        || !CU_add_test(pSuite, "xqc_test_log_write_binary",
                        xqc_test_log_write_binary)
        || !CU_add_test(pSuite, "xqc_test_log_write_errors",
                        xqc_test_log_write_errors)
        || !CU_add_test(pSuite, "xqc_test_conn_create_alloc_failures",
                        xqc_test_conn_create_alloc_failures)
        || !CU_add_test(pSuite, "xqc_test_engine_create_alloc_failures",
                        xqc_test_engine_create_alloc_failures)
#ifdef XQC_TEST_WRAP_TRUST_PATHS
        || !CU_add_test(pSuite, "xqc_test_client_trust_store_failure",
                        xqc_test_client_trust_store_failure)
#endif
        || !CU_add_test(pSuite, "xqc_test_conn_create_recv_ts_alloc_failures",
                        xqc_test_conn_create_recv_ts_alloc_failures)
        || !CU_add_test(pSuite, "xqc_test_conn_destroy_frees_crypto_data",
                        xqc_test_conn_destroy_frees_crypto_data)
        || !CU_add_test(pSuite, "xqc_test_client_connect_active_queue_full",
                        xqc_test_client_connect_active_queue_full)
        || !CU_add_test(pSuite, "xqc_test_reset_stream_frame_notify_last",
                        xqc_test_reset_stream_frame_notify_last)
        || !CU_add_test(pSuite, "xqc_test_reset_stream_frame_final_size_checks",
                        xqc_test_reset_stream_frame_final_size_checks)
        || !CU_add_test(pSuite,
                        "xqc_test_reset_stream_frame_closing_destroys_stream",
                        xqc_test_reset_stream_frame_closing_destroys_stream)
        || !CU_add_test(pSuite, "xqc_test_reset_stream_frame_duplicate",
                        xqc_test_reset_stream_frame_duplicate)
        || !CU_add_test(pSuite, "xqc_test_h3_optional_frame_accepted",
                        xqc_test_h3_optional_frame_accepted)
        || !CU_add_test(pSuite, "xqc_test_h3_optional_frame_errors",
                        xqc_test_h3_optional_frame_errors)
#ifdef XQC_ENABLE_WEBTRANSPORT
        || !CU_add_test(pSuite, "xqc_test_wt_connect_headers",
                        xqc_test_wt_connect_headers)
        || !CU_add_test(pSuite, "xqc_test_wt_connect_headers_errors",
                        xqc_test_wt_connect_headers_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_connect_headers_send_error",
                        xqc_test_wt_connect_headers_send_error)
        || !CU_add_test(pSuite, "xqc_test_wt_msg_send", xqc_test_wt_msg_send)
        || !CU_add_test(pSuite, "xqc_test_wt_msg_receive",
                        xqc_test_wt_msg_receive)
        || !CU_add_test(pSuite, "xqc_test_wt_msg_backpressure",
                        xqc_test_wt_msg_backpressure)
        || !CU_add_test(pSuite, "xqc_test_wt_msg_errors",
                        xqc_test_wt_msg_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_demux",
                        xqc_test_wt_h3_stream_demux)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_server_bidi",
                        xqc_test_wt_h3_server_bidi)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_passthrough",
                        xqc_test_wt_h3_stream_passthrough)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_prefix_errors",
                        xqc_test_wt_h3_stream_prefix_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_backpressure",
                        xqc_test_wt_h3_stream_backpressure)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_buffer_limit",
                        xqc_test_wt_h3_stream_buffer_limit)
        || !CU_add_test(pSuite, "xqc_test_wt_pending_session_admission",
                        xqc_test_wt_pending_session_admission)
        || !CU_add_test(pSuite, "xqc_test_wt_pending_eviction_resume",
                        xqc_test_wt_pending_eviction_resume)
        || !CU_add_test(pSuite, "xqc_test_wt_pending_fragmented_prefix",
                        xqc_test_wt_pending_fragmented_prefix)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_reliable_reset",
                        xqc_test_wt_h3_stream_reliable_reset)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_conn_close_cleanup",
                        xqc_test_wt_h3_stream_conn_close_cleanup)
#ifdef XQC_TEST_ALLOC_WRAP
        || !CU_add_test(pSuite,
                        "xqc_test_wt_h3_stream_create_failure_keeps_stream_id",
                        xqc_test_wt_h3_stream_create_failure_keeps_stream_id)
#endif
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_reset_after_detach",
                        xqc_test_wt_h3_stream_reset_after_detach)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_goaway",
                        xqc_test_wt_h3_stream_goaway)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_stop_sending",
                        xqc_test_wt_h3_stream_stop_sending)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_recv_reset_error",
                        xqc_test_wt_h3_stream_recv_reset_error)
        || !CU_add_test(pSuite, "xqc_test_wt_callback_close_iteration",
                        xqc_test_wt_callback_close_iteration)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_closed_session",
                        xqc_test_wt_h3_stream_closed_session)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_frame_position",
                        xqc_test_wt_h3_stream_frame_position)
        || !CU_add_test(pSuite, "xqc_test_wt_session_id_wire",
                        xqc_test_wt_session_id_wire)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_reset_flow_accounting",
                        xqc_test_wt_h3_reset_flow_accounting)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_data_after_stop",
                        xqc_test_wt_h3_data_after_stop)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_reset_credit",
                        xqc_test_wt_h3_reset_credit)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_reset_after_short_read",
                        xqc_test_wt_h3_reset_after_short_read)
        || !CU_add_test(pSuite, "xqc_test_wt_draft07_reset_dispatch",
                        xqc_test_wt_draft07_reset_dispatch)
        || !CU_add_test(pSuite, "xqc_test_wt_draft2_reset_dispatch",
                        xqc_test_wt_draft2_reset_dispatch)
        || !CU_add_test(pSuite, "xqc_test_wt_draft07_stream_rules",
                        xqc_test_wt_draft07_stream_rules)
        || !CU_add_test(pSuite, "xqc_test_wt_datagram_retirement",
                        xqc_test_wt_datagram_retirement)
        || !CU_add_test(pSuite, "xqc_test_wt_transport_mss_notify",
                        xqc_test_wt_transport_mss_notify)
        || !CU_add_test(pSuite, "xqc_test_wt_demo_echo_backpressure",
                        xqc_test_wt_demo_echo_backpressure)
        || !CU_add_test(pSuite, "xqc_test_wt_demo_datagram_retry",
                        xqc_test_wt_demo_datagram_retry)
        || !CU_add_test(pSuite, "xqc_test_wt_transport_bounds",
                        xqc_test_wt_transport_bounds)
        || !CU_add_test(pSuite, "xqc_test_wt_datagram_quota",
                        xqc_test_wt_datagram_quota)
        || !CU_add_test(pSuite, "xqc_test_wt_server_response_status",
                        xqc_test_wt_server_response_status)
        || !CU_add_test(pSuite, "xqc_test_wt_session_user_data",
                        xqc_test_wt_session_user_data)
        || !CU_add_test(pSuite, "xqc_test_wt_session_user_data_failures",
                        xqc_test_wt_session_user_data_failures)
        || !CU_add_test(pSuite, "xqc_test_wt_pending_session_limit",
                        xqc_test_wt_pending_session_limit)
        || !CU_add_test(pSuite, "xqc_test_wt_datagram_tracking",
                        xqc_test_wt_datagram_tracking)
        || !CU_add_test(pSuite, "xqc_test_wt_stream_index",
                        xqc_test_wt_stream_index)
        || !CU_add_test(pSuite, "xqc_test_wt_settings_capacity",
                        xqc_test_wt_settings_capacity)
        || !CU_add_test(pSuite, "xqc_test_wt_capsule_header_bounds",
                        xqc_test_wt_capsule_header_bounds)
        || !CU_add_test(pSuite, "xqc_test_wt_handshake_request_result",
                        xqc_test_wt_handshake_request_result)
        || !CU_add_test(pSuite, "xqc_test_wt_context", xqc_test_wt_context)
        || !CU_add_test(pSuite, "xqc_test_wt_context_errors",
                        xqc_test_wt_context_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_stream_io", xqc_test_wt_stream_io)
        || !CU_add_test(pSuite, "xqc_test_wt_stream_errors",
                        xqc_test_wt_stream_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_pooled_stream_credit",
                        xqc_test_wt_pooled_stream_credit)
        || !CU_add_test(pSuite, "xqc_test_wt_capsules", xqc_test_wt_capsules)
        || !CU_add_test(pSuite, "xqc_test_wt_capsule_errors",
                        xqc_test_wt_capsule_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_datagram_association",
                        xqc_test_wt_datagram_association)
        || !CU_add_test(pSuite, "xqc_test_wt_datagram_send_errors",
                        xqc_test_wt_datagram_send_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_extension_settings",
                        xqc_test_wt_extension_settings)
        || !CU_add_test(pSuite, "xqc_test_wt_close_error_retained",
                        xqc_test_wt_close_error_retained)
        || !CU_add_test(pSuite, "xqc_test_wt_connect_accept",
                        xqc_test_wt_connect_accept)
        || !CU_add_test(pSuite, "xqc_test_wt_connect_reject",
                        xqc_test_wt_connect_reject)
        || !CU_add_test(pSuite, "xqc_test_wt_request_passthrough",
                        xqc_test_wt_request_passthrough)
        || !CU_add_test(pSuite, "xqc_test_wt_request_discarded_in_create",
                        xqc_test_wt_request_discarded_in_create)
        || !CU_add_test(pSuite, "xqc_test_wt_request_bounded_not_discarded",
                        xqc_test_wt_request_bounded_not_discarded)
        || !CU_add_test(pSuite, "xqc_test_wt_failed_capsule_closes_bounded_request",
                        xqc_test_wt_failed_capsule_closes_bounded_request)
        || !CU_add_test(pSuite, "xqc_test_wt_failed_capsule_unbounded_request_unchanged",
                        xqc_test_wt_failed_capsule_unbounded_request_unchanged)
        || !CU_add_test(pSuite, "xqc_test_wt_request_incomplete",
                        xqc_test_wt_request_incomplete)
        || !CU_add_test(pSuite, "xqc_test_wt_session_limit",
                        xqc_test_wt_session_limit)
        || !CU_add_test(pSuite, "xqc_test_wt_protocol_selection",
                        xqc_test_wt_protocol_selection)
        || !CU_add_test(pSuite, "xqc_test_wt_protocol_selection_errors",
                        xqc_test_wt_protocol_selection_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_protocol_selection_inputs",
                        xqc_test_wt_protocol_selection_inputs)
        || !CU_add_test(pSuite, "xqc_test_wt_version_negotiation",
                        xqc_test_wt_version_negotiation)
        || !CU_add_test(pSuite, "xqc_test_wt_version_legacy",
                        xqc_test_wt_version_legacy)
        || !CU_add_test(pSuite, "xqc_test_wt_draft07_session_limits",
                        xqc_test_wt_draft07_session_limits)
        || !CU_add_test(pSuite, "xqc_test_wt_draft07_protocol_requirement",
                        xqc_test_wt_draft07_protocol_requirement)
        || !CU_add_test(pSuite, "xqc_test_wt_version_prerequisites",
                        xqc_test_wt_version_prerequisites)
        || !CU_add_test(pSuite, "xqc_test_wt_version_settings_errors",
                        xqc_test_wt_version_settings_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_version_advertisement",
                        xqc_test_wt_version_advertisement)
        || !CU_add_test(pSuite, "xqc_test_wt_version_connect_tokens",
                        xqc_test_wt_version_connect_tokens)
        || !CU_add_test(pSuite, "xqc_test_wt_highest_version_precedence",
                        xqc_test_wt_highest_version_precedence)
        || !CU_add_test(pSuite, "xqc_test_wt_draft2_config_rejected",
                        xqc_test_wt_draft2_config_rejected)
        || !CU_add_test(pSuite, "xqc_test_wt_draft2_fallback_local_support",
                        xqc_test_wt_draft2_fallback_local_support)
        || !CU_add_test(pSuite, "xqc_test_wt_standard_draft2_close_capsule",
                        xqc_test_wt_standard_draft2_close_capsule)
        || !CU_add_test(pSuite, "xqc_test_wt_standard_draft2_handshake_headers",
                        xqc_test_wt_standard_draft2_handshake_headers)
        || !CU_add_test(pSuite,
                        "xqc_test_wt_standard_draft2_version_header_injection",
                        xqc_test_wt_standard_draft2_version_header_injection)
        || !CU_add_test(pSuite, "xqc_test_wt_response_hit_flags",
                        xqc_test_wt_response_hit_flags)
        || !CU_add_test(pSuite, "xqc_test_wt_response_hit_flags_errors",
                        xqc_test_wt_response_hit_flags_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_response_mixed_case_version",
                        xqc_test_wt_response_mixed_case_version)
        || !CU_add_test(pSuite, "xqc_test_wt_connect_pseudo_headers",
                        xqc_test_wt_connect_pseudo_headers)
        || !CU_add_test(pSuite, "xqc_test_wt_response_pseudo_headers",
                        xqc_test_wt_response_pseudo_headers)
        || !CU_add_test(pSuite, "xqc_test_wt_client_session_response",
                        xqc_test_wt_client_session_response)
        || !CU_add_test(pSuite, "xqc_test_wt_client_session_rejected",
                        xqc_test_wt_client_session_rejected)
        || !CU_add_test(pSuite, "xqc_test_wt_draft16_close_utf8",
                        xqc_test_wt_draft16_close_utf8)
        || !CU_add_test(pSuite, "xqc_test_wt_draft16_peer_close_response",
                        xqc_test_wt_draft16_peer_close_response)
        || !CU_add_test(pSuite, "xqc_test_wt_draft16_close_utf8_errors",
                        xqc_test_wt_draft16_close_utf8_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_draft16_drain_streams",
                        xqc_test_wt_draft16_drain_streams)
        || !CU_add_test(pSuite, "xqc_test_wt_draft16_session_limit",
                        xqc_test_wt_draft16_session_limit)
        || !CU_add_test(pSuite, "xqc_test_wt_configured_session_limit",
                        xqc_test_wt_configured_session_limit)
        || !CU_add_test(pSuite,
                        "xqc_test_wt_request_failure_after_transport_close",
                        xqc_test_wt_request_failure_after_transport_close)
        || !CU_add_test(pSuite, "xqc_test_wt_draft16_pooled_sessions",
                        xqc_test_wt_draft16_pooled_sessions)
        || !CU_add_test(pSuite,
                        "xqc_test_wt_draft16_pooling_requires_flow_control",
                        xqc_test_wt_draft16_pooling_requires_flow_control)
        || !CU_add_test(pSuite, "xqc_test_wt_draft16_flow_capsules",
                        xqc_test_wt_draft16_flow_capsules)
        || !CU_add_test(pSuite, "xqc_test_wt_draft16_credit_renewal",
                        xqc_test_wt_draft16_credit_renewal)
        || !CU_add_test(pSuite, "xqc_test_wt_application_protocol",
                        xqc_test_wt_application_protocol)
        || !CU_add_test(pSuite, "xqc_test_wt_application_protocol_errors",
                        xqc_test_wt_application_protocol_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_application_protocol_inputs",
                        xqc_test_wt_application_protocol_inputs)
        || !CU_add_test(pSuite, "xqc_test_wt_draft07_protocol_compat",
                        xqc_test_wt_draft07_protocol_compat)
        || !CU_add_test(pSuite, "xqc_test_wt_draft07_protocol_compat_errors",
                        xqc_test_wt_draft07_protocol_compat_errors)
#endif
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_transport_params",
                        xqc_test_reliable_reset_transport_params)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_receive_order",
                        xqc_test_reliable_reset_receive_order)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_receive_errors",
                        xqc_test_reliable_reset_receive_errors)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_ack_order",
                        xqc_test_reliable_reset_ack_order)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_stop_sending",
                        xqc_test_reliable_reset_stop_sending)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_send_errors",
                        xqc_test_reliable_reset_send_errors)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_direction_error",
                        xqc_test_reliable_reset_direction_error)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_peer_reset_send",
                        xqc_test_reliable_reset_peer_reset_send)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_peer_reset_terminal",
                        xqc_test_reliable_reset_peer_reset_terminal)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_peer_reset_pending",
                        xqc_test_reliable_reset_peer_reset_pending)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_zero_fin",
                        xqc_test_reliable_reset_zero_fin)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_zero_close",
                        xqc_test_reliable_reset_zero_close)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_close",
                        xqc_test_reliable_reset_close)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_late_ack",
                        xqc_test_reliable_reset_late_ack)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_retry",
                        xqc_test_reliable_reset_retry)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_zero_validation",
                        xqc_test_reliable_reset_zero_validation)
        || !CU_add_test(pSuite, "xqc_test_hq_request_recv",
                        xqc_test_hq_request_recv)
        || !CU_add_test(pSuite, "xqc_test_hq_request_recv_errors",
                        xqc_test_hq_request_recv_errors)
        || !CU_add_test(pSuite, "xqc_test_hq_request_send_rsp_fin",
                        xqc_test_hq_request_send_rsp_fin)
        || !CU_add_test(pSuite, "xqc_test_hq_request_send_rsp_pending",
                        xqc_test_hq_request_send_rsp_pending)
        || !CU_add_test(pSuite,
                        "xqc_test_hq_request_write_notify_sends_request",
                        xqc_test_hq_request_write_notify_sends_request)
        || !CU_add_test(pSuite,
                        "xqc_test_hq_request_write_notify_without_request",
                        xqc_test_hq_request_write_notify_without_request)
        || !CU_add_test(pSuite, "xqc_test_cid_active_limit",
                        xqc_test_cid_active_limit)
        || !CU_add_test(pSuite, "xqc_test_cid_handshake_exclusion",
                        xqc_test_cid_handshake_exclusion)
        || !CU_add_test(pSuite, "xqc_test_cid_mark_original_idempotent",
                        xqc_test_cid_mark_original_idempotent)
        || !CU_add_test(pSuite, "xqc_test_cid_delete_original",
                        xqc_test_cid_delete_original)
        || !CU_add_test(pSuite, "xqc_test_cid_abandoned_set_off_list", xqc_test_cid_abandoned_set_off_list)
        || !CU_add_test(pSuite, "xqc_test_cid_abandoned_set_back_on_list", xqc_test_cid_abandoned_set_back_on_list)
        || !CU_add_test(pSuite, "xqc_test_cid_random_retry",
                        xqc_test_cid_random_retry)
        || !CU_add_test(pSuite, "xqc_test_mp_cid_random_retry",
                        xqc_test_mp_cid_random_retry)
        || !CU_add_test(pSuite, "xqc_test_mp_cid_retirement_retry",
                        xqc_test_mp_cid_retirement_retry)
        || !CU_add_test(pSuite, "xqc_test_new_cid_log_token",
                        xqc_test_new_cid_log_token)
        || !CU_add_test(pSuite, "xqc_test_mp_new_cid_log_token",
                        xqc_test_mp_new_cid_log_token)
        || !CU_add_test(pSuite,
                        "xqc_test_new_conn_id_insert_failure_hash_rollback",
                        xqc_test_new_conn_id_insert_failure_hash_rollback)
        || !CU_add_test(pSuite, "xqc_test_retired_scid_cleanup",
                        xqc_test_retired_scid_cleanup)
        || !CU_add_test(pSuite, "xqc_test_retired_scid_batch_cleanup",
                        xqc_test_retired_scid_batch_cleanup)
        || !CU_add_test(pSuite, "xqc_test_removed_scid_safety_net",
                        xqc_test_removed_scid_safety_net)
        || !CU_add_test(pSuite, "xqc_test_conns_hash_remove_owned_entry",
                        xqc_test_conns_hash_remove_owned_entry)
        || !CU_add_test(pSuite, "xqc_test_conns_hash_reject_non_owner",
                        xqc_test_conns_hash_reject_non_owner)
        || !CU_add_test(pSuite, "xqc_test_mp_new_cid_above_curr_max_path_id",
                        xqc_test_mp_new_cid_above_curr_max_path_id)
        || !CU_add_test(pSuite, "xqc_test_mp_new_cid_rejected_without_cid_set",
                        xqc_test_mp_new_cid_rejected_without_cid_set)
        || !CU_add_test(pSuite, "xqc_test_mp_abandon_above_curr_max_path_id",
                        xqc_test_mp_abandon_above_curr_max_path_id)
        || !CU_add_test(pSuite, "xqc_test_mp_abandon_rejected_without_cid_set",
                        xqc_test_mp_abandon_rejected_without_cid_set)
        || !CU_add_test(pSuite, "xqc_test_mp_retire_cid_without_cid_set",
                        xqc_test_mp_retire_cid_without_cid_set)
        || !CU_add_test(pSuite, "xqc_test_cid_set_lookup_error",
                        xqc_test_cid_set_lookup_error)
        || !CU_add_test(pSuite, "xqc_test_get_random", xqc_test_get_random)
        || !CU_add_test(pSuite, "xqc_test_reset_packet_random_error",
                        xqc_test_reset_packet_random_error)
        || !CU_add_test(pSuite, "xqc_test_engine_create_random_error",
                        xqc_test_engine_create_random_error)
        || !CU_add_test(pSuite, "xqc_test_engine_create",
                        xqc_test_engine_create)
        || !CU_add_test(pSuite, "xqc_test_engine_unregister_alpn",
                        xqc_test_engine_unregister_alpn)
        || !CU_add_test(pSuite, "xqc_test_engine_drop_small_initial",
                        xqc_test_engine_drop_small_initial)
        || !CU_add_test(pSuite, "xqc_test_engine_drop_small_unknown_0rtt",
                        xqc_test_engine_drop_small_unknown_0rtt)
        || !CU_add_test(pSuite, "xqc_test_engine_min_initial_not_pre_dropped",
                        xqc_test_engine_min_initial_not_pre_dropped)
        || !CU_add_test(pSuite,
                        "xqc_test_engine_min_unknown_0rtt_not_pre_dropped",
                        xqc_test_engine_min_unknown_0rtt_not_pre_dropped)
        || !CU_add_test(pSuite, "xqc_test_engine_lb_cid_encryption",
                        xqc_test_engine_lb_cid_encryption)
        || !CU_add_test(pSuite, "xqc_test_rebinding_candidate_budget_limit",
                        xqc_test_rebinding_candidate_budget_limit)
        || !CU_add_test(pSuite, "xqc_test_rebinding_no_padding_flag",
                        xqc_test_rebinding_no_padding_flag)
        || !CU_add_test(pSuite, "xqc_test_rebinding_min_padding_flag",
                        xqc_test_rebinding_min_padding_flag)
        || !CU_add_test(pSuite, "xqc_test_rebinding_response_state_transition",
                        xqc_test_rebinding_response_state_transition)
        || !CU_add_test(pSuite, "xqc_test_rebinding_clear",
                        xqc_test_rebinding_clear)
        || !CU_add_test(pSuite,
                        "xqc_test_rebinding_ignores_unauthenticated_packet",
                        xqc_test_rebinding_ignores_unauthenticated_packet)
        || !CU_add_test(pSuite,
                        "xqc_test_rebinding_path_challenge_requires_confirmed",
                        xqc_test_rebinding_path_challenge_requires_confirmed)
        || !CU_add_test(pSuite, "xqc_test_rebinding_timeout_retry_limit",
                        xqc_test_rebinding_timeout_retry_limit)
        || !CU_add_test(pSuite,
                        "xqc_test_rebinding_response_mismatch_preserves_state",
                        xqc_test_rebinding_response_mismatch_preserves_state)
        || !CU_add_test(pSuite,
                        "xqc_test_rebinding_sender_error_clears_candidate",
                        xqc_test_rebinding_sender_error_clears_candidate)
        || !CU_add_test(pSuite, "xqc_test_rebinding_earlier_mtu_probe_response",
                        xqc_test_rebinding_earlier_mtu_probe_response)
        || !CU_add_test(pSuite,
                        "xqc_test_rebinding_mtu_probe_response_mismatch",
                        xqc_test_rebinding_mtu_probe_response_mismatch)
        || !CU_add_test(pSuite, "xqc_test_conn_create", xqc_test_conn_create)
        || !CU_add_test(pSuite, "xqc_test_conn_destroy_stats_null_safety",
                        xqc_test_conn_destroy_stats_null_safety)
        || !CU_add_test(pSuite,
                        "xqc_test_engine_destroy_live_conn_requeue_guard",
                        xqc_test_engine_destroy_live_conn_requeue_guard)
        || !CU_add_test(pSuite, "xqc_test_conn_destroy_null_log_cleanup",
                        xqc_test_conn_destroy_null_log_cleanup)
        || !CU_add_test(pSuite, "xqc_test_conn_client_peer_addr",
                        xqc_test_conn_client_peer_addr)
        || !CU_add_test(pSuite, "xqc_test_conn_client_peer_addr_too_long",
                        xqc_test_conn_client_peer_addr_too_long)
        || !CU_add_test(pSuite, "xqc_test_datagram_transport_param_65536",
                        xqc_test_datagram_transport_param_65536)
        || !CU_add_test(pSuite, "xqc_test_conn_public_local_trans_settings",
                        xqc_test_conn_public_local_trans_settings)
        || !CU_add_test(pSuite,
                        "xqc_test_conn_public_local_trans_settings_no_conn",
                        xqc_test_conn_public_local_trans_settings_no_conn)
        || !CU_add_test(pSuite, "xqc_test_datagram_transport_param_varint_max",
                        xqc_test_datagram_transport_param_varint_max)
        || !CU_add_test(pSuite, "xqc_test_conn_idle_timeout",
                        xqc_test_conn_idle_timeout)
        || !CU_add_test(pSuite, "xqc_test_conn_next_wakeup_path_timers",
                        xqc_test_conn_next_wakeup_path_timers)
        || !CU_add_test(pSuite, "xqc_test_conn_pmtud_deferred_until_handshake",
                        xqc_test_conn_pmtud_deferred_until_handshake)
        || !CU_add_test(pSuite, "xqc_test_conn_pmtud_starts_after_handshake",
                        xqc_test_conn_pmtud_starts_after_handshake)
        || !CU_add_test(pSuite, "xqc_test_conn_addr_str_full_text",
                        xqc_test_conn_addr_str_full_text)
        || !CU_add_test(pSuite, "xqc_test_path_addr_str_full_text",
                        xqc_test_path_addr_str_full_text)
        || !CU_add_test(pSuite, "xqc_test_conn_pmtud_force_enable",
                        xqc_test_conn_pmtud_force_enable)
        || !CU_add_test(pSuite, "xqc_test_conn_pmtud_legacy_compatibility",
                        xqc_test_conn_pmtud_legacy_compatibility)
        || !CU_add_test(pSuite, "xqc_test_conn_early_data_reject", xqc_test_conn_early_data_reject)
        || !CU_add_test(pSuite, "xqc_test_conn_early_data_reject_flow_ctl", xqc_test_conn_early_data_reject_flow_ctl)
        || !CU_add_test(pSuite, "xqc_test_conn_early_data_reject_resends_max_stream_data", xqc_test_conn_early_data_reject_resends_max_stream_data)
        || !CU_add_test(pSuite, "xqc_test_conn_early_data_reject_keeps_credit_advertised_before", xqc_test_conn_early_data_reject_keeps_credit_advertised_before)
        || !CU_add_test(pSuite, "xqc_test_conn_early_data_reject_msd_write_fails", xqc_test_conn_early_data_reject_msd_write_fails)
        || !CU_add_test(pSuite, "xqc_test_conn_stream_unsent_cap", xqc_test_conn_stream_unsent_cap)
        || !CU_add_test(pSuite, "xqc_test_conn_closed_path_perf_class", xqc_test_conn_closed_path_perf_class)
        || !CU_add_test(pSuite, "xqc_test_conn_open_path_perf_class", xqc_test_conn_open_path_perf_class)
        || !CU_add_test(pSuite, "xqc_test_conn_closed_path_leaves_path_list", xqc_test_conn_closed_path_leaves_path_list)
        || !CU_add_test(pSuite, "xqc_test_conn_closed_path_still_counted", xqc_test_conn_closed_path_still_counted)
        || !CU_add_test(pSuite, "xqc_test_key_update_old_key_retention",
                        xqc_test_key_update_old_key_retention)
        || !CU_add_test(pSuite, "xqc_test_key_update_ack_on_any_path",
                        xqc_test_key_update_ack_on_any_path)
        || !CU_add_test(pSuite,
                        "xqc_test_tls_key_update_discards_retired_keys",
                        xqc_test_tls_key_update_discards_retired_keys)
        || !CU_add_test(pSuite, "xqc_test_tls_key_update_keeps_retired_keys",
                        xqc_test_tls_key_update_keeps_retired_keys)
        || !CU_add_test(pSuite,
                        "xqc_test_tls_key_update_responder_keeps_retired_keys",
                        xqc_test_tls_key_update_responder_keeps_retired_keys)
        || !CU_add_test(pSuite, "xqc_test_conn_sched_min_srtt_of_active_paths",
                        xqc_test_conn_sched_min_srtt_of_active_paths)
        || !CU_add_test(pSuite,
                        "xqc_test_conn_sched_min_srtt_skips_inactive_paths",
                        xqc_test_conn_sched_min_srtt_skips_inactive_paths)
        || !CU_add_test(pSuite, "xqc_test_tls_key_update_forged_key_phase",
                        xqc_test_tls_key_update_forged_key_phase)
        || !CU_add_test(pSuite, "xqc_test_tls_key_update_old_keys_after_newer",
                        xqc_test_tls_key_update_old_keys_after_newer)
        || !CU_add_test(pSuite, "xqc_test_tls_key_update_on_second_path",
                        xqc_test_tls_key_update_on_second_path)
        || !CU_add_test(pSuite, "xqc_test_tls_key_update_on_created_path",
                        xqc_test_tls_key_update_on_created_path)
        || !CU_add_test(pSuite,
                        "xqc_test_conn_sched_min_srtt_of_active_paths",
                        xqc_test_conn_sched_min_srtt_of_active_paths)
        || !CU_add_test(pSuite,
                        "xqc_test_conn_sched_min_srtt_skips_inactive_paths",
                        xqc_test_conn_sched_min_srtt_skips_inactive_paths)
        /* RFC 9000 §20.1 CRYPTO_ERROR dynamic construction */
        || !CU_add_test(pSuite,
                        "xqc_test_conn_tls_error_cb_constructs_crypto_error",
                        xqc_test_conn_tls_error_cb_constructs_crypto_error)
        || !CU_add_test(pSuite, "xqc_test_conn_crypto_error_base_value",
                        xqc_test_conn_crypto_error_base_value)
#ifdef XQC_ENABLE_EVENT_LOG
        || !CU_add_test(pSuite, "xqc_test_burst_qlog_parameters",
                        xqc_test_burst_qlog_parameters)
#endif
        || !CU_add_test(pSuite, "xqc_test_burst_pacing_charges_in_flight_only",
                        xqc_test_burst_pacing_charges_in_flight_only)
        || !CU_add_test(pSuite, "xqc_test_transport_error_code_passthrough",
                        xqc_test_transport_error_code_passthrough)
        || !CU_add_test(pSuite, "xqc_test_0rtt_error_wire_codes",
                        xqc_test_0rtt_error_wire_codes)
        || !CU_add_test(pSuite,
                        "xqc_test_conn_close_transport_crypto_namespace",
                        xqc_test_conn_close_transport_crypto_namespace)
        || !CU_add_test(pSuite, "xqc_test_conn_session_ticket_saved",
                        xqc_test_conn_session_ticket_saved)
        || !CU_add_test(pSuite,
                        "xqc_test_conn_session_ticket_without_save_session_cb",
                        xqc_test_conn_session_ticket_without_save_session_cb)
        || !CU_add_test(pSuite, "xqc_test_conn_close_application_namespace",
                        xqc_test_conn_close_application_namespace)
        || !CU_add_test(pSuite, "xqc_test_conn_linger_close_extended_by_ack",
                        xqc_test_conn_linger_close_extended_by_ack)
        || !CU_add_test(pSuite, "xqc_test_conn_linger_close_not_shortened",
                        xqc_test_conn_linger_close_not_shortened)
        || !CU_add_test(pSuite, "xqc_test_conn_linger_close_timeout_kept",
                        xqc_test_conn_linger_close_timeout_kept)
        || !CU_add_test(pSuite, "xqc_test_conn_close_reason_phrase",
                        xqc_test_conn_close_reason_phrase)
        || !CU_add_test(pSuite, "xqc_test_conn_close_reason_no_space",
                        xqc_test_conn_close_reason_no_space)
        || !CU_add_test(pSuite, "xqc_test_conn_close_reason_too_long",
                        xqc_test_conn_close_reason_too_long)
        || !CU_add_test(pSuite, "xqc_test_conn_closing_state_from_close_sent",
                        xqc_test_conn_closing_state_from_close_sent)
        || !CU_add_test(pSuite, "xqc_test_conn_close_sent_after_closing_period",
                        xqc_test_conn_close_sent_after_closing_period)
        || !CU_add_test(pSuite, "xqc_test_conn_close_blocked_until_sent",
                        xqc_test_conn_close_blocked_until_sent)
        || !CU_add_test(pSuite, "xqc_test_conn_close_blocked_then_peer_close",
                        xqc_test_conn_close_blocked_then_peer_close)
        || !CU_add_test(pSuite, "xqc_test_conn_close_blocked_then_reset",
                        xqc_test_conn_close_blocked_then_reset)
        || !CU_add_test(pSuite, "xqc_test_conn_close_blocked_idle_timeout",
                        xqc_test_conn_close_blocked_idle_timeout)
        || !CU_add_test(pSuite, "xqc_test_conn_peer_close_draining",
                        xqc_test_conn_peer_close_draining)
        || !CU_add_test(pSuite, "xqc_test_conn_stateless_reset_draining",
                        xqc_test_conn_stateless_reset_draining)
        || !CU_add_test(pSuite, "xqc_test_conn_tls_error_first_writer_wins",
                        xqc_test_conn_tls_error_first_writer_wins)
        || !CU_add_test(pSuite, "xqc_test_conn_cert_verify_by_application",
                        xqc_test_conn_cert_verify_by_application)
        || !CU_add_test(pSuite, "xqc_test_conn_cert_verify_without_callback",
                        xqc_test_conn_cert_verify_without_callback)
        || !CU_add_test(pSuite, "xqc_test_conn_tls_error_cb_alert_zero",
                        xqc_test_conn_tls_error_cb_alert_zero)
        || !CU_add_test(pSuite, "xqc_test_conn_tls_error_cb_max_alert",
                        xqc_test_conn_tls_error_cb_max_alert)
        || !CU_add_test(pSuite, "xqc_test_pq", xqc_test_pq)
        || !CU_add_test(pSuite, "xqc_test_metrics_updated_log_bbr",
                        xqc_test_metrics_updated_log_bbr)
        || !CU_add_test(pSuite, "xqc_test_metrics_updated_log_no_bbr",
                        xqc_test_metrics_updated_log_no_bbr)
        || !CU_add_test(pSuite, "xqc_test_connection_closed_log_no_error",
                        xqc_test_connection_closed_log_no_error)
        || !CU_add_test(pSuite, "xqc_test_connection_closed_log_with_error",
                        xqc_test_connection_closed_log_with_error)
        || !CU_add_test(pSuite, "xqc_test_alpn_information_log_negotiated",
                        xqc_test_alpn_information_log_negotiated)
        || !CU_add_test(pSuite, "xqc_test_alpn_information_log_truncated",
                        xqc_test_alpn_information_log_truncated)
        || !CU_add_test(pSuite, "xqc_test_multipath_qlog",
                        xqc_test_multipath_qlog)
        || !CU_add_test(pSuite, "xqc_test_packets_acked_log",
                        xqc_test_packets_acked_log)
        || !CU_add_test(pSuite, "xqc_test_stream_state_updated_log",
                        xqc_test_stream_state_updated_log)
        || !CU_add_test(pSuite, "xqc_test_parameters_set_log",
                        xqc_test_parameters_set_log)
        || !CU_add_test(pSuite, "xqc_test_packet_lost_log",
                        xqc_test_packet_lost_log)
        || !CU_add_test(pSuite, "xqc_test_addr_str_full_address",
                        xqc_test_addr_str_full_address)
        || !CU_add_test(pSuite, "xqc_test_addr_str_no_address",
                        xqc_test_addr_str_no_address)
        || !CU_add_test(pSuite, "xqc_test_common", xqc_test_common)
        || !CU_add_test(pSuite, "xqc_test_memory_pool_large_alignment",
                        xqc_test_memory_pool_large_alignment)
        || !CU_add_test(pSuite, "xqc_test_murmur_hash2", xqc_test_murmur_hash2)
        || !CU_add_test(pSuite, "xqc_test_murmur_hash2_high_bytes",
                        xqc_test_murmur_hash2_high_bytes)
        || !CU_add_test(pSuite, "xqc_test_sprintf_counted_string",
                        xqc_test_sprintf_counted_string)
        || !CU_add_test(pSuite, "xqc_test_vint", xqc_test_vint)
#ifdef XQC_ENABLE_MOQ
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_discovery_updates",
                        xqc_test_moqt_relay_discovery_updates)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_budget_rollback",
                        xqc_test_moqt_relay_budget_rollback)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_late_response",
                        xqc_test_moqt_relay_late_response)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_fill_boundaries",
                        xqc_test_moqt_relay_fill_boundaries)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_config",
                        xqc_test_moqt_relay_config)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_routes",
                        xqc_test_moqt_relay_routes)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_errors",
                        xqc_test_moqt_relay_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_delivery",
                        xqc_test_moqt_relay_delivery)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_history",
                        xqc_test_moqt_relay_history)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_direct_status",
                        xqc_test_moqt_relay_direct_status)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_updates",
                        xqc_test_moqt_relay_updates)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_limits",
                        xqc_test_moqt_relay_limits)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_tracks",
                        xqc_test_moqt_relay_tracks)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_tracks_forward",
                        xqc_test_moqt_relay_tracks_forward)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_tracks_forward_errors",
                        xqc_test_moqt_relay_tracks_forward_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_rendezvous_tracks",
                        xqc_test_moqt_relay_rendezvous_tracks)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_tracks_errors",
                        xqc_test_moqt_relay_tracks_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_fill",
                        xqc_test_moqt_relay_fill)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_fixture",
                        xqc_test_moqt_interop_fixture)
        || !CU_add_test(pSuite, "xqc_test_moqt_early_request",
                        xqc_test_moqt_early_request)
        || !CU_add_test(pSuite, "xqc_test_moqt_early_request_errors",
                        xqc_test_moqt_early_request_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_startup_pipeline",
                        xqc_test_moqt_startup_pipeline)
        || !CU_add_test(pSuite, "xqc_test_moqt_startup_pipeline_errors",
                        xqc_test_moqt_startup_pipeline_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_publish_early",
                        xqc_test_moqt_publish_early)
        || !CU_add_test(pSuite, "xqc_test_moqt_publish_early_errors",
                        xqc_test_moqt_publish_early_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_fixture_errors",
                        xqc_test_moqt_interop_fixture_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_validator",
                        xqc_test_moqt_interop_validator)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_validator_errors",
                        xqc_test_moqt_interop_validator_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_fragmentation",
                        xqc_test_moqt_interop_fragmentation)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_fragmentation_errors",
                        xqc_test_moqt_interop_fragmentation_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_large_id",
                        xqc_test_moqt_interop_large_id)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_large_id_errors",
                        xqc_test_moqt_interop_large_id_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_properties",
                        xqc_test_moqt_interop_properties)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_properties_errors",
                        xqc_test_moqt_interop_properties_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_catalog",
                        xqc_test_moqt_interop_catalog)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_catalog_errors",
                        xqc_test_moqt_interop_catalog_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_media",
                        xqc_test_moqt_interop_media)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_media_errors",
                        xqc_test_moqt_interop_media_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_fill_errors",
                        xqc_test_moqt_fill_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_fill_parameters",
                        xqc_test_moqt_fill_parameters)
        || !CU_add_test(pSuite, "xqc_test_moqt_fill_counted",
                        xqc_test_moqt_fill_counted)
        || !CU_add_test(pSuite, "xqc_test_moqt_fill_counted_errors",
                        xqc_test_moqt_fill_counted_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_fill_snapshots",
                        xqc_test_moqt_fill_snapshots)
        || !CU_add_test(pSuite, "xqc_test_moqt_fill_suppressed",
                        xqc_test_moqt_fill_suppressed)
        || !CU_add_test(pSuite, "xqc_test_moqt_fill_lifecycle",
                        xqc_test_moqt_fill_lifecycle)
        || !CU_add_test(pSuite, "xqc_test_moqt_tracks_codec",
                        xqc_test_moqt_tracks_codec)
        || !CU_add_test(pSuite, "xqc_test_moqt_tracks_overlap",
                        xqc_test_moqt_tracks_overlap)
        || !CU_add_test(pSuite, "xqc_test_moqt_tracks_publish",
                        xqc_test_moqt_tracks_publish)
        || !CU_add_test(pSuite, "xqc_test_moqt_tracks_skipped",
                        xqc_test_moqt_tracks_skipped)
        || !CU_add_test(pSuite, "xqc_test_moqt_tracks_skipped_receive",
                        xqc_test_moqt_tracks_skipped_receive)
        || !CU_add_test(pSuite, "xqc_test_moqt_tracks_exclusion",
                        xqc_test_moqt_tracks_exclusion)
        || !CU_add_test(pSuite, "xqc_test_moqt_tracks_budget",
                        xqc_test_moqt_tracks_budget)
        || !CU_add_test(pSuite, "xqc_test_moqt_namespace_update_races",
                        xqc_test_moqt_namespace_update_races)
        || !CU_add_test(pSuite, "xqc_test_moqt_namespace_codec",
                        xqc_test_moqt_namespace_codec)
        || !CU_add_test(pSuite, "xqc_test_moqt_namespace_codec_errors",
                        xqc_test_moqt_namespace_codec_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_namespace_discovery",
                        xqc_test_moqt_namespace_discovery)
        || !CU_add_test(pSuite, "xqc_test_moqt_namespace_overlap",
                        xqc_test_moqt_namespace_overlap)
        || !CU_add_test(pSuite, "xqc_test_moqt_namespace_lifecycle",
                        xqc_test_moqt_namespace_lifecycle)
        || !CU_add_test(pSuite, "xqc_test_moqt_namespace_errors",
                        xqc_test_moqt_namespace_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_namespace_budget",
                        xqc_test_moqt_namespace_budget)
        || !CU_add_test(pSuite, "xqc_test_moqt_track_status",
                        xqc_test_moqt_track_status)
        || !CU_add_test(pSuite, "xqc_test_moqt_track_status_errors",
                        xqc_test_moqt_track_status_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_fill_scheduling",
                        xqc_test_moqt_fill_scheduling)
        || !CU_add_test(pSuite, "xqc_test_moqt_fetch_codec",
                        xqc_test_moqt_fetch_codec)
        || !CU_add_test(pSuite, "xqc_test_moqt_fetch_codec_errors",
                        xqc_test_moqt_fetch_codec_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_fetch_receive",
                        xqc_test_moqt_fetch_receive)
        || !CU_add_test(pSuite, "xqc_test_moqt_fetch_send",
                        xqc_test_moqt_fetch_send)
        || !CU_add_test(pSuite, "xqc_test_moqt_fetch_lifecycle",
                        xqc_test_moqt_fetch_lifecycle)
        || !CU_add_test(pSuite, "xqc_test_moqt_fetch_track_error",
                        xqc_test_moqt_fetch_track_error)
        || !CU_add_test(pSuite, "xqc_test_moqt_fetch_errors",
                        xqc_test_moqt_fetch_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_codec",
                        xqc_test_moqt_subgroup_codec)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_codec_errors",
                        xqc_test_moqt_subgroup_codec_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_send",
                        xqc_test_moqt_subgroup_send)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_shared",
                        xqc_test_moqt_subgroup_shared)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_lifecycle",
                        xqc_test_moqt_subgroup_lifecycle)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_scheduling",
                        xqc_test_moqt_subgroup_scheduling)
        || !CU_add_test(pSuite, "xqc_test_moqt_delivery_policy",
                        xqc_test_moqt_delivery_policy)
        || !CU_add_test(pSuite, "xqc_test_moqt_delivery_done",
                        xqc_test_moqt_delivery_done)
        || !CU_add_test(pSuite, "xqc_test_moqt_delivery_counts",
                        xqc_test_moqt_delivery_counts)
        || !CU_add_test(pSuite, "xqc_test_moqt_delivery_timeout",
                        xqc_test_moqt_delivery_timeout)
        || !CU_add_test(pSuite, "xqc_test_moqt_object_expiry",
                        xqc_test_moqt_object_expiry)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_limits",
                        xqc_test_moqt_subgroup_limits)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_receive",
                        xqc_test_moqt_subgroup_receive)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_errors",
                        xqc_test_moqt_subgroup_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_datagram_codec",
                        xqc_test_moqt_datagram_codec)
        || !CU_add_test(pSuite, "xqc_test_moqt_datagram_codec_errors",
                        xqc_test_moqt_datagram_codec_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_datagram_receive",
                        xqc_test_moqt_datagram_receive)
        || !CU_add_test(pSuite, "xqc_test_moqt_datagram_properties",
                        xqc_test_moqt_datagram_properties)
        || !CU_add_test(pSuite, "xqc_test_moqt_datagram_boundaries",
                        xqc_test_moqt_datagram_boundaries)
        || !CU_add_test(pSuite, "xqc_test_moqt_datagram_send",
                        xqc_test_moqt_datagram_send)
        || !CU_add_test(pSuite, "xqc_test_moqt_datagram_lifecycle",
                        xqc_test_moqt_datagram_lifecycle)
        || !CU_add_test(pSuite, "xqc_test_moqt_tracks", xqc_test_moqt_tracks)
        || !CU_add_test(pSuite, "xqc_test_moqt_track_errors",
                        xqc_test_moqt_track_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_subscription_filters",
                        xqc_test_moqt_subscription_filters)
        || !CU_add_test(pSuite, "xqc_test_moqt_subscription_updates",
                        xqc_test_moqt_subscription_updates)
        || !CU_add_test(pSuite, "xqc_test_moqt_subscription_boundaries",
                        xqc_test_moqt_subscription_boundaries)
        || !CU_add_test(pSuite, "xqc_test_moqt_setup_validation",
                        xqc_test_moqt_setup_validation)
        || !CU_add_test(pSuite, "xqc_test_moqt_session_lifecycle",
                        xqc_test_moqt_session_lifecycle)
#ifdef XQC_ENABLE_WEBTRANSPORT
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport",
                        xqc_test_moqt_webtransport)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_errors",
                        xqc_test_moqt_webtransport_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_compat",
                        xqc_test_moqt_webtransport_compat)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_compat_errors",
                        xqc_test_moqt_webtransport_compat_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_demo_origin",
                        xqc_test_moqt_demo_origin)
        || !CU_add_test(pSuite, "xqc_test_moqt_demo_origin_errors",
                        xqc_test_moqt_demo_origin_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_streams",
                        xqc_test_moqt_webtransport_streams)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_session_gone",
                        xqc_test_moqt_webtransport_session_gone)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_control_reset",
                        xqc_test_moqt_webtransport_control_reset)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_close_reentrancy",
                        xqc_test_moqt_webtransport_close_reentrancy)
        || !CU_add_test(pSuite,
                        "xqc_test_moqt_webtransport_close_reentrancy_errors",
                        xqc_test_moqt_webtransport_close_reentrancy_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_setup_errors",
                        xqc_test_moqt_webtransport_setup_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_relay",
                        xqc_test_moqt_webtransport_relay)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_relay_errors",
                        xqc_test_moqt_webtransport_relay_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_relay_compat",
                        xqc_test_moqt_webtransport_relay_compat)
        || !CU_add_test(pSuite,
                        "xqc_test_moqt_webtransport_relay_compat_errors",
                        xqc_test_moqt_webtransport_relay_compat_errors)
#endif
        || !CU_add_test(pSuite, "xqc_test_moqt_padding_and_goaway_errors",
                        xqc_test_moqt_padding_and_goaway_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_messages",
                        xqc_test_moqt_messages)
        || !CU_add_test(pSuite, "xqc_test_moqt_request_ids",
                        xqc_test_moqt_request_ids)
        || !CU_add_test(pSuite, "xqc_test_moqt_request_updates",
                        xqc_test_moqt_request_updates)
        || !CU_add_test(pSuite, "xqc_test_moqt_request_errors",
                        xqc_test_moqt_request_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_request_lifecycle",
                        xqc_test_moqt_request_lifecycle)
        || !CU_add_test(pSuite, "xqc_test_moqt_request_validation",
                        xqc_test_moqt_request_validation)
        || !CU_add_test(pSuite, "xqc_test_moqt_setup", xqc_test_moqt_setup)
        || !CU_add_test(pSuite, "xqc_test_moqt_setup_errors",
                        xqc_test_moqt_setup_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_session_limits",
                        xqc_test_moqt_session_limits)
        || !CU_add_test(pSuite, "xqc_test_moqt_goaway", xqc_test_moqt_goaway)
        || !CU_add_test(pSuite, "xqc_test_moqt_config", xqc_test_moqt_config)
        || !CU_add_test(pSuite, "xqc_test_moqt_alpn", xqc_test_moqt_alpn)
        || !CU_add_test(pSuite, "xqc_test_moqt_connect", xqc_test_moqt_connect)
        || !CU_add_test(pSuite, "xqc_test_moqt_frames", xqc_test_moqt_frames)
        || !CU_add_test(pSuite, "xqc_test_loc_properties",
                        xqc_test_loc_properties)
        || !CU_add_test(pSuite, "xqc_test_loc_errors", xqc_test_loc_errors)
        || !CU_add_test(pSuite, "xqc_test_msf_catalog", xqc_test_msf_catalog)
        || !CU_add_test(pSuite, "xqc_test_msf_errors", xqc_test_msf_errors)
        || !CU_add_test(pSuite, "xqc_test_loc_msf_objects",
                        xqc_test_loc_msf_objects)
        || !CU_add_test(pSuite, "xqc_test_moqt_frame_errors",
                        xqc_test_moqt_frame_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_names", xqc_test_moqt_names)
        || !CU_add_test(pSuite, "xqc_test_moqt_name_errors",
                        xqc_test_moqt_name_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_kv", xqc_test_moqt_kv)
        || !CU_add_test(pSuite, "xqc_test_moqt_kv_errors",
                        xqc_test_moqt_kv_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_vi64_vectors",
                        xqc_test_moqt_vi64_vectors)
        || !CU_add_test(pSuite, "xqc_test_moqt_vi64_bounds",
                        xqc_test_moqt_vi64_bounds)
        || !CU_add_test(pSuite, "xqc_test_moqt_vi64_nonminimal",
                        xqc_test_moqt_vi64_nonminimal)
#endif
        || !CU_add_test(pSuite, "xqc_test_vint_put_uint_be",
                        xqc_test_vint_put_uint_be)
        || !CU_add_test(pSuite, "xqc_test_vint_rfc9000_samples",
                        xqc_test_vint_rfc9000_samples)
        || !CU_add_test(pSuite, "xqc_test_flow_ctl_clamp_boundary",
                        xqc_test_flow_ctl_clamp_boundary)
        || !CU_add_test(pSuite, "xqc_test_stream_flow_ctl_clamp",
                        xqc_test_stream_flow_ctl_clamp)
        || !CU_add_test(pSuite, "xqc_test_conn_flow_ctl_clamp",
                        xqc_test_conn_flow_ctl_clamp)
        || !CU_add_test(pSuite, "xqc_test_flow_ctl_normal_no_clamp",
                        xqc_test_flow_ctl_normal_no_clamp)
        || !CU_add_test(pSuite, "xqc_test_stream_fc_init_by_type", xqc_test_stream_fc_init_by_type)
        || !CU_add_test(pSuite, "xqc_test_stream_fc_init_local_streams", xqc_test_stream_fc_init_local_streams)
        || !CU_add_test(pSuite, "xqc_test_stream_fc_init_peer_zero_limit", xqc_test_stream_fc_init_peer_zero_limit)
        || !CU_add_test(pSuite, "xqc_test_stream_rate_window_share", xqc_test_stream_rate_window_share)
        || !CU_add_test(pSuite, "xqc_test_stream_rate_window_share_arith", xqc_test_stream_rate_window_share_arith)
        || !CU_add_test(pSuite, "xqc_test_conn_credit_reset_extends", xqc_test_conn_credit_reset_extends)
        || !CU_add_test(pSuite, "xqc_test_conn_credit_parked_bytes", xqc_test_conn_credit_parked_bytes)
        || !CU_add_test(pSuite, "xqc_test_conn_credit_reset_at_final_size_extends", xqc_test_conn_credit_reset_at_final_size_extends)
        || !CU_add_test(pSuite, "xqc_test_conn_credit_reset_checks_once", xqc_test_conn_credit_reset_checks_once)
        || !CU_add_test(pSuite, "xqc_test_conn_window_monotone", xqc_test_conn_window_monotone)
        || !CU_add_test(pSuite, "xqc_test_conn_window_resized_by_reads_not_arrivals", xqc_test_conn_window_resized_by_reads_not_arrivals)
        || !CU_add_test(pSuite, "xqc_test_conn_window_doubling_from_last_resize", xqc_test_conn_window_doubling_from_last_resize)
        || !CU_add_test(pSuite, "xqc_test_conn_window_resized_at_half_window_read_without_credit_due", xqc_test_conn_window_resized_at_half_window_read_without_credit_due)
        || !CU_add_test(pSuite, "xqc_test_conn_credit_reset_over_limit_is_flow_control_error", xqc_test_conn_credit_reset_over_limit_is_flow_control_error)
        || !CU_add_test(pSuite, "xqc_test_conn_credit_repeated_reset_is_not_rechecked", xqc_test_conn_credit_repeated_reset_is_not_rechecked)
        || !CU_add_test(pSuite, "xqc_test_conn_window_resize_boundary_is_strictly_more_than_half", xqc_test_conn_window_resize_boundary_is_strictly_more_than_half)
        || !CU_add_test(pSuite, "xqc_test_conn_window_not_resized_by_reads_with_receive_rate", xqc_test_conn_window_not_resized_by_reads_with_receive_rate)
        || !CU_add_test(pSuite, "xqc_test_conn_window_limited_by_frame_cap",
                        xqc_test_conn_window_limited_by_frame_cap)
        || !CU_add_test(pSuite, "xqc_test_flow_ctl_fin_without_credit",
                        xqc_test_flow_ctl_fin_without_credit)
        || !CU_add_test(pSuite, "xqc_test_flow_ctl_fin_blocked",
                        xqc_test_flow_ctl_fin_blocked)
        || !CU_add_test(pSuite, "xqc_test_recv_record", xqc_test_recv_record)
        || !CU_add_test(pSuite, "xqc_test_recv_timestamps_range_flag",
                        xqc_test_recv_timestamps_range_flag)
        || !CU_add_test(pSuite, "xqc_test_ack_timer_late_event_loop",
                        xqc_test_ack_timer_late_event_loop)
        || !CU_add_test(pSuite, "xqc_test_ack_timer_small_max_ack_delay",
                        xqc_test_ack_timer_small_max_ack_delay)
        || !CU_add_test(pSuite, "xqc_test_reno", xqc_test_reno)
        || !CU_add_test(pSuite, "xqc_test_reno_loss_ssthresh",
                        xqc_test_reno_loss_ssthresh)
        || !CU_add_test(pSuite, "xqc_test_reno_loss_ssthresh_large_window",
                        xqc_test_reno_loss_ssthresh_large_window)
        || !CU_add_test(pSuite, "xqc_test_reno_loss_ssthresh_min_clamp",
                        xqc_test_reno_loss_ssthresh_min_clamp)
        || !CU_add_test(pSuite, "xqc_test_reno_init_cwnd",
                        xqc_test_reno_init_cwnd)
        || !CU_add_test(pSuite, "xqc_test_reno_init_cwnd_override",
                        xqc_test_reno_init_cwnd_override)
        || !CU_add_test(pSuite, "xqc_test_reno_recovery_exit",
                        xqc_test_reno_recovery_exit)
        || !CU_add_test(pSuite, "xqc_test_reno_reordered_ack",
                        xqc_test_reno_reordered_ack)
        || !CU_add_test(pSuite, "xqc_test_cubic", xqc_test_cubic)
        || !CU_add_test(pSuite, "xqc_test_cubic_loss_ssthresh",
                        xqc_test_cubic_loss_ssthresh)
        || !CU_add_test(pSuite, "xqc_test_cubic_loss_ssthresh_min_clamp",
                        xqc_test_cubic_loss_ssthresh_min_clamp)
        || !CU_add_test(pSuite, "xqc_test_cubic_init_cwnd", xqc_test_cubic_init_cwnd)
#ifdef XQC_ENABLE_BBR3
        || !CU_add_test(pSuite, "xqc_test_bbr3", xqc_test_bbr3)
        || !CU_add_test(pSuite, "xqc_test_bbr3_options", xqc_test_bbr3_options)
        || !CU_add_test(pSuite, "xqc_test_bbr3_rapid", xqc_test_bbr3_rapid)
        || !CU_add_test(pSuite, "xqc_test_bbr3_delay", xqc_test_bbr3_delay)
        || !CU_add_test(pSuite, "xqc_test_bbr3_loss", xqc_test_bbr3_loss)
        || !CU_add_test(pSuite, "xqc_test_bbr3_mp", xqc_test_bbr3_mp)
        || !CU_add_test(pSuite, "xqc_test_bbr3_trace", xqc_test_bbr3_trace)
        || !CU_add_test(pSuite, "xqc_test_bbr3_events", xqc_test_bbr3_events)
#endif
        || !CU_add_test(pSuite, "xqc_test_bbr_rttvar_compensation", xqc_test_bbr_rttvar_compensation)
        || !CU_add_test(pSuite, "xqc_test_cubic_persistent_congestion_reset",
                        xqc_test_cubic_persistent_congestion_reset)
        || !CU_add_test(pSuite, "xqc_test_cubic_reordered_ack_in_recovery",
                        xqc_test_cubic_reordered_ack_in_recovery)
        || !CU_add_test(pSuite, "xqc_test_bbr_init_cwnd",
                        xqc_test_bbr_init_cwnd)
        || !CU_add_test(pSuite, "xqc_test_bbr_init_cwnd_override",
                        xqc_test_bbr_init_cwnd_override)
        || !CU_add_test(pSuite, "xqc_test_bbr2_probe_wait_fast_convergence",
                        xqc_test_bbr2_probe_wait_fast_convergence)
        || !CU_add_test(pSuite, "xqc_test_bbr2_probe_wait_bounds",
                        xqc_test_bbr2_probe_wait_bounds)
        || !CU_add_test(pSuite, "xqc_test_bbr2_probe_up_log",
                        xqc_test_bbr2_probe_up_log)
        || !CU_add_test(pSuite, "xqc_test_short_header_parse_cid",
                        xqc_test_short_header_packet_parse_cid)
        || !CU_add_test(pSuite, "xqc_test_long_header_parse_cid",
                        xqc_test_long_header_packet_parse_cid)
        || !CU_add_test(pSuite, "xqc_test_client_discards_received_zero_rtt",
                        xqc_test_client_discards_received_zero_rtt)
        || !CU_add_test(pSuite, "xqc_test_server_buffers_received_zero_rtt",
                        xqc_test_server_buffers_received_zero_rtt)
        || !CU_add_test(pSuite, "xqc_test_client_initial_writes_token",
                        xqc_test_client_initial_writes_token)
        || !CU_add_test(pSuite, "xqc_test_server_initial_omits_token",
                        xqc_test_server_initial_omits_token)
        || !CU_add_test(pSuite, "xqc_test_packet_out_remained_size",
                        xqc_test_packet_out_remained_size)
        || !CU_add_test(pSuite, "xqc_test_packet_out_copy_buffer_fields",
                        xqc_test_packet_out_copy_buffer_fields)
        || !CU_add_test(pSuite, "xqc_test_crypto_frame_flood",
                        xqc_test_crypto_frame_flood)
        || !CU_add_test(pSuite, "xqc_test_crypto_frame_bytes_limit",
                        xqc_test_crypto_frame_bytes_limit)
        || !CU_add_test(pSuite, "xqc_test_crypto_frame_recycle",
                        xqc_test_crypto_frame_recycle)
        || !CU_add_test(pSuite, "xqc_test_stream_frame_offset_overflow",
                        xqc_test_stream_frame_offset_overflow)
        || !CU_add_test(pSuite, "xqc_test_crypto_frame_previous_level_boundary",
                        xqc_test_crypto_frame_previous_level_boundary)
        || !CU_add_test(pSuite,
                        "xqc_test_crypto_frame_previous_level_extension",
                        xqc_test_crypto_frame_previous_level_extension)
        || !CU_add_test(pSuite,
                        "xqc_test_crypto_frame_initial_at_0rtt_boundary",
                        xqc_test_crypto_frame_initial_at_0rtt_boundary)
        || !CU_add_test(pSuite, "xqc_test_crypto_frame_initial_0rtt_reordering",
                        xqc_test_crypto_frame_initial_0rtt_reordering)
        || !CU_add_test(pSuite,
                        "xqc_test_crypto_frame_initial_at_0rtt_extension",
                        xqc_test_crypto_frame_initial_at_0rtt_extension)
        || !CU_add_test(pSuite, "xqc_test_crypto_frame_in_0rtt_rejected",
                        xqc_test_crypto_frame_in_0rtt_rejected)
        || !CU_add_test(pSuite, "xqc_test_crypto_frame_in_initial_accepted",
                        xqc_test_crypto_frame_in_initial_accepted)
        || !CU_add_test(pSuite, "xqc_test_crypto_frame_in_handshake_accepted",
                        xqc_test_crypto_frame_in_handshake_accepted)
        || !CU_add_test(pSuite,
                        "xqc_test_crypto_frame_in_short_header_accepted",
                        xqc_test_crypto_frame_in_short_header_accepted)
        || !CU_add_test(
            pSuite, "xqc_test_crypto_frame_dispatched_via_xqc_process_frame",
            xqc_test_crypto_frame_dispatched_via_xqc_process_frame)
        || !CU_add_test(pSuite,
                        "xqc_test_crypto_in_0rtt_emits_connection_close",
                        xqc_test_crypto_in_0rtt_emits_connection_close)
        || !CU_add_test(pSuite, "xqc_test_crypto", xqc_test_crypto)
        || !CU_add_test(pSuite, "xqc_test_hp_sample_boundary",
                        xqc_test_hp_sample_boundary)
        || !CU_add_test(pSuite, "xqc_test_hp_mask_error_log",
                        xqc_test_hp_mask_error_log)
        || !CU_add_test(pSuite, "xqc_test_rfc9001_chacha20_hp_mask",
                        xqc_test_rfc9001_chacha20_hp_mask)
        || !CU_add_test(pSuite, "xqc_test_rfc9001_chacha20_hp_unaligned_sample",
                        xqc_test_rfc9001_chacha20_hp_unaligned_sample)
        || !CU_add_test(pSuite, "xqc_test_crypto_nonce", xqc_test_crypto_nonce)
        || !CU_add_test(pSuite, "xqc_test_crypto_nonce_path_id",
                        xqc_test_crypto_nonce_path_id)
        || !CU_add_test(pSuite, "xqc_test_packet_encrypt_hp_sample_boundary",
                        xqc_test_packet_encrypt_hp_sample_boundary)
        || !CU_add_test(pSuite, "xqc_test_empty_pkt", xqc_test_empty_pkt)
        || !CU_add_test(pSuite, "xqc_test_stateless_reset_parse_boundary", xqc_test_stateless_reset_parse_boundary)
        || !CU_add_test(pSuite, "xqc_test_ack_room_capped_at_mss", xqc_test_ack_room_capped_at_mss)
        || !CU_add_test(pSuite, "xqc_test_ack_refused_by_full_packet_at_cap",
                        xqc_test_ack_refused_by_full_packet_at_cap)
        || !CU_add_test(pSuite, "xqc_test_coalesced_matching_dcid_processed",
                        xqc_test_coalesced_matching_dcid_processed)
        || !CU_add_test(pSuite, "xqc_test_coalesced_mismatching_dcid_ignored",
                        xqc_test_coalesced_mismatching_dcid_ignored)
        || !CU_add_test(pSuite, "xqc_test_coalesced_initial_datagram_minimum",
                        xqc_test_coalesced_initial_datagram_minimum)
        || !CU_add_test(pSuite, "xqc_test_coalesced_initial_datagram_too_small",
                        xqc_test_coalesced_initial_datagram_too_small)
        || !CU_add_test(pSuite, "xqc_test_parse_uint32_high_bytes",
                        xqc_test_parse_uint32_high_bytes)
        || !CU_add_test(pSuite, "xqc_test_transport_params",
                        xqc_test_transport_params)
        || !CU_add_test(pSuite, "xqc_test_retry_scid_decode_role",
                        xqc_test_retry_scid_decode_role)
        || !CU_add_test(pSuite, "xqc_test_max_ack_delay_default_when_absent",
                        xqc_test_max_ack_delay_default_when_absent)
        || !CU_add_test(pSuite, "xqc_test_max_ack_delay_valid_boundary",
                        xqc_test_max_ack_delay_valid_boundary)
        || !CU_add_test(pSuite, "xqc_test_max_ack_delay_invalid_boundary",
                        xqc_test_max_ack_delay_invalid_boundary)
        || !CU_add_test(pSuite, "xqc_test_max_receive_timestamps_per_ack_large",
                        xqc_test_max_receive_timestamps_per_ack_large)
        || !CU_add_test(pSuite,
                        "xqc_test_max_receive_timestamps_per_ack_trailing_byte",
                        xqc_test_max_receive_timestamps_per_ack_trailing_byte)
        || !CU_add_test(pSuite, "xqc_test_max_udp_payload_size_valid_boundary",
                        xqc_test_max_udp_payload_size_valid_boundary)
        || !CU_add_test(pSuite,
                        "xqc_test_max_udp_payload_size_invalid_boundary",
                        xqc_test_max_udp_payload_size_invalid_boundary)
        || !CU_add_test(pSuite, "xqc_test_tp_value_not_longer_than_len",
                        xqc_test_tp_value_not_longer_than_len)
        || !CU_add_test(pSuite, "xqc_test_tp_len_past_end",
                        xqc_test_tp_len_past_end)
        || !CU_add_test(pSuite, "xqc_test_tp_value_matches_len_decodes",
                        xqc_test_tp_value_matches_len_decodes)
        || !CU_add_test(pSuite, "xqc_test_tp_receive_timestamps_exponent",
                        xqc_test_tp_receive_timestamps_exponent)
        || !CU_add_test(pSuite,
                        "xqc_test_tp_receive_timestamps_exponent_truncated",
                        xqc_test_tp_receive_timestamps_exponent_truncated)
#ifdef XQC_ENABLE_FEC
        || !CU_add_test(pSuite, "xqc_test_tp_fec_schemes",
                        xqc_test_tp_fec_schemes)
        || !CU_add_test(pSuite, "xqc_test_tp_fec_schemes_truncated",
                        xqc_test_tp_fec_schemes_truncated)
#endif
        || !CU_add_test(pSuite, "xqc_test_tp_cid_overflow",
                        xqc_test_tp_cid_overflow)
        || !CU_add_test(pSuite, "xqc_test_active_cid_limit_minimum",
                        xqc_test_active_cid_limit_minimum)
        || !CU_add_test(pSuite, "xqc_test_check_transport_params_cids",
                        xqc_test_check_transport_params_cids)
        || !CU_add_test(pSuite, "xqc_test_engine_packet_process",
                        xqc_test_engine_packet_process)
        || !CU_add_test(pSuite, "xqc_test_engine_active_queue_full", xqc_test_engine_active_queue_full)
        || !CU_add_test(pSuite, "xqc_test_engine_main_logic_active_queue_full", xqc_test_engine_main_logic_active_queue_full)
        || !CU_add_test(pSuite, "xqc_test_stream_frame", xqc_test_stream_frame)
        || !CU_add_test(pSuite, "xqc_test_stream_frame_buffered_limit",
                        xqc_test_stream_frame_buffered_limit)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_cap_liveness", xqc_test_stream_frame_cap_liveness)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_fin_only_no_accumulation", xqc_test_stream_frame_fin_only_no_accumulation)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_cap_tolerant_drop", xqc_test_stream_frame_cap_tolerant_drop)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_fc_before_cap", xqc_test_stream_frame_fc_before_cap)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_fin_rejected_then_retransmitted", xqc_test_stream_frame_fin_rejected_then_retransmitted)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_dense_buffer_budget", xqc_test_stream_frame_dense_buffer_budget)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_dense_prefix_liveness", xqc_test_stream_frame_dense_prefix_liveness)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_prefix_respects_hard_cap", xqc_test_stream_frame_prefix_respects_hard_cap)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_cap_liveness_real", xqc_test_stream_frame_cap_liveness_real)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_fin_repair_skips_discarded", xqc_test_stream_frame_fin_repair_skips_discarded)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_cap_setting", xqc_test_stream_frame_cap_setting)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_join_in_order", xqc_test_stream_frame_join_in_order)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_join_boundary", xqc_test_stream_frame_join_boundary)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_join_heals_reorder", xqc_test_stream_frame_join_heals_reorder)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_join_partially_read", xqc_test_stream_frame_join_partially_read)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_join_skips_overlap_and_empty", xqc_test_stream_frame_join_skips_overlap_and_empty)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_join_realloc_failure", xqc_test_stream_frame_join_realloc_failure)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_coalesce_constants", xqc_test_stream_frame_coalesce_constants)
                || !CU_add_test(pSuite, "xqc_test_stream_frame_join_accounting", xqc_test_stream_frame_join_accounting)
        || !CU_add_test(pSuite, "xqc_test_conn_buffered_frame_count",
                        xqc_test_conn_buffered_frame_count)
        || !CU_add_test(pSuite, "xqc_test_conn_buffered_frame_limit",
                        xqc_test_conn_buffered_frame_limit)
        || !CU_add_test(pSuite, "xqc_test_conn_buffered_frame_reset_release",
                        xqc_test_conn_buffered_frame_reset_release)
        || !CU_add_test(pSuite, "xqc_test_conn_buffered_frame_config",
                        xqc_test_conn_buffered_frame_config)
        || !CU_add_test(pSuite, "xqc_test_stream_frame_final_size",
                        xqc_test_stream_frame_final_size)
        || !CU_add_test(pSuite,
                        "xqc_test_stop_sending_drops_queued_stream_packets",
                        xqc_test_stop_sending_drops_queued_stream_packets)
        || !CU_add_test(pSuite, "xqc_test_stop_sending_spares_other_streams",
                        xqc_test_stop_sending_spares_other_streams)
        || !CU_add_test(pSuite, "xqc_test_conn_full_budget_duplicate",
                        xqc_test_conn_full_budget_duplicate)
        || !CU_add_test(pSuite, "xqc_test_conn_full_budget_new_frame",
                        xqc_test_conn_full_budget_new_frame)
        || !CU_add_test(pSuite, "xqc_test_stream_full_budget_duplicate",
                        xqc_test_stream_full_budget_duplicate)
        || !CU_add_test(pSuite, "xqc_test_stream_full_budget_new_frame",
                        xqc_test_stream_full_budget_new_frame)
        || !CU_add_test(pSuite, "xqc_test_process_frame",
                        xqc_test_process_frame)
        /* CWE-770: PATH_CHALLENGE flood response amplification */
        || !CU_add_test(pSuite,
                        "xqc_test_path_response_coalescing_single_datagram",
                        xqc_test_path_response_coalescing_single_datagram)
        || !CU_add_test(pSuite,
                        "xqc_test_path_response_coalescing_spill_boundary",
                        xqc_test_path_response_coalescing_spill_boundary)
        || !CU_add_test(pSuite,
                        "xqc_test_path_response_single_challenge_unchanged",
                        xqc_test_path_response_single_challenge_unchanged)
        || !CU_add_test(pSuite,
                        "xqc_test_path_response_no_coalesce_into_probe_packet",
                        xqc_test_path_response_no_coalesce_into_probe_packet)
        || !CU_add_test(pSuite,
                        "xqc_test_path_response_no_coalesce_across_paths",
                        xqc_test_path_response_no_coalesce_across_paths)
        || !CU_add_test(pSuite, "xqc_test_path_response_scan_limit_bounded",
                        xqc_test_path_response_scan_limit_bounded)
        || !CU_add_test(pSuite, "xqc_test_path_response_budget_exhausted_drops",
                        xqc_test_path_response_budget_exhausted_drops)
        || !CU_add_test(pSuite, "xqc_test_path_response_budget_allows_coalesce",
                        xqc_test_path_response_budget_allows_coalesce)
        || !CU_add_test(pSuite, "xqc_test_path_challenge_stream_tail_normal",
                        xqc_test_path_challenge_stream_tail_normal)
        || !CU_add_test(pSuite,
                        "xqc_test_path_challenge_stream_tail_budget_full",
                        xqc_test_path_challenge_stream_tail_budget_full)
        || !CU_add_test(pSuite,
                        "xqc_test_path_challenge_truncated_tail_budget_full",
                        xqc_test_path_challenge_truncated_tail_budget_full)
        || !CU_add_test(pSuite, "xqc_test_multipath_frames_require_negotiation",
                        xqc_test_multipath_frames_require_negotiation)
        || !CU_add_test(pSuite,
                        "xqc_test_multipath_version_requires_negotiation",
                        xqc_test_multipath_version_requires_negotiation)
        || !CU_add_test(pSuite, "xqc_test_negotiated_multipath_frozen_frame",
                        xqc_test_negotiated_multipath_frozen_frame)
        || !CU_add_test(pSuite, "xqc_test_parse_padding_frame",
                        xqc_test_parse_padding_frame)
#ifdef XQC_PING_ATTACK_PROTECT
        || !CU_add_test(pSuite, "xqc_test_initial_ping_before_crypto_accepted",
                        xqc_test_initial_ping_before_crypto_accepted)
        || !CU_add_test(pSuite, "xqc_test_initial_ping_without_crypto_rejected",
                        xqc_test_initial_ping_without_crypto_rejected)
#endif
        || !CU_add_test(pSuite, "xqc_test_large_ack_frame",
                        xqc_test_large_ack_frame)
        /* RFC 9000 Section 19.3.1 ACK packet-number boundaries */
        || !CU_add_test(pSuite, "xqc_test_ack_range_zero_boundary",
                        xqc_test_ack_range_zero_boundary)
        || !CU_add_test(pSuite, "xqc_test_ack_range_negative_rejected",
                        xqc_test_ack_range_negative_rejected)
        || !CU_add_test(pSuite, "xqc_test_ack_frame_64_bit_ranges",
                        xqc_test_ack_frame_64_bit_ranges)
        || !CU_add_test(pSuite, "xqc_test_ack_delay_saturates",
                        xqc_test_ack_delay_saturates)
        /* issue #632: ACK_ECN frame parsing (RFC 9000 19.3) */
        || !CU_add_test(pSuite, "xqc_test_ack_ecn_normal_parse",
                        xqc_test_ack_ecn_normal_parse)
        || !CU_add_test(pSuite, "xqc_test_ack_plain_regression",
                        xqc_test_ack_plain_regression)
        || !CU_add_test(pSuite, "xqc_test_ack_ecn_truncated",
                        xqc_test_ack_ecn_truncated)
        || !CU_add_test(pSuite, "xqc_test_ack_ecn_followed_by_ping",
                        xqc_test_ack_ecn_followed_by_ping)
        || !CU_add_test(pSuite, "xqc_test_new_conn_id_zero_len_cid",
                        xqc_test_new_conn_id_zero_len_cid)
        || !CU_add_test(pSuite, "xqc_test_gen_new_conn_id_frame_min_cid",
                        xqc_test_gen_new_conn_id_frame_min_cid)
        || !CU_add_test(pSuite, "xqc_test_gen_new_conn_id_frame_zero_cid",
                        xqc_test_gen_new_conn_id_frame_zero_cid)
        || !CU_add_test(pSuite, "xqc_test_new_conn_id_active_limit_accept",
                        xqc_test_new_conn_id_active_limit_accept)
        || !CU_add_test(pSuite, "xqc_test_new_conn_id_active_limit_exceeded",
                        xqc_test_new_conn_id_active_limit_exceeded)
        || !CU_add_test(pSuite, "xqc_test_frame_event_log_fields",
                        xqc_test_frame_event_log_fields)
        || !CU_add_test(pSuite, "xqc_test_conn_close_application_error_type",
                        xqc_test_conn_close_application_error_type)
        || !CU_add_test(pSuite,
                        "xqc_test_conn_close_transport_error_type_overlap",
                        xqc_test_conn_close_transport_error_type_overlap)
        || !CU_add_test(pSuite, "xqc_test_new_token_frame_qlog",
                        xqc_test_new_token_frame_qlog)
        || !CU_add_test(pSuite, "xqc_test_new_token_frame_saved",
                        xqc_test_new_token_frame_saved)
        || !CU_add_test(pSuite, "xqc_test_new_token_frame_without_save_token",
                        xqc_test_new_token_frame_without_save_token)
        || !CU_add_test(pSuite, "xqc_test_conn_close_reason_truncated",
                        xqc_test_conn_close_reason_truncated)
        || !CU_add_test(pSuite, "xqc_test_conn_close_valid_packet_types",
                        xqc_test_conn_close_valid_packet_types)
        || !CU_add_test(pSuite,
                        "xqc_test_conn_close_app_error_in_handshake_rejected",
                        xqc_test_conn_close_app_error_in_handshake_rejected)
        || !CU_add_test(pSuite, "xqc_test_peer_key_update_error_not_0rtt",
                        xqc_test_peer_key_update_error_not_0rtt)
        /* RFC 9000 stream directionality checks */
        || !CU_add_test(pSuite, "xqc_test_reset_stream_on_send_only_stream",
                        xqc_test_reset_stream_on_send_only_stream)
        || !CU_add_test(pSuite,
                        "xqc_test_reset_stream_on_send_only_stream_server",
                        xqc_test_reset_stream_on_send_only_stream_server)
        || !CU_add_test(pSuite,
                        "xqc_test_reset_stream_on_recv_only_stream_accepted",
                        xqc_test_reset_stream_on_recv_only_stream_accepted)
        || !CU_add_test(pSuite,
                        "xqc_test_process_reset_stream_on_bidirectional_stream",
                        xqc_test_process_reset_stream_on_bidirectional_stream)
        || !CU_add_test(pSuite,
                        "xqc_test_process_reset_stream_on_recv_only_stream",
                        xqc_test_process_reset_stream_on_recv_only_stream)
        || !CU_add_test(pSuite, "xqc_test_stream_close_send_only",
                        xqc_test_stream_close_send_only)
        || !CU_add_test(pSuite, "xqc_test_stream_close_recv_only",
                        xqc_test_stream_close_recv_only)
        || !CU_add_test(pSuite, "xqc_test_stream_close_bidirectional",
                        xqc_test_stream_close_bidirectional)
        || !CU_add_test(pSuite, "xqc_test_stream_close_after_data_recvd",
                        xqc_test_stream_close_after_data_recvd)
        || !CU_add_test(pSuite,
                        "xqc_test_stream_close_data_recvd_bidirectional",
                        xqc_test_stream_close_data_recvd_bidirectional)
        || !CU_add_test(pSuite, "xqc_test_reset_stream_final_size_accepted",
                        xqc_test_reset_stream_final_size_accepted)
        || !CU_add_test(pSuite, "xqc_test_reset_stream_final_size_too_small",
                        xqc_test_reset_stream_final_size_too_small)
        || !CU_add_test(pSuite, "xqc_test_stop_sending_on_recv_only_stream",
                        xqc_test_stop_sending_on_recv_only_stream)
        || !CU_add_test(pSuite,
                        "xqc_test_stop_sending_on_recv_only_stream_server",
                        xqc_test_stop_sending_on_recv_only_stream_server)
        || !CU_add_test(pSuite,
                        "xqc_test_stop_sending_on_send_only_stream_accepted",
                        xqc_test_stop_sending_on_send_only_stream_accepted)
        || !CU_add_test(pSuite, "xqc_test_max_stream_data_on_recv_only_stream",
                        xqc_test_max_stream_data_on_recv_only_stream)
        || !CU_add_test(pSuite,
                        "xqc_test_max_stream_data_on_recv_only_stream_server",
                        xqc_test_max_stream_data_on_recv_only_stream_server)
        || !CU_add_test(pSuite, "xqc_test_max_stream_data_on_send_only_stream",
                        xqc_test_max_stream_data_on_send_only_stream)
        || !CU_add_test(pSuite, "xqc_test_stream_frame_on_send_only_stream",
                        xqc_test_stream_frame_on_send_only_stream)
        || !CU_add_test(pSuite,
                        "xqc_test_stream_frame_on_send_only_stream_server",
                        xqc_test_stream_frame_on_send_only_stream_server)
        || !CU_add_test(pSuite,
                        "xqc_test_stream_frame_on_recv_only_stream_accepted",
                        xqc_test_stream_frame_on_recv_only_stream_accepted)
        || !CU_add_test(pSuite,
                        "xqc_test_stream_frame_on_local_uncreated_stream",
                        xqc_test_stream_frame_on_local_uncreated_stream)
        || !CU_add_test(
            pSuite, "xqc_test_stream_frame_on_local_closed_stream_tolerated",
            xqc_test_stream_frame_on_local_closed_stream_tolerated)
        || !CU_add_test(pSuite, "xqc_test_h3_frame", xqc_test_frame)
        || !CU_add_test(pSuite, "xqc_test_h3_single_vint_frame_valid",
                        xqc_test_h3_single_vint_frame_valid)
        || !CU_add_test(pSuite, "xqc_test_h3_single_vint_frame_length_error",
                        xqc_test_h3_single_vint_frame_length_error)
        || !CU_add_test(pSuite, "xqc_test_tls_default_ca_trusted",
                        xqc_test_tls_default_ca_trusted)
        || !CU_add_test(pSuite, "xqc_test_tls_default_ca_unknown",
                        xqc_test_tls_default_ca_unknown)
        || !CU_add_test(pSuite, "xqc_test_tls_default_ca_hostname_mismatch",
                        xqc_test_tls_default_ca_hostname_mismatch)
        || !CU_add_test(pSuite, "xqc_test_tls_default_cert_with_sni",
                        xqc_test_tls_default_cert_with_sni)
        || !CU_add_test(pSuite, "xqc_test_tls_default_cert_without_sni",
                        xqc_test_tls_default_cert_without_sni)
        || !CU_add_test(pSuite, "xqc_test_tls_session_ticket_timeout",
                        xqc_test_tls_session_ticket_timeout)
        || !CU_add_test(pSuite, "xqc_test_tls_ctx_alpn_list",
                        xqc_test_tls_ctx_alpn_list)
        || !CU_add_test(pSuite, "xqc_test_tls_client_session_ticket",
                        xqc_test_tls_client_session_ticket)
        || !CU_add_test(pSuite, "xqc_test_tls_client_hello_legacy_session_id",
                        xqc_test_tls_client_hello_legacy_session_id)
        || !CU_add_test(pSuite, "xqc_test_tls", xqc_test_tls)
        || !CU_add_test(pSuite, "xqc_test_tls_session_ticket_time", xqc_test_tls_session_ticket_time)
        || !CU_add_test(pSuite, "xqc_test_h3_stream", xqc_test_stream)
        || !CU_add_test(pSuite, "xqc_test_h3_conn_create_three_uni_streams", xqc_test_h3_conn_create_three_uni_streams)
        || !CU_add_test(pSuite, "xqc_test_h3_conn_create_fails_without_uni_streams", xqc_test_h3_conn_create_fails_without_uni_streams)
        || !CU_add_test(pSuite, "xqc_test_h3_critical_stream_close", xqc_test_h3_critical_stream_close)
        || !CU_add_test(pSuite, "xqc_test_h3_second_control_stream_rejected", xqc_test_h3_second_control_stream_rejected)
        || !CU_add_test(pSuite, "xqc_test_h3_reserved_uni_stream_accepted",
                        xqc_test_h3_reserved_uni_stream_accepted)
        || !CU_add_test(pSuite, "xqc_test_h3_push_stream_error_codes",
                        xqc_test_h3_push_stream_error_codes)
        || !CU_add_test(pSuite, "xqc_test_h3_max_push_id_valid",
                        xqc_test_h3_max_push_id_valid)
        || !CU_add_test(pSuite, "xqc_test_h3_max_push_id_errors",
                        xqc_test_h3_max_push_id_errors)
        || !CU_add_test(pSuite, "xqc_test_h3_goaway_id_valid",
                        xqc_test_h3_goaway_id_valid)
        || !CU_add_test(pSuite, "xqc_test_h3_goaway_id_increase_rejected",
                        xqc_test_h3_goaway_id_increase_rejected)
        || !CU_add_test(pSuite, "xqc_test_h3_settings_accepted",
                        xqc_test_h3_settings_accepted)
        || !CU_add_test(pSuite, "xqc_test_h3_registered_settings",
                        xqc_test_h3_registered_settings)
        || !CU_add_test(pSuite, "xqc_test_h3_extern_h3_datagram_overrides_builtin",
                        xqc_test_h3_extern_h3_datagram_overrides_builtin)
        || !CU_add_test(pSuite, "xqc_test_h3_registered_settings_errors",
                        xqc_test_h3_registered_settings_errors)
        || !CU_add_test(pSuite, "xqc_test_h3_settings_validation_log",
                        xqc_test_h3_settings_validation_log)
        || !CU_add_test(pSuite, "xqc_test_h3_settings_validation_log_errors",
                        xqc_test_h3_settings_validation_log_errors)
        || !CU_add_test(pSuite, "xqc_test_h3_stream_send_buf_error_log",
                        xqc_test_h3_stream_send_buf_error_log)
        || !CU_add_test(pSuite, "xqc_test_h3_frame_created_log_headers",
                        xqc_test_h3_frame_created_log_headers)
        || !CU_add_test(pSuite, "xqc_test_h3_frame_created_log_no_headers",
                        xqc_test_h3_frame_created_log_no_headers)
        || !CU_add_test(pSuite, "xqc_test_h3_frame_created_log_truncated",
                        xqc_test_h3_frame_created_log_truncated)
        || !CU_add_test(pSuite, "xqc_test_h3_parse_priority_bounds",
                        xqc_test_h3_parse_priority_bounds)
        || !CU_add_test(pSuite, "xqc_test_h3_peer_settings_batch",
                        xqc_test_h3_peer_settings_batch)
        || !CU_add_test(pSuite, "xqc_test_h3_settings_frame_boundaries",
                        xqc_test_h3_settings_frame_boundaries)
        || !CU_add_test(pSuite, "xqc_test_h3_settings_fragmented",
                        xqc_test_h3_settings_fragmented)
        || !CU_add_test(pSuite, "xqc_test_h3_settings_fragmented_errors",
                        xqc_test_h3_settings_fragmented_errors)
        || !CU_add_test(pSuite, "xqc_test_h3_reserved_h2_settings_rejected",
                        xqc_test_h3_reserved_h2_settings_rejected)
        || !CU_add_test(pSuite, "xqc_test_h3_reserved_control_frame_accepted",
                        xqc_test_h3_reserved_control_frame_accepted)
        || !CU_add_test(pSuite, "xqc_test_h3_h2_reserved_frames_rejected",
                        xqc_test_h3_h2_reserved_frames_rejected)
        || !CU_add_test(pSuite, "xqc_test_h3_cancel_push_rejected",
                        xqc_test_h3_cancel_push_rejected)
        /* RFC 9114 §4.2.2 field-section-size 32B overhead (issue 751) */
        || !CU_add_test(pSuite, "xqc_test_h3_uncompressed_fields_size",
                        xqc_test_h3_uncompressed_fields_size)
        || !CU_add_test(pSuite, "xqc_test_h3_headers_total_len_lifecycle",
                        xqc_test_h3_headers_total_len_lifecycle)
        || !CU_add_test(pSuite, "xqc_test_h3_recv_header_field_section_size",
                        xqc_test_h3_recv_header_field_section_size)
        /* issue #744: RFC 9114 §4.1.2 / §8.1 H3_MESSAGE_ERROR + INTERNAL split */
        || !CU_add_test(pSuite, "xqc_test_h3_message_error_code_value",
                        xqc_test_h3_message_error_code_value)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_malformed_headers_uses_message_error",
                        xqc_test_h3_malformed_headers_uses_message_error)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_headers_capacity_uses_internal_error",
                        xqc_test_h3_headers_capacity_uses_internal_error)
        || !CU_add_test(pSuite, "xqc_test_h3_valid_headers_smoke",
                        xqc_test_h3_valid_headers_smoke)
        || !CU_add_test(pSuite, "xqc_test_h3_blocked_stream_reject_after_close",
                        xqc_test_h3_blocked_stream_reject_after_close)
        || !CU_add_test(pSuite, "xqc_test_h3_blocked_stream_limit_leak",
                        xqc_test_h3_blocked_stream_limit_leak)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_qpack_duplicate_uses_excessive_load",
                        xqc_test_h3_qpack_duplicate_uses_excessive_load)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_frame_parse_error_uses_frame_error",
                        xqc_test_h3_frame_parse_error_uses_frame_error)
        || !CU_add_test(pSuite, "xqc_test_h3_settings_frame_size_limit",
                        xqc_test_h3_settings_frame_size_limit)
        || !CU_add_test(pSuite, "xqc_test_h3_control_frame_unexpected",
                        xqc_test_h3_control_frame_unexpected)
        || !CU_add_test(pSuite, "xqc_test_h3_missing_settings",
                        xqc_test_h3_missing_settings)
        || !CU_add_test(pSuite, "xqc_test_h3_request_frame_unexpected",
                        xqc_test_h3_request_frame_unexpected)
        || !CU_add_test(pSuite, "xqc_test_h3_data_after_headers_accepted",
                        xqc_test_h3_data_after_headers_accepted)
        || !CU_add_test(pSuite, "xqc_test_h3_data_before_headers_rejected",
                        xqc_test_h3_data_before_headers_rejected)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_server_reserved_request_frame_accepted",
                        xqc_test_h3_server_reserved_request_frame_accepted)
        || !CU_add_test(pSuite, "xqc_test_h3_server_push_promise_rejected",
                        xqc_test_h3_server_push_promise_rejected)
        /* issue #746: RFC 9114 §4.2 forbidden connection-specific headers */
        || !CU_add_test(pSuite, "xqc_test_h3_message_error_enum",
                        xqc_test_h3_message_error_enum)
        || !CU_add_test(pSuite, "xqc_test_h3_forbidden_headers_rejected",
                        xqc_test_h3_forbidden_headers_rejected)
        || !CU_add_test(pSuite, "xqc_test_h3_allowed_headers_pass",
                        xqc_test_h3_allowed_headers_pass)
        || !CU_add_test(pSuite, "xqc_test_h3_blocked_stream_limit_uses_local",
                        xqc_test_h3_blocked_stream_limit_uses_local)
        /* issue #748: RFC 9114 §4.2 uppercase field name rejection */
        || !CU_add_test(pSuite, "xqc_test_h3_field_name_uppercase_rejection",
                        xqc_test_h3_field_name_uppercase_rejection)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_lowercase_field_name_stream_accepted",
                        xqc_test_h3_lowercase_field_name_stream_accepted)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_uppercase_field_name_stream_rejected",
                        xqc_test_h3_uppercase_field_name_stream_rejected)
        /* RFC 9114 §4.3 pseudo-header field ordering */
        || !CU_add_test(pSuite, "xqc_test_h3_pseudo_header_order_accepted",
                        xqc_test_h3_pseudo_header_order_accepted)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_pseudo_header_after_regular_rejected",
                        xqc_test_h3_pseudo_header_after_regular_rejected)
        || !CU_add_test(pSuite, "xqc_test_h3_empty_data_fin",
                        xqc_test_h3_empty_data_fin)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_ext_bytestream_refused_keeps_stream_id",
                        xqc_test_h3_ext_bytestream_refused_keeps_stream_id)
#ifdef XQC_TEST_ALLOC_WRAP
        || !CU_add_test(pSuite, "xqc_test_h3_request_create_alloc_failures",
                        xqc_test_h3_request_create_alloc_failures)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_request_create_failure_keeps_stream_id",
                        xqc_test_h3_request_create_failure_keeps_stream_id)
        || !CU_add_test(
            pSuite, "xqc_test_h3_ext_bytestream_create_failure_keeps_stream_id",
            xqc_test_h3_ext_bytestream_create_failure_keeps_stream_id)
#endif
        || !CU_add_test(pSuite, "xqc_test_stable", xqc_test_stable)
        || !CU_add_test(pSuite, "xqc_test_dtable_insert_alloc_failure",
                        xqc_test_dtable_insert_alloc_failure)
        || !CU_add_test(pSuite, "xqc_test_dtable", xqc_test_dtable)
        || !CU_add_test(pSuite, "xqc_test_dtable_capacity_raise_lookup",
                        xqc_test_dtable_capacity_raise_lookup)
        || !CU_add_test(pSuite, "xqc_test_dtable_capacity_raise_evicted",
                        xqc_test_dtable_capacity_raise_evicted)
        || !CU_add_test(pSuite, "xqc_test_dtable_evicted_entries",
                        xqc_test_dtable_evicted_entries)
        || !CU_add_test(pSuite, "test_2d_hash_table", test_2d_hash_table)
        || !CU_add_test(pSuite, "test_ring_array", test_ring_array)
        || !CU_add_test(pSuite, "xqc_test_ring_mem", xqc_test_ring_mem)
        || !CU_add_test(pSuite, "xqc_test_ring_mem_resize_empty",
                        xqc_test_ring_mem_resize_empty)
        || !CU_add_test(pSuite, "xqc_test_ring_mem_resize_below_used",
                        xqc_test_ring_mem_resize_below_used)
        || !CU_add_test(pSuite, "xqc_test_huffman", xqc_test_huffman)
        || !CU_add_test(pSuite, "xqc_test_encoder", xqc_test_encoder)
        || !CU_add_test(pSuite, "xqc_test_h3_ins", xqc_test_ins)
        || !CU_add_test(pSuite, "xqc_test_h3_rep", xqc_test_rep)
        || !CU_add_test(pSuite, "xqc_qpack_test", xqc_qpack_test)
        || !CU_add_test(pSuite, "xqc_test_qpack_enc_ins_alloc_failures",
                        xqc_test_qpack_enc_ins_alloc_failures)
        || !CU_add_test(pSuite, "xqc_test_qpack_create_alloc_failures",
                        xqc_test_qpack_create_alloc_failures)
        || !CU_add_test(pSuite, "xqc_test_qpack_dtable_cap_raises",
                        xqc_test_qpack_dtable_cap_raises)
        || !CU_add_test(pSuite, "xqc_test_qpack_dtable_cap_above_max",
                        xqc_test_qpack_dtable_cap_above_max)
        || !CU_add_test(pSuite, "xqc_test_qpack_h3_conn_create_alloc_failures",
                        xqc_test_qpack_h3_conn_create_alloc_failures)
        || !CU_add_test(pSuite, "xqc_test_qpack_decoder_ins_log",
                        xqc_test_qpack_decoder_ins_log)
        || !CU_add_test(pSuite, "xqc_test_qpack_encoder_ins_log",
                        xqc_test_qpack_encoder_ins_log)
        || !CU_add_test(pSuite, "xqc_test_qpack_state_updated_log",
                        xqc_test_qpack_state_updated_log)
        || !CU_add_test(pSuite, "xqc_test_qpack_dtable_duplicate_log",
                        xqc_test_qpack_dtable_duplicate_log)
        || !CU_add_test(pSuite, "xqc_test_prefixed_str", xqc_test_prefixed_str)
        || !CU_add_test(pSuite, "xqc_test_id_hash", xqc_test_id_hash)
        || !CU_add_test(pSuite, "xqc_test_str_hash_release",
                        xqc_test_str_hash_release)
        || !CU_add_test(pSuite, "xqc_test_str_hash_release_after_add_failure",
                        xqc_test_str_hash_release_after_add_failure)
        || !CU_add_test(pSuite, "xqc_test_retry", xqc_test_retry)
        || !CU_add_test(pSuite, "xqc_test_retry_pseudo_packet_size",
                        xqc_test_retry_pseudo_packet_size)
        || !CU_add_test(pSuite, "xqc_test_retry_same_length_dcid",
                        xqc_test_retry_same_length_dcid)
        || !CU_add_test(pSuite, "xqc_test_retry_invalid_token_close",
                        xqc_test_retry_invalid_token_close)
        || !CU_add_test(pSuite,
                        "xqc_test_retry_invalid_token_ignore_original_dcid",
                        xqc_test_retry_invalid_token_ignore_original_dcid)
        || !CU_add_test(pSuite, "xqc_test_retry_valid_tag_token",
                        xqc_test_retry_valid_tag_token)
        || !CU_add_test(pSuite, "xqc_test_retry_invalid_tag_token",
                        xqc_test_retry_invalid_tag_token)
        || !CU_add_test(pSuite, "xqc_test_token_lifetime",
                        xqc_test_token_lifetime)
        || !CU_add_test(pSuite, "xqc_test_token_address_mismatch",
                        xqc_test_token_address_mismatch)
        || !CU_add_test(pSuite, "xqc_test_receive_invalid_dgram",
                        xqc_test_receive_invalid_dgram)
        || !CU_add_test(pSuite,
                        "xqc_test_receive_dgram_at_valid_encryption_level",
                        xqc_test_receive_dgram_at_valid_encryption_level)
        || !CU_add_test(pSuite,
                        "xqc_test_reject_dgram_at_invalid_encryption_level",
                        xqc_test_reject_dgram_at_invalid_encryption_level)
        || !CU_add_test(pSuite, "xqc_test_dgram_mss_zero_notified_once",
                        xqc_test_dgram_mss_zero_notified_once)
        || !CU_add_test(pSuite, "xqc_test_h3_ext_frame", xqc_test_h3_ext_frame)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_ext_bytestream_read_frees_message",
                        xqc_test_h3_ext_bytestream_read_frees_message)
#ifdef XQC_TEST_MOQ
        || !CU_add_test(pSuite, "xqc_test_moq_loc_video_timestamp",
                        xqc_test_moq_loc_video_timestamp)
        || !CU_add_test(pSuite, "xqc_test_moq_loc_audio_timestamp",
                        xqc_test_moq_loc_audio_timestamp)
        || !CU_add_test(pSuite, "xqc_test_moq_msg_params_decoded",
                        xqc_test_moq_msg_params_decoded)
        || !CU_add_test(pSuite, "xqc_test_moq_msg_params_over_limit",
                        xqc_test_moq_msg_params_over_limit)
        || !CU_add_test(pSuite, "xqc_test_moq_msg_strings_split",
                        xqc_test_moq_msg_strings_split)
        || !CU_add_test(pSuite, "xqc_test_moq_msg_empty_string_split",
                        xqc_test_moq_msg_empty_string_split)
#endif
        /* --- from mqvpn-main PR#52: multipath validation-stall fix tests --- */
        || !CU_add_test(pSuite, "test_next_wakeup_includes_validating_path_timer",
                        test_next_wakeup_includes_validating_path_timer)
        || !CU_add_test(pSuite, "test_validation_deadline_abandons_path",
                        test_validation_deadline_abandons_path)
#ifdef XQC_ENABLE_FEC
        || !CU_add_test(pSuite, "xqc_test_galois_calculation",
                        xqc_test_galois_calculation)
        || !CU_add_test(pSuite, "xqc_test_fec_scheme", xqc_test_fec_scheme)
        || !CU_add_test(pSuite, "xqc_test_fec_final_scheme",
                        xqc_test_fec_final_scheme)
        || !CU_add_test(pSuite, "xqc_test_fec_final_scheme_out_of_range",
                        xqc_test_fec_final_scheme_out_of_range)
        || !CU_add_test(pSuite, "xqc_test_fec_cc_decoder_symbol_size",
                        xqc_test_fec_cc_decoder_symbol_size)
        || !CU_add_test(pSuite, "xqc_test_fec_cc_decoder_max_symbol_size",
                        xqc_test_fec_cc_decoder_max_symbol_size)
        || !CU_add_test(pSuite, "xqc_test_fec", xqc_test_fec)
        || !CU_add_test(pSuite, "xqc_test_fec_repair_frame_past_packet",
                        xqc_test_fec_repair_frame_past_packet)
#endif
        || !CU_add_test(pSuite, "xqc_test_ack_with_timestamp",
                        xqc_test_ack_with_timestamp)
        || !CU_add_test(pSuite, "xqc_test_ack_timestamps_params",
                        xqc_test_ack_timestamps_params)
        || !CU_add_test(pSuite, "xqc_test_ack_timestamps_wire",
                        xqc_test_ack_timestamps_wire)
        || !CU_add_test(pSuite, "xqc_test_ack_timestamps_limits",
                        xqc_test_ack_timestamps_limits)
        || !CU_add_test(pSuite, "xqc_test_ack_timestamps_errors",
                        xqc_test_ack_timestamps_errors)
        || !CU_add_test(pSuite, "xqc_test_pto_uses_remote_max_ack_delay",
                        xqc_test_pto_uses_remote_max_ack_delay)
        || !CU_add_test(pSuite, "xqc_test_pto_remote_default_when_unset",
                        xqc_test_pto_remote_default_when_unset)
        || !CU_add_test(pSuite, "xqc_test_pn_ctl_create_alloc_failures",
                        xqc_test_pn_ctl_create_alloc_failures)
        || !CU_add_test(pSuite, "xqc_test_path_validation_timeout_initial_rtt",
                        xqc_test_path_validation_timeout_initial_rtt)
        || !CU_add_test(pSuite,
                        "xqc_test_path_validation_timeout_"
                        "current_pto_dominates",
                        xqc_test_path_validation_timeout_current_pto_dominates)
        || !CU_add_test(pSuite,
                        "xqc_test_path_validation_timeout_"
                        "new_path_pto_dominates",
                        xqc_test_path_validation_timeout_new_path_pto_dominates)
        || !CU_add_test(pSuite, "xqc_test_new_path_anti_amplification",
                        xqc_test_new_path_anti_amplification)
        || !CU_add_test(pSuite,
                        "xqc_test_new_path_anti_amplification_resend",
                        xqc_test_new_path_anti_amplification_resend)
        || !CU_add_test(pSuite, "xqc_test_new_path_mtu_validation",
                        xqc_test_new_path_mtu_validation)
        || !CU_add_test(pSuite,
                        "xqc_test_new_path_mtu_challenge_keeps_payload",
                        xqc_test_new_path_mtu_challenge_keeps_payload)
        || !CU_add_test(pSuite, "xqc_test_new_path_validated_by_both_ends",
                        xqc_test_new_path_validated_by_both_ends)
        || !CU_add_test(pSuite,
                        "xqc_test_new_path_challenge_resent_unexpanded",
                        xqc_test_new_path_challenge_resent_unexpanded)
        || !CU_add_test(pSuite,
                        "xqc_test_new_path_small_challenge_while_validating",
                        xqc_test_new_path_small_challenge_while_validating)
        || !CU_add_test(pSuite,
                        "xqc_test_path_validation_timer_not_extended_by_packet",
                        xqc_test_path_validation_timer_not_extended_by_packet)
        || !CU_add_test(pSuite, "xqc_test_multipath_mark_path_wakes_conn",
                        xqc_test_multipath_mark_path_wakes_conn)
        || !CU_add_test(pSuite,
                        "xqc_test_multipath_mark_path_refused_no_wakeup",
                        xqc_test_multipath_mark_path_refused_no_wakeup)
        || !CU_add_test(pSuite, "xqc_test_multipath_mark_at_round_end_sent",
                        xqc_test_multipath_mark_at_round_end_sent)
        || !CU_add_test(pSuite,
                        "xqc_test_multipath_mark_at_round_end_unchanged",
                        xqc_test_multipath_mark_at_round_end_unchanged)
        || !CU_add_test(pSuite, "xqc_test_multipath_mark_in_destroy_refused",
                        xqc_test_multipath_mark_in_destroy_refused)
#ifdef XQC_ENABLE_EVENT_LOG
        || !CU_add_test(pSuite, "xqc_test_multipath_path_events",
                        xqc_test_multipath_path_events)
#endif
        || !CU_add_test(pSuite, "xqc_test_multipath_challenge_retry",
                        xqc_test_multipath_challenge_retry)
        || !CU_add_test(pSuite,
                        "xqc_test_multipath_close_path_at_round_end_sent",
                        xqc_test_multipath_close_path_at_round_end_sent)
        || !CU_add_test(pSuite,
                        "xqc_test_multipath_close_path_at_round_end_closing",
                        xqc_test_multipath_close_path_at_round_end_closing)
        || !CU_add_test(pSuite, "xqc_test_multipath_ping_at_round_end_sent",
                        xqc_test_multipath_ping_at_round_end_sent)
        || !CU_add_test(pSuite,
                        "xqc_test_multipath_ping_at_round_end_conn_closing",
                        xqc_test_multipath_ping_at_round_end_conn_closing)
        || !CU_add_test(pSuite,
                        "xqc_test_path_challenge_resent_after_unanswered_ack",
                        xqc_test_path_challenge_resent_after_unanswered_ack)
        || !CU_add_test(pSuite,
                        "xqc_test_path_challenge_not_resent_once_answered",
                        xqc_test_path_challenge_not_resent_once_answered)
        || !CU_add_test(pSuite,
                        "xqc_test_path_challenge_not_resent_at_once",
                        xqc_test_path_challenge_not_resent_at_once)
        || !CU_add_test(pSuite,
                        "xqc_test_path_challenge_earlier_response_validates",
                        xqc_test_path_challenge_earlier_response_validates)
        || !CU_add_test(pSuite,
                        "xqc_test_path_challenge_write_error_keeps_payload",
                        xqc_test_path_challenge_write_error_keeps_payload)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_update_rtt_ack_delay_cap",
                        xqc_test_send_ctl_update_rtt_ack_delay_cap)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_update_rtt_subtracts_at_min_rtt",
                        xqc_test_send_ctl_update_rtt_subtracts_at_min_rtt)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_update_rtt_rejects_below_min_rtt",
                        xqc_test_send_ctl_update_rtt_rejects_below_min_rtt)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_granularity_marks_at_boundary",
                        xqc_test_send_ctl_granularity_marks_at_boundary)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_granularity_defers_before_boundary",
                        xqc_test_send_ctl_granularity_defers_before_boundary)
        /* issue #739: persistent-congestion RTT reset (RFC 9002 §5.2) */
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_persistent_congestion_resets_rtt",
                        xqc_test_send_ctl_persistent_congestion_resets_rtt)
        || !CU_add_test(
            pSuite,
            "xqc_test_send_ctl_persistent_congestion_rtt_reseeds_from_new_"
            "sample",
            xqc_test_send_ctl_persistent_congestion_rtt_reseeds_from_new_sample)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_key_phase_acked_by_sent_packet_only",
                        xqc_test_send_ctl_key_phase_acked_by_sent_packet_only)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_single_loss_does_not_reset_rtt",
                        xqc_test_send_ctl_single_loss_does_not_reset_rtt)
        || !CU_add_test(
            pSuite,
            "xqc_test_send_ctl_persistent_congestion_no_rtt_sample_early_"
            "return",
            xqc_test_send_ctl_persistent_congestion_no_rtt_sample_early_return)
        /* RFC 9002 7.6.2: persistent congestion from the lost packets */
        || !CU_add_test(pSuite, "xqc_test_send_ctl_pc_rfc9002_example",
                        xqc_test_send_ctl_pc_rfc9002_example)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_pc_keeps_rtt_sample_of_the_ack",
                        xqc_test_send_ctl_pc_keeps_rtt_sample_of_the_ack)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_pc_without_rtt_sample_keeps_initial_rtt",
                        xqc_test_send_ctl_pc_without_rtt_sample_keeps_initial_rtt)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_pc_acked_in_between",
                        xqc_test_send_ctl_pc_acked_in_between)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_pc_needs_sample_and_confirmation",
                        xqc_test_send_ctl_pc_needs_sample_and_confirmation)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_pc_lost_close_together",
                        xqc_test_send_ctl_pc_lost_close_together)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_pc_loss_timer",
                        xqc_test_send_ctl_pc_loss_timer)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_pc_lost_pmtud_probe",
                        xqc_test_send_ctl_pc_lost_pmtud_probe)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_pc_per_path",
                        xqc_test_send_ctl_pc_per_path)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_pc_pto_copies",
                        xqc_test_send_ctl_pc_pto_copies)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_pc_pto_spurious",
                        xqc_test_send_ctl_pc_pto_spurious)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_lost_interval_log",
                        xqc_test_send_ctl_lost_interval_log)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_pto_log",
                        xqc_test_send_ctl_pto_log)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_obsolete_lost_copy_not_scheduled",
                        xqc_test_send_ctl_obsolete_lost_copy_not_scheduled)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_obsolete_scheduled_copy_dropped",
                        xqc_test_send_ctl_obsolete_scheduled_copy_dropped)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_frozen_path_obsolete_copies_dropped",
                        xqc_test_send_ctl_frozen_path_obsolete_copies_dropped)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_lost_batches_no_stall",
                        xqc_test_send_ctl_lost_batches_no_stall)
        /* RFC 9000 14.4: no congestion reaction to a lost PMTU probe */
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_lost_pmtud_probe_no_cc_reaction",
                        xqc_test_send_ctl_lost_pmtud_probe_no_cc_reaction)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_lost_packet_cc_reaction",
                        xqc_test_send_ctl_lost_packet_cc_reaction)
        || !CU_add_test(pSuite, "xqc_test_pmtud_big_losses_make_path_suspect",
                        xqc_test_pmtud_big_losses_make_path_suspect)
        || !CU_add_test(pSuite, "xqc_test_pmtud_small_losses_do_not_make_path_suspect",
                        xqc_test_pmtud_small_losses_do_not_make_path_suspect)
        || !CU_add_test(pSuite, "xqc_test_pmtud_blackhole_confirmed_by_probes",
                        xqc_test_pmtud_blackhole_confirmed_by_probes)
        || !CU_add_test(pSuite, "xqc_test_pmtud_search_probe_loss_is_not_blackhole",
                        xqc_test_pmtud_search_probe_loss_is_not_blackhole)
        || !CU_add_test(pSuite, "xqc_test_pmtud_blackhole_at_base_goes_to_floor",
                        xqc_test_pmtud_blackhole_at_base_goes_to_floor)
        || !CU_add_test(pSuite, "xqc_test_pmtud_outage_at_base_keeps_base",
                        xqc_test_pmtud_outage_at_base_keeps_base)
        || !CU_add_test(pSuite, "xqc_test_pmtud_split_lost_stream_packet",
                        xqc_test_pmtud_split_lost_stream_packet)
        || !CU_add_test(pSuite, "xqc_test_pmtud_split_lost_rejects_other_packets",
                        xqc_test_pmtud_split_lost_rejects_other_packets)
        || !CU_add_test(pSuite, "xqc_test_pmtud_drop_oversize_datagram",
                        xqc_test_pmtud_drop_oversize_datagram)
        || !CU_add_test(pSuite, "xqc_test_pmtud_drop_oversize_keeps_probes_and_fitting",
                        xqc_test_pmtud_drop_oversize_keeps_probes_and_fitting)
        || !CU_add_test(pSuite, "xqc_test_pmtud_search_stops_within_precision",
                        xqc_test_pmtud_search_stops_within_precision)
        || !CU_add_test(pSuite, "xqc_test_pmtud_search_probes_wide_range",
                        xqc_test_pmtud_search_probes_wide_range)
        || !CU_add_test(pSuite, "xqc_test_pmtud_outage_is_not_blackhole",
                        xqc_test_pmtud_outage_is_not_blackhole)
        || !CU_add_test(pSuite, "xqc_test_pmtud_acked_large_data_clears_suspicion",
                        xqc_test_pmtud_acked_large_data_clears_suspicion)
        || !CU_add_test(pSuite, "xqc_test_pmtud_acked_small_data_keeps_suspicion",
                        xqc_test_pmtud_acked_small_data_keeps_suspicion)
        || !CU_add_test(pSuite, "xqc_test_pmtud_blackhole_probes_one_rtt_apart",
                        xqc_test_pmtud_blackhole_probes_one_rtt_apart)
        || !CU_add_test(pSuite, "xqc_test_pmtud_pto_on_suspect_path_sends_probe",
                        xqc_test_pmtud_pto_on_suspect_path_sends_probe)
        || !CU_add_test(pSuite, "xqc_test_pmtud_lost_search_probe_retries_soon",
                        xqc_test_pmtud_lost_search_probe_retries_soon)
        || !CU_add_test(pSuite, "xqc_test_pmtud_stale_probe_loss_does_not_retry",
                        xqc_test_pmtud_stale_probe_loss_does_not_retry)
        || !CU_add_test(pSuite, "xqc_test_pmtud_dgram_with_copy_lost_once",
                        xqc_test_pmtud_dgram_with_copy_lost_once)
        || !CU_add_test(pSuite, "xqc_test_pmtud_path_challenge_padded_to_1200",
                        xqc_test_pmtud_path_challenge_padded_to_1200)
        || !CU_add_test(pSuite, "xqc_test_pmtud_probe_padded_to_probed_size",
                        xqc_test_pmtud_probe_padded_to_probed_size)
        || !CU_add_test(pSuite, "xqc_test_pmtud_new_path_lowers_connection_size",
                        xqc_test_pmtud_new_path_lowers_connection_size)
        || !CU_add_test(pSuite, "xqc_test_pmtud_new_path_not_smaller_keeps_size",
                        xqc_test_pmtud_new_path_not_smaller_keeps_size)
        || !CU_add_test(pSuite, "xqc_test_pmtud_pto_before_1rtt_sends_no_probe",
                        xqc_test_pmtud_pto_before_1rtt_sends_no_probe)
        || !CU_add_test(pSuite, "xqc_test_pmtud_split_keeps_control_frames",
                        xqc_test_pmtud_split_keeps_control_frames)
        || !CU_add_test(pSuite, "xqc_test_pmtud_split_control_only_packet",
                        xqc_test_pmtud_split_control_only_packet)
        || !CU_add_test(pSuite, "xqc_test_pmtud_mixed_datagram_not_dropped",
                        xqc_test_pmtud_mixed_datagram_not_dropped)
        || !CU_add_test(pSuite, "xqc_test_pmtud_control_frame_not_added_to_datagram",
                        xqc_test_pmtud_control_frame_not_added_to_datagram)
        || !CU_add_test(pSuite, "xqc_test_pmtud_off_control_frame_shares_datagram",
                        xqc_test_pmtud_off_control_frame_shares_datagram)
        || !CU_add_test(pSuite, "xqc_test_pmtud_split_skips_reset_stream",
                        xqc_test_pmtud_split_skips_reset_stream)
        || !CU_add_test(pSuite, "xqc_test_pmtud_unneeded_rest_keeps_packet_count",
                        xqc_test_pmtud_unneeded_rest_keeps_packet_count)
        || !CU_add_test(pSuite, "xqc_test_pmtud_blackhole_frees_unsent_oversize_packet",
                        xqc_test_pmtud_blackhole_frees_unsent_oversize_packet)
        || !CU_add_test(pSuite, "xqc_test_pmtud_blackhole_above_conn_size_clamps_probe",
                        xqc_test_pmtud_blackhole_above_conn_size_clamps_probe)
        || !CU_add_test(pSuite, "xqc_test_pmtud_validating_path_not_in_mss",
                        xqc_test_pmtud_validating_path_not_in_mss)
        || !CU_add_test(pSuite, "xqc_test_pmtud_active_path_in_mss",
                        xqc_test_pmtud_active_path_in_mss)
        || !CU_add_test(pSuite, "xqc_test_pmtud_dgram_on_validating_path_fits_its_size",
                        xqc_test_pmtud_dgram_on_validating_path_fits_its_size)
        || !CU_add_test(pSuite, "xqc_test_pmtud_no_ack_into_packet_above_path_size",
                        xqc_test_pmtud_no_ack_into_packet_above_path_size)
        || !CU_add_test(pSuite, "xqc_test_pmtud_pto_copy_fits_path_size",
                        xqc_test_pmtud_pto_copy_fits_path_size)
        || !CU_add_test(pSuite, "xqc_test_wlb_evicted_paths_probed_with_ping",
                        xqc_test_wlb_evicted_paths_probed_with_ping)
        || !CU_add_test(pSuite, "xqc_test_path_requeue_unacked_on_pto",
                        xqc_test_path_requeue_unacked_on_pto)
        || !CU_add_test(pSuite, "xqc_test_path_requeue_needs_a_working_path",
                        xqc_test_path_requeue_needs_a_working_path)
        || !CU_add_test(pSuite, "xqc_test_minrtt_skips_dead_path",
                        xqc_test_minrtt_skips_dead_path)
        || !CU_add_test(pSuite, "xqc_test_minrtt_keeps_path_without_alternative",
                        xqc_test_minrtt_keeps_path_without_alternative)
        || !CU_add_test(pSuite, "xqc_test_minrtt_probes_dead_path",
                        xqc_test_minrtt_probes_dead_path)
        || !CU_add_test(pSuite, "xqc_test_backup_failover",
                        xqc_test_backup_failover)
        || !CU_add_test(pSuite, "xqc_test_backup_probes_dead_path",
                        xqc_test_backup_probes_dead_path)
        || !CU_add_test(pSuite, "xqc_test_dead_probe_waits_for_fired_ptos",
                        xqc_test_dead_probe_waits_for_fired_ptos)
        || !CU_add_test(pSuite, "xqc_test_dead_probe_waits_for_requeue",
                        xqc_test_dead_probe_waits_for_requeue)
        || !CU_add_test(pSuite, "xqc_test_dead_probe_waits_for_new_data",
                        xqc_test_dead_probe_waits_for_new_data)
        || !CU_add_test(pSuite, "xqc_test_dead_probe_waits_for_moved_packets",
                        xqc_test_dead_probe_waits_for_moved_packets)
        || !CU_add_test(pSuite, "xqc_test_wlb_probe_moves_data_after_all_paths_silent",
                        xqc_test_wlb_probe_moves_data_after_all_paths_silent)
        || !CU_add_test(pSuite, "xqc_test_wlb_probe_waits_for_fired_ptos",
                        xqc_test_wlb_probe_waits_for_fired_ptos)
        || !CU_add_test(pSuite, "xqc_test_dead_probe_moves_pto_probes",
                        xqc_test_dead_probe_moves_pto_probes)
        || !CU_add_test(pSuite, "xqc_test_backup_skips_dead_primary",
                        xqc_test_backup_skips_dead_primary)
        || !CU_add_test(pSuite, "xqc_test_pmtud_smaller_ack_keeps_larger_loss",
                        xqc_test_pmtud_smaller_ack_keeps_larger_loss)
        || !CU_add_test(pSuite, "xqc_test_pmtud_ack_spill_losses_make_path_suspect",
                        xqc_test_pmtud_ack_spill_losses_make_path_suspect)
        || !CU_add_test(pSuite, "xqc_test_pmtud_smaller_spill_ack_keeps_larger_loss",
                        xqc_test_pmtud_smaller_spill_ack_keeps_larger_loss)
        || !CU_add_test(pSuite, "xqc_test_quiet_standby_rule",
                        xqc_test_quiet_standby_rule)
        || !CU_add_test(pSuite, "xqc_test_two_backups_not_quiet_without_primary",
                        xqc_test_two_backups_not_quiet_without_primary)
        || !CU_add_test(pSuite, "xqc_test_quiet_standby_woken_once",
                        xqc_test_quiet_standby_woken_once)
        || !CU_add_test(pSuite, "xqc_test_keepalive_skips_quiet_standby",
                        xqc_test_keepalive_skips_quiet_standby)
        || !CU_add_test(pSuite, "xqc_test_idle_timer_keeps_quiet_standby",
                        xqc_test_idle_timer_keeps_quiet_standby)
        || !CU_add_test(pSuite, "xqc_test_idle_timer_keeps_waking_standby",
                        xqc_test_idle_timer_keeps_waking_standby)
        || !CU_add_test(pSuite, "xqc_test_woken_standby_gets_idle_period",
                        xqc_test_woken_standby_gets_idle_period)
        /* silently failed path: PTO expiries hidden by sends */
        || !CU_add_test(pSuite, "xqc_test_effective_pto_count_silent_path",
                        xqc_test_effective_pto_count_silent_path)
        || !CU_add_test(pSuite, "xqc_test_effective_pto_count_bounds",
                        xqc_test_effective_pto_count_bounds)
        /* recent loss rate: too small a window gives none */
        || !CU_add_test(pSuite, "xqc_test_recent_loss_quiet_path_probe",
                        xqc_test_recent_loss_quiet_path_probe)
        || !CU_add_test(pSuite, "xqc_test_recent_loss_min_sent_boundary",
                        xqc_test_recent_loss_min_sent_boundary)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_indirect_ack_or_drop_releases",
                        xqc_test_send_ctl_indirect_ack_or_drop_releases)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_indirect_ack_or_drop_keeps",
                        xqc_test_send_ctl_indirect_ack_or_drop_keeps)
        || !CU_add_test(pSuite,
                        "xqc_test_send_queue_remove_freed_packet_again",
                        xqc_test_send_queue_remove_freed_packet_again)
        || !CU_add_test(pSuite, "xqc_test_effective_pto_count_pmtud_probes_idle",
                        xqc_test_effective_pto_count_pmtud_probes_idle)
        || !CU_add_test(pSuite, "xqc_test_effective_pto_count_silent_path_after_probes",
                        xqc_test_effective_pto_count_silent_path_after_probes)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_indirect_ack_or_drop_releases",
                        xqc_test_send_ctl_indirect_ack_or_drop_releases)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_indirect_ack_or_drop_keeps",
                        xqc_test_send_ctl_indirect_ack_or_drop_keeps)
        || !CU_add_test(pSuite, "xqc_test_pto_backoff_doubles",
                        xqc_test_pto_backoff_doubles)
        || !CU_add_test(pSuite, "xqc_test_pto_backoff_capped_after_30_ptos",
                        xqc_test_pto_backoff_capped_after_30_ptos)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_small_clock_marks_at_loss_delay",
                        xqc_test_send_ctl_small_clock_marks_at_loss_delay)
        || !CU_add_test(
            pSuite, "xqc_test_send_ctl_small_clock_defers_before_loss_delay",
            xqc_test_send_ctl_small_clock_defers_before_loss_delay)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_rtt_sample",
                        xqc_test_send_ctl_rtt_sample)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_rtt_clock_backwards",
                        xqc_test_send_ctl_rtt_clock_backwards)
        || !CU_add_test(
            pSuite, "xqc_test_send_ctl_persistent_congestion_clock_backwards",
            xqc_test_send_ctl_persistent_congestion_clock_backwards)
        || !CU_add_test(pSuite, "xqc_test_ack_delay", xqc_test_ack_delay)
        || !CU_add_test(pSuite, "xqc_test_ack_delay_clock_backwards",
                        xqc_test_ack_delay_clock_backwards)
        || !CU_add_test(pSuite, "xqc_test_cubic_clock_backwards",
                        xqc_test_cubic_clock_backwards)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_pto_rearm",
                        xqc_test_send_ctl_pto_rearm)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_pto_rearm_past_deadline",
                        xqc_test_send_ctl_pto_rearm_past_deadline)
        /* RFC 9000 §6.2 Version Negotiation abort suite */
        || !CU_add_test(pSuite, "xqc_test_vn_abort_on_unsupported_version",
                        xqc_test_vn_abort_on_unsupported_version)
        || !CU_add_test(pSuite,
                        "xqc_test_vn_downgrade_protection_when_version_matches",
                        xqc_test_vn_downgrade_protection_when_version_matches)
        || !CU_add_test(pSuite, "xqc_test_vn_reject_when_dcid_mismatch",
                        xqc_test_vn_reject_when_dcid_mismatch)
        || !CU_add_test(pSuite, "xqc_test_vn_reject_when_scid_mismatch",
                        xqc_test_vn_reject_when_scid_mismatch)
        || !CU_add_test(pSuite,
                        "xqc_test_vn_reject_when_state_not_initial_sent",
                        xqc_test_vn_reject_when_state_not_initial_sent)
        || !CU_add_test(pSuite,
                        "xqc_test_vn_abort_on_multi_unsupported_versions",
                        xqc_test_vn_abort_on_multi_unsupported_versions)
        || !CU_add_test(pSuite, "xqc_test_vn_send_lists_versions",
                        xqc_test_vn_send_lists_versions)
        || !CU_add_test(pSuite, "xqc_test_vn_send_truncates_versions",
                        xqc_test_vn_send_truncates_versions)
        /* issue #534: xqc_frame_type_bit_t 64-bit overflow fix */
        || !CU_add_test(pSuite, "xqc_test_frame_type_enum_ordinals",
                        xqc_test_frame_type_enum_ordinals)
        || !CU_add_test(pSuite, "xqc_test_frame_bit_high_values_nonzero",
                        xqc_test_frame_bit_high_values_nonzero)
        || !CU_add_test(pSuite, "xqc_test_frame_type_bit_sizeof",
                        xqc_test_frame_type_bit_sizeof)
        || !CU_add_test(pSuite, "xqc_test_frame_bit_or_high_low",
                        xqc_test_frame_bit_or_high_low)
        || !CU_add_test(pSuite, "xqc_test_need_repair_with_high_bit",
                        xqc_test_need_repair_with_high_bit)
        || !CU_add_test(pSuite, "xqc_test_ack_eliciting_with_high_bit",
                        xqc_test_ack_eliciting_with_high_bit)
        || !CU_add_test(pSuite, "xqc_test_can_in_flight_with_high_bit",
                        xqc_test_can_in_flight_with_high_bit)
        || !CU_add_test(pSuite, "xqc_test_frame_type_2_str_high_bit",
                        xqc_test_frame_type_2_str_high_bit)
        || !CU_add_test(pSuite, "xqc_test_packet_frame_types_64bit_storage",
                        xqc_test_packet_frame_types_64bit_storage)
        || !CU_add_test(
            pSuite, "xqc_test_frame_bit_all_constants_correct",
            xqc_test_frame_bit_all_constants_have_correct_bit_position)
        || !CU_add_test(pSuite, "xqc_test_frame_bit_32bit_boundary",
                        xqc_test_frame_bit_32bit_boundary)
        || !CU_add_test(pSuite, "xqc_test_frame_type_bit_roundtrip",
                        xqc_test_frame_type_bit_roundtrip)
        /* RFC 9001 Appendix A test vector verification (#719) */
        || !CU_add_test(pSuite, "xqc_test_rfc9001_initial_secret",
                        xqc_test_rfc9001_initial_secret)
        || !CU_add_test(pSuite, "xqc_test_rfc9001_derive_initial_secrets",
                        xqc_test_rfc9001_derive_initial_secrets)
        || !CU_add_test(pSuite, "xqc_test_rfc9001_client_initial_keys",
                        xqc_test_rfc9001_client_initial_keys)
        || !CU_add_test(pSuite, "xqc_test_rfc9001_server_initial_keys",
                        xqc_test_rfc9001_server_initial_keys)
        || !CU_add_test(pSuite, "xqc_test_rfc9001_aes_hp_mask",
                        xqc_test_rfc9001_aes_hp_mask)
        || !CU_add_test(pSuite, "xqc_test_aes_hp_mask_bounds",
                        xqc_test_aes_hp_mask_bounds)
        || !CU_add_test(pSuite, "xqc_test_crypto_aes_hp_mask_fast_path",
                        xqc_test_crypto_aes_hp_mask_fast_path)
        /* issue #695: initial salt strlen fix */
        || !CU_add_test(pSuite, "xqc_test_initial_salt_length",
                        xqc_test_initial_salt_length)
        || !CU_add_test(pSuite, "xqc_test_initial_salt_v1_value",
                        xqc_test_initial_salt_v1_value)
        || !CU_add_test(pSuite, "xqc_test_initial_salt_null_byte_regression",
                        xqc_test_initial_salt_null_byte_regression)
        /* issue #717: 0-RTT transport parameter validation (RFC 9000 Section 7.4.1) */
        || !CU_add_test(pSuite, "xqc_test_0rtt_params_all_equal",
                        xqc_test_0rtt_params_all_equal)
        || !CU_add_test(pSuite, "xqc_test_0rtt_params_all_increased",
                        xqc_test_0rtt_params_all_increased)
        || !CU_add_test(pSuite, "xqc_test_0rtt_params_each_reduced",
                        xqc_test_0rtt_params_each_reduced)
        || !CU_add_test(pSuite, "xqc_test_early_params_forbidden_fields_reset",
                        xqc_test_early_params_forbidden_fields_reset)
        || !CU_add_test(pSuite,
                        "xqc_test_0rtt_calc_pto_ignores_stale_max_ack_delay",
                        xqc_test_0rtt_calc_pto_ignores_stale_max_ack_delay)
        || !CU_add_test(
            pSuite, "xqc_test_0rtt_persistent_congestion_default_max_ack_delay",
            xqc_test_0rtt_persistent_congestion_default_max_ack_delay)
        || !CU_add_test(pSuite,
                        "xqc_test_pto_space_no_max_ack_delay_before_confirm",
                        xqc_test_pto_space_no_max_ack_delay_before_confirm)
        || !CU_add_test(pSuite,
                        "xqc_test_0rtt_ack_delay_exponent_default_in_parse",
                        xqc_test_0rtt_ack_delay_exponent_default_in_parse)
        || !CU_add_test(pSuite, "xqc_test_0rtt_remote_mad_timeline",
                        xqc_test_0rtt_remote_mad_timeline)
        /* issue #704: AEAD integrity limit per RFC 9001 §6.6 */
        || !CU_add_test(pSuite, "xqc_test_aead_integrity_limit",
                        xqc_test_aead_integrity_limit)
        || !CU_add_test(pSuite, "xqc_test_aead_integrity_limit_unknown_cipher",
                        xqc_test_aead_integrity_limit_unknown_cipher)
        || !CU_add_test(pSuite, "xqc_test_aead_integrity_limit_conn_triggered",
                        xqc_test_aead_integrity_limit_conn_triggered)
        || !CU_add_test(pSuite, "xqc_test_aead_integrity_limit_conn_no_crypto",
                        xqc_test_aead_integrity_limit_conn_no_crypto)
        /* issue #703: AEAD confidentiality limit, RFC 9001 Section 6.6 */
        || !CU_add_test(pSuite, "xqc_test_aead_confidentiality_limit",
                        xqc_test_aead_confidentiality_limit)
        || !CU_add_test(pSuite, "xqc_test_aead_confidentiality_below_limit",
                        xqc_test_aead_confidentiality_below_limit)
        || !CU_add_test(pSuite, "xqc_test_aead_confidentiality_at_limit",
                        xqc_test_aead_confidentiality_at_limit)
        /* ALPN negotiation tests (issue #709) */
        || !CU_add_test(pSuite, "xqc_test_alpn_error_code_value",
                        xqc_test_alpn_error_code_value)
        || !CU_add_test(pSuite, "xqc_test_alpn_server_cb_propagates_error",
                        xqc_test_alpn_server_cb_propagates_error)
        || !CU_add_test(pSuite, "xqc_test_alpn_client_handshake_no_alpn",
                        xqc_test_alpn_client_handshake_no_alpn)
        || !CU_add_test(pSuite, "xqc_test_ack_delay_from_largest_packet",
                        xqc_test_ack_delay_from_largest_packet)
        || !CU_add_test(pSuite, "xqc_test_ack_delay_after_ranges_pruned",
                        xqc_test_ack_delay_after_ranges_pruned)
        || !CU_add_test(pSuite, "xqc_test_masque", xqc_test_masque)
        || !CU_add_test(pSuite, "xqc_test_datagram_send_on_path", xqc_test_datagram_send_on_path)
        || !CU_add_test(pSuite, "xqc_test_datagram_frame_path_pinning", xqc_test_datagram_frame_path_pinning)
        || !CU_add_test(pSuite, "xqc_test_datagram_unsent_delay_cap", xqc_test_datagram_unsent_delay_cap)
        || !CU_add_test(pSuite, "xqc_test_datagram_backlog_cap", xqc_test_datagram_backlog_cap)
        || !CU_add_test(pSuite, "xqc_test_datagram_backlog_cap_ignores_stream",
                        xqc_test_datagram_backlog_cap_ignores_stream)
        || !CU_add_test(pSuite, "xqc_test_datagram_backlog_cap_skips_0rtt_resend",
                        xqc_test_datagram_backlog_cap_skips_0rtt_resend)
        || !CU_add_test(pSuite, "xqc_test_datagram_backlog_cap_renotify_after_send",
                        xqc_test_datagram_backlog_cap_renotify_after_send)
        || !CU_add_test(pSuite, "xqc_test_datagram_backlog_cap_renotify_batched",
                        xqc_test_datagram_backlog_cap_renotify_batched)
        || !CU_add_test(pSuite, "xqc_test_datagram_backlog_cap_renotify_mmsg_disabled",
                        xqc_test_datagram_backlog_cap_renotify_mmsg_disabled)
        || !CU_add_test(pSuite, "xqc_test_mp21_version_enum", xqc_test_mp21_version_enum)
        || !CU_add_test(pSuite, "xqc_test_mp21_frame_type_constants", xqc_test_mp21_frame_type_constants)
        || !CU_add_test(pSuite, "xqc_test_mp21_path_abandon_recv_no_reason", xqc_test_mp21_path_abandon_recv_no_reason)
        || !CU_add_test(pSuite, "xqc_test_mp10_path_abandon_recv_with_reason_still_works", xqc_test_mp10_path_abandon_recv_with_reason_still_works)
        || !CU_add_test(pSuite, "xqc_test_mp21_path_abandon_gen_no_reason", xqc_test_mp21_path_abandon_gen_no_reason)
        || !CU_add_test(pSuite, "xqc_test_mp21_dual_version_dispatch", xqc_test_mp21_dual_version_dispatch)
        || !CU_add_test(pSuite, "xqc_test_mp21_path_ack_ecn_parse_skip", xqc_test_mp21_path_ack_ecn_parse_skip)
        || !CU_add_test(pSuite, "xqc_test_mp21_init_max_path_id_tp_codepoint", xqc_test_mp21_init_max_path_id_tp_codepoint)
        || !CU_add_test(pSuite, "xqc_test_mp21_fixture_smoke", xqc_test_mp21_fixture_smoke)
        || !CU_add_test(pSuite, "xqc_test_mp21_validate_recv_path_id", xqc_test_mp21_validate_recv_path_id)
        || !CU_add_test(pSuite, "xqc_test_mp21_max_path_id_validation", xqc_test_mp21_max_path_id_validation)
        || !CU_add_test(pSuite, "xqc_test_mp21_max_path_id_mirror_bounded", xqc_test_mp21_max_path_id_mirror_bounded)
        || !CU_add_test(pSuite, "xqc_test_mp21_init_max_path_id_upper_bound", xqc_test_mp21_init_max_path_id_upper_bound)
        || !CU_add_test(pSuite, "xqc_test_mp21_aead_nonce_min_length", xqc_test_mp21_aead_nonce_min_length)
        || !CU_add_test(pSuite, "xqc_test_mp21_mp_frame_1rtt_only", xqc_test_mp21_mp_frame_1rtt_only)
        || !CU_add_test(pSuite, "xqc_test_mp21_path_new_conn_id_cid_len_guard", xqc_test_mp21_path_new_conn_id_cid_len_guard)
        || !CU_add_test(pSuite, "xqc_test_mp21_non_zero_cid_constraint", xqc_test_mp21_non_zero_cid_constraint)
        || !CU_add_test(pSuite, "xqc_test_mp21_abandoned_path_silently_ignored", xqc_test_mp21_abandoned_path_silently_ignored)
        || !CU_add_test(pSuite, "xqc_test_mp21_duplicate_path_abandon_short_circuit", xqc_test_mp21_duplicate_path_abandon_short_circuit)
        || !CU_add_test(pSuite, "xqc_test_mp21_path_create_refuses_abandoned", xqc_test_mp21_path_create_refuses_abandoned)
        || !CU_add_test(pSuite, "xqc_test_mp21_aead_nonce_check_tls_wrapper", xqc_test_mp21_aead_nonce_check_tls_wrapper)
        || !CU_add_test(pSuite, "xqc_test_mp21_gen_path_status_dual_version", xqc_test_mp21_gen_path_status_dual_version)
        || !CU_add_test(pSuite, "xqc_test_mp21_parse_path_status_v21_codepoints", xqc_test_mp21_parse_path_status_v21_codepoints)
        || !CU_add_test(pSuite, "xqc_test_mp21_parse_mp_new_retire_conn_id_v21_codepoints", xqc_test_mp21_parse_mp_new_retire_conn_id_v21_codepoints)
        || !CU_add_test(pSuite, "xqc_test_mp21_gen_mp_new_conn_id_dual_version", xqc_test_mp21_gen_mp_new_conn_id_dual_version)
        || !CU_add_test(pSuite, "xqc_test_mp21_gen_mp_retire_conn_id_dual_version", xqc_test_mp21_gen_mp_retire_conn_id_dual_version)
        || !CU_add_test(pSuite, "xqc_test_mp21_gen_max_path_id_dual_version", xqc_test_mp21_gen_max_path_id_dual_version)
        || !CU_add_test(pSuite, "xqc_test_mp21_gen_ack_mp_dual_version", xqc_test_mp21_gen_ack_mp_dual_version)
        || !CU_add_test(pSuite, "xqc_test_mp21_paths_blocked_validation", xqc_test_mp21_paths_blocked_validation)
        || !CU_add_test(pSuite, "xqc_test_mp21_path_cids_blocked_validation", xqc_test_mp21_path_cids_blocked_validation)
        || !CU_add_test(pSuite, "xqc_test_mp21_blocked_frames_pi_frame_types", xqc_test_mp21_blocked_frames_pi_frame_types)
        || !CU_add_test(pSuite, "xqc_test_mp21_solo_frame_in_datagram_no_pv", xqc_test_mp21_solo_frame_in_datagram_no_pv)
        || !CU_add_test(pSuite, "xqc_test_mp21_paths_blocked_sent_on_draft21", xqc_test_mp21_paths_blocked_sent_on_draft21)
        || !CU_add_test(pSuite, "xqc_test_mp21_paths_blocked_not_sent_on_draft10", xqc_test_mp21_paths_blocked_not_sent_on_draft10)
        || !CU_add_test(pSuite, "xqc_test_mp21_paths_blocked_not_sent_below_limit", xqc_test_mp21_paths_blocked_not_sent_below_limit)
        || !CU_add_test(pSuite, "xqc_test_mp21_paths_blocked_wakes_conn", xqc_test_mp21_paths_blocked_wakes_conn)
        || !CU_add_test(pSuite, "xqc_test_mp21_max_path_id_grant_disabled_by_default", xqc_test_mp21_max_path_id_grant_disabled_by_default)
        || !CU_add_test(pSuite, "xqc_test_mp21_max_path_id_grant_trigger_on_paths_blocked", xqc_test_mp21_max_path_id_grant_trigger_on_paths_blocked)
        || !CU_add_test(pSuite, "xqc_test_mp21_max_path_id_grant_skipped_at_max", xqc_test_mp21_max_path_id_grant_skipped_at_max)
        || !CU_add_test(pSuite, "xqc_test_mp21_max_path_id_grant_rate_limited", xqc_test_mp21_max_path_id_grant_rate_limited)
        || !CU_add_test(pSuite, "xqc_test_mp21_path_challenge_small_on_validating_path", xqc_test_mp21_path_challenge_small_on_validating_path)
        || !CU_add_test(pSuite, "xqc_test_mp21_path_challenge_small_on_active_path", xqc_test_mp21_path_challenge_small_on_active_path)
        || !CU_add_test(pSuite, "xqc_test_mp21_loss_replay_should_suppress_stale", xqc_test_mp21_loss_replay_should_suppress_stale)
        || !CU_add_test(pSuite, "xqc_test_mp21_gp10_iteration_visits_all_unused", xqc_test_mp21_gp10_iteration_visits_all_unused)
        || !CU_add_test(pSuite, "xqc_test_mp21_gp10_skips_above_curr_max", xqc_test_mp21_gp10_skips_above_curr_max)
        || !CU_add_test(pSuite, "xqc_test_mp21_gp14_pick_alt_active_path", xqc_test_mp21_gp14_pick_alt_active_path)
        || !CU_add_test(pSuite, "xqc_test_mp21_gp14_pick_alt_active_path_single", xqc_test_mp21_gp14_pick_alt_active_path_single)
        || !CU_add_test(pSuite, "xqc_test_mp21_gen_paths_blocked_frame", xqc_test_mp21_gen_paths_blocked_frame)
        || !CU_add_test(pSuite, "test_path_create_no_heavy_state_on_validation_fail", test_path_create_no_heavy_state_on_validation_fail)
        || !CU_add_test(pSuite, "test_path_create_hard_cap_stress", test_path_create_hard_cap_stress)
        || !CU_add_test(pSuite, "test_conn_stats_dynamic_paths_info", test_conn_stats_dynamic_paths_info)
        || !CU_add_test(pSuite, "test_dos_peer_init_max_path_id_max_valid", test_dos_peer_init_max_path_id_max_valid)
        || !CU_add_test(pSuite, "test_path_perf_class_closing_path", test_path_perf_class_closing_path)
        || !CU_add_test(pSuite, "xqc_test_server_set_conn_settings_propagation", xqc_test_server_set_conn_settings_propagation)
        || !CU_add_test(pSuite, "xqc_test_server_set_conn_settings_zero_defaults", xqc_test_server_set_conn_settings_zero_defaults)
        || !CU_add_test(pSuite, "xqc_test_server_set_conn_settings_clamp", xqc_test_server_set_conn_settings_clamp)
        || !CU_add_test(pSuite, "xqc_test_conn_flush_or_defer", xqc_test_conn_flush_or_defer)
        || !CU_add_test(pSuite, "xqc_test_dos_crypto_frame_flood_recv_path", xqc_test_dos_crypto_frame_flood_recv_path)
        || !CU_add_test(pSuite, "xqc_test_h3_blocked_buf_limit", xqc_test_h3_blocked_buf_limit)
        || !CU_add_test(pSuite, "xqc_test_wlb_asym_p1_pin_to_wide", xqc_test_wlb_asym_p1_pin_to_wide)
        || !CU_add_test(pSuite, "xqc_test_wlb_asym_p1_pin_to_wide_when_wide_blocked", xqc_test_wlb_asym_p1_pin_to_wide_when_wide_blocked)
        || !CU_add_test(pSuite, "xqc_test_wlb_soft_pin_no_repin_on_block", xqc_test_wlb_soft_pin_no_repin_on_block)
        || !CU_add_test(pSuite, "xqc_test_wlb_sym_multiflow_distributes", xqc_test_wlb_sym_multiflow_distributes)
        || !CU_add_test(pSuite, "xqc_test_wlb_recovery_skips_initial_path_addition", xqc_test_wlb_recovery_skips_initial_path_addition)
        || !CU_add_test(pSuite, "xqc_test_wlb_recovery_narrow_return_takes_its_share", xqc_test_wlb_recovery_narrow_return_takes_its_share)
        || !CU_add_test(pSuite, "xqc_test_wlb_recovery_narrow_return_gives_lone_flow_back", xqc_test_wlb_recovery_narrow_return_gives_lone_flow_back)
        || !CU_add_test(pSuite, "xqc_test_wlb_recovery_wide_return_takes_lone_flow", xqc_test_wlb_recovery_wide_return_takes_lone_flow)
        || !CU_add_test(pSuite, "xqc_test_wlb_recovery_equal_paths_split_again", xqc_test_wlb_recovery_equal_paths_split_again)
        || !CU_add_test(pSuite, "xqc_test_wlb_recovery_lossy_return_gets_no_flow", xqc_test_wlb_recovery_lossy_return_gets_no_flow)
        || !CU_add_test(pSuite, "xqc_test_wrr_equal_weights_alternate", xqc_test_wrr_equal_weights_alternate)
        || !CU_add_test(pSuite, "xqc_test_wrr_weighted_ratio_3_1", xqc_test_wrr_weighted_ratio_3_1)
        || !CU_add_test(pSuite, "xqc_test_wrr_blocked_path_still_accrues_and_catches_up", xqc_test_wrr_blocked_path_still_accrues_and_catches_up)
        || !CU_add_test(pSuite, "xqc_test_wrr_control_packets_use_minrtt_and_dont_perturb_weight_state", xqc_test_wrr_control_packets_use_minrtt_and_dont_perturb_weight_state)
        || !CU_add_test(pSuite, "xqc_test_wrr_all_paths_cwnd_blocked_returns_null_and_cc_blocked", xqc_test_wrr_all_paths_cwnd_blocked_returns_null_and_cc_blocked)
        || !CU_add_test(pSuite, "xqc_test_wrr_weight_zero_treated_as_one", xqc_test_wrr_weight_zero_treated_as_one)
        || !CU_add_test(pSuite, "xqc_test_wrr_path_removed_no_crash", xqc_test_wrr_path_removed_no_crash)
        || !CU_add_test(pSuite, "xqc_test_redundant_two_paths_primary_and_replica", xqc_test_redundant_two_paths_primary_and_replica)
        || !CU_add_test(pSuite, "xqc_test_redundant_three_paths_replicate_to_all_others", xqc_test_redundant_three_paths_replicate_to_all_others)
        || !CU_add_test(pSuite, "xqc_test_redundant_cwnd_blocked_path_gets_no_replica", xqc_test_redundant_cwnd_blocked_path_gets_no_replica)
        || !CU_add_test(pSuite, "xqc_test_redundant_frozen_path_excluded", xqc_test_redundant_frozen_path_excluded)
        || !CU_add_test(pSuite, "xqc_test_redundant_reinject_call_returns_single_path_no_replica", xqc_test_redundant_reinject_call_returns_single_path_no_replica)
        || !CU_add_test(pSuite, "xqc_test_redundant_all_paths_cwnd_blocked_returns_null_and_cc_blocked", xqc_test_redundant_all_paths_cwnd_blocked_returns_null_and_cc_blocked)
        || !CU_add_test(pSuite, "xqc_test_redundant_single_path_no_replica_no_crash", xqc_test_redundant_single_path_no_replica_no_crash)
        || !CU_add_test(pSuite, "xqc_test_dscp_untagged_uses_minrtt_ignoring_masks", xqc_test_dscp_untagged_uses_minrtt_ignoring_masks)
        || !CU_add_test(pSuite, "xqc_test_dscp_tagged_routes_to_assigned_path", xqc_test_dscp_tagged_routes_to_assigned_path)
        || !CU_add_test(pSuite, "xqc_test_dscp_tagged_breaks_tie_by_minrtt_among_assigned", xqc_test_dscp_tagged_breaks_tie_by_minrtt_among_assigned)
        || !CU_add_test(pSuite, "xqc_test_dscp_tagged_falls_back_to_minrtt_when_assigned_path_blocked", xqc_test_dscp_tagged_falls_back_to_minrtt_when_assigned_path_blocked)
        || !CU_add_test(pSuite, "xqc_test_dscp_tagged_falls_back_to_minrtt_when_no_path_assigned", xqc_test_dscp_tagged_falls_back_to_minrtt_when_no_path_assigned)
        || !CU_add_test(pSuite, "xqc_test_dscp_all_paths_cwnd_blocked_returns_null_and_cc_blocked", xqc_test_dscp_all_paths_cwnd_blocked_returns_null_and_cc_blocked)
        || !CU_add_test(pSuite, "xqc_test_dscp_unassigned_path_still_used_as_fallback", xqc_test_dscp_unassigned_path_still_used_as_fallback)
        || !CU_add_test(pSuite, "xqc_test_wlb_recovery_return_keeps_repinned_flow", xqc_test_wlb_recovery_return_keeps_repinned_flow)
        || !CU_add_test(pSuite, "xqc_test_wlb_recovery_queued_return_sheds_flow", xqc_test_wlb_recovery_queued_return_sheds_flow)
        || !CU_add_test(pSuite, "xqc_test_wlb_single_path_does_not_pin", xqc_test_wlb_single_path_does_not_pin)
        || !CU_add_test(pSuite, "xqc_test_wlb_new_path_detected_without_expire_throttle", xqc_test_wlb_new_path_detected_without_expire_throttle)
        || !CU_add_test(pSuite, "xqc_test_wlb_reinject_bypasses_pin", xqc_test_wlb_reinject_bypasses_pin)
        || !CU_add_test(pSuite, "xqc_test_wlb_stream_data_prefers_lowest_srtt", xqc_test_wlb_stream_data_prefers_lowest_srtt)
        || !CU_add_test(pSuite, "xqc_test_wlb_stream_data_spills_when_primary_is_full", xqc_test_wlb_stream_data_spills_when_primary_is_full)
        || !CU_add_test(pSuite, "xqc_test_wlb_path_replacement_refreshes_cache", xqc_test_wlb_path_replacement_refreshes_cache)
        || !CU_add_test(pSuite, "xqc_test_wlb_control_packets_use_minrtt", xqc_test_wlb_control_packets_use_minrtt)
        || !CU_add_test(pSuite, "xqc_test_wlb_evicted_path_gets_no_payload", xqc_test_wlb_evicted_path_gets_no_payload)
        || !CU_add_test(pSuite, "xqc_test_wlb_stream_data_never_rides_a_blackholed_path", xqc_test_wlb_stream_data_never_rides_a_blackholed_path)
        || !CU_add_test(pSuite, "xqc_test_wlb_blackholed_path_does_not_stall_rounds", xqc_test_wlb_blackholed_path_does_not_stall_rounds)
        || !CU_add_test(pSuite, "xqc_test_wlb_unpinned_blackhole_refreshes_topology", xqc_test_wlb_unpinned_blackhole_refreshes_topology)
        || !CU_add_test(pSuite, "xqc_test_wlb_unresponsive_path_evicted_before_pto", xqc_test_wlb_unresponsive_path_evicted_before_pto)
        || !CU_add_test(pSuite, "xqc_test_wlb_acked_path_not_evicted", xqc_test_wlb_acked_path_not_evicted)
        || !CU_add_test(pSuite, "xqc_test_wlb_unacked_path_kept_until_third_hidden_pto", xqc_test_wlb_unacked_path_kept_until_third_hidden_pto)
        || !CU_add_test(pSuite, "xqc_test_wlb_all_paths_silent_recover_on_ack", xqc_test_wlb_all_paths_silent_recover_on_ack)
        || !CU_add_test(pSuite, "xqc_test_wlb_routine_path_event_preserves_round", xqc_test_wlb_routine_path_event_preserves_round)
        || !CU_add_test(pSuite, "xqc_test_wlb_measured_goodput_ignores_loss_penalty", xqc_test_wlb_measured_goodput_ignores_loss_penalty)
        || !CU_add_test(pSuite, "xqc_test_wlb_idle_path_goodput_decays", xqc_test_wlb_idle_path_goodput_decays)
        || !CU_add_test(pSuite, "xqc_test_wlb_warmed_zero_goodput_ignores_stale_estimate", xqc_test_wlb_warmed_zero_goodput_ignores_stale_estimate)
        || !CU_add_test(pSuite, "xqc_test_wlb_equal_goodput_is_balanced", xqc_test_wlb_equal_goodput_is_balanced)
        || !CU_add_test(pSuite, "xqc_test_wlb_bloated_path_sheds_weight", xqc_test_wlb_bloated_path_sheds_weight)
        || !CU_add_test(pSuite, "xqc_test_wlb_four_to_one_goodput_after_acked_warmup", xqc_test_wlb_four_to_one_goodput_after_acked_warmup)
        || !CU_add_test(pSuite, "xqc_test_wlb_new_path_gets_warmup_floor", xqc_test_wlb_new_path_gets_warmup_floor)
        || !CU_add_test(pSuite, "xqc_test_wlb_steady_path_gets_exploration_floor", xqc_test_wlb_steady_path_gets_exploration_floor)
        || !CU_add_test(pSuite, "xqc_test_wlb_active_time_ends_warmup", xqc_test_wlb_active_time_ends_warmup)
        || !CU_add_test(pSuite, "xqc_test_wlb_idle_time_does_not_end_warmup", xqc_test_wlb_idle_time_does_not_end_warmup)
        || !CU_add_test(pSuite, "xqc_test_wlb_app_limited_path_is_weighted_by_capacity", xqc_test_wlb_app_limited_path_is_weighted_by_capacity)
        || !CU_add_test(pSuite, "xqc_test_wlb_queued_path_loses_estimate_credit", xqc_test_wlb_queued_path_loses_estimate_credit)
        || !CU_add_test(pSuite, "xqc_test_wlb_floor_learned_only_under_load", xqc_test_wlb_floor_learned_only_under_load)
        || !CU_add_test(pSuite, "xqc_test_wlb_empty_sample_is_not_load", xqc_test_wlb_empty_sample_is_not_load)
        || !CU_add_test(pSuite, "xqc_test_wlb_goodput_sample_ignores_sub_interval_burst", xqc_test_wlb_goodput_sample_ignores_sub_interval_burst)
        || !CU_add_test(pSuite, "xqc_test_wlb_path_stats_snapshot", xqc_test_wlb_path_stats_snapshot)
        || !CU_add_test(pSuite, "xqc_test_wlb_pinned_flow_refreshes_delivery_sample", xqc_test_wlb_pinned_flow_refreshes_delivery_sample)
        || !CU_add_test(pSuite, "xqc_test_wlb_warmup_time_only_credits_selected_path", xqc_test_wlb_warmup_time_only_credits_selected_path)
        || !CU_add_test(pSuite, "xqc_test_wlb_topology_refresh_clears_packet_deficit", xqc_test_wlb_topology_refresh_clears_packet_deficit)
        || !CU_add_test(pSuite, "xqc_test_wlb_topology_refresh_clears_pin_deficit", xqc_test_wlb_topology_refresh_clears_pin_deficit)
        || !CU_add_test(pSuite, "xqc_test_wlb_ewma_uses_exact_seven_eighths_history", xqc_test_wlb_ewma_uses_exact_seven_eighths_history)
        || !CU_add_test(pSuite, "xqc_test_wlb_loss_above_two_percent_downweights_path", xqc_test_wlb_loss_above_two_percent_downweights_path)
        || !CU_add_test(pSuite, "xqc_test_wlb_control_delivery_does_not_advance_learning", xqc_test_wlb_control_delivery_does_not_advance_learning)
        || !CU_add_test(pSuite, "xqc_test_wlb_application_delivery_advances_learning", xqc_test_wlb_application_delivery_advances_learning)
        || !CU_add_test(pSuite, "xqc_test_wlb_rejected_0rtt_does_not_advance_learning", xqc_test_wlb_rejected_0rtt_does_not_advance_learning)
        || !CU_add_test(pSuite, "xqc_test_wlb_duplicate_ack_counts_application_once", xqc_test_wlb_duplicate_ack_counts_application_once)
        || !CU_add_test(pSuite, "xqc_test_standby_wlb_backup_idle_until_primary_lost", xqc_test_standby_wlb_backup_idle_until_primary_lost)
        || !CU_add_test(pSuite, "xqc_test_standby_wlb_pinned_flow_leaves_path_turning_standby", xqc_test_standby_wlb_pinned_flow_leaves_path_turning_standby)
        || !CU_add_test(pSuite, "xqc_test_standby_wlb_blocked_primary_does_not_spill", xqc_test_standby_wlb_blocked_primary_does_not_spill)
        || !CU_add_test(pSuite, "xqc_test_standby_wlb_reinject_may_use_standby", xqc_test_standby_wlb_reinject_may_use_standby)
        || !CU_add_test(pSuite, "xqc_test_standby_perf_class_rule", xqc_test_standby_perf_class_rule)
        || !CU_add_test(pSuite, "xqc_test_standby_other_schedulers", xqc_test_standby_other_schedulers)
        || !CU_add_test(pSuite, "xqc_test_reapply_minrtt_to_wlb", xqc_test_reapply_minrtt_to_wlb)
        || !CU_add_test(pSuite, "xqc_test_reapply_same_vtable_keeps_state", xqc_test_reapply_same_vtable_keeps_state)
        || !CU_add_test(pSuite, "xqc_test_reapply_refuses_two_paths", xqc_test_reapply_refuses_two_paths)
        || !CU_add_test(pSuite, "xqc_test_reapply_rejects_bad_args", xqc_test_reapply_rejects_bad_args)
        || !CU_add_test(pSuite, "xqc_test_reapply_params_zero_keeps_current", xqc_test_reapply_params_zero_keeps_current)
        || !CU_add_test(pSuite, "xqc_test_reapply_params_override", xqc_test_reapply_params_override)
        || !CU_add_test(pSuite, "xqc_test_reapply_refuses_created_path_count", xqc_test_reapply_refuses_created_path_count)
        || !CU_add_test(pSuite, "xqc_test_reapply_refuses_active_path_count", xqc_test_reapply_refuses_active_path_count)
        || !CU_add_test(pSuite, "xqc_test_reapply_refuses_datagram_redundancy", xqc_test_reapply_refuses_datagram_redundancy)
        || !CU_add_test(pSuite, "xqc_test_reapply_same_as_active_global_vtable", xqc_test_reapply_same_as_active_global_vtable)
        || !CU_add_test(pSuite, "xqc_test_reapply_same_vtable_params_land", xqc_test_reapply_same_vtable_params_land)
        || !CU_add_test(pSuite, "xqc_test_wlb_reapply_second_path_after_swap", xqc_test_wlb_reapply_second_path_after_swap)
        || !CU_add_test(pSuite, "xqc_test_wlb_reapply_from_minrtt_schedules", xqc_test_wlb_reapply_from_minrtt_schedules)
        || !CU_add_test(pSuite, "xqc_test_wlb_reapply_to_minrtt_schedules", xqc_test_wlb_reapply_to_minrtt_schedules)
        /* per-path app-limited marking at the end of each engine pass */
        || !CU_add_test(pSuite, "xqc_test_applimit_unfed_path_conn_logic", xqc_test_applimit_unfed_path_conn_logic)
        || !CU_add_test(pSuite, "xqc_test_applimit_unfed_path_main_logic", xqc_test_applimit_unfed_path_main_logic)
        || !CU_add_test(pSuite, "xqc_test_applimit_idle_path_conn_logic", xqc_test_applimit_idle_path_conn_logic)
        || !CU_add_test(pSuite, "xqc_test_applimit_idle_path_main_logic", xqc_test_applimit_idle_path_main_logic)
        || !CU_add_test(pSuite, "xqc_test_applimit_idle_path_batch_send", xqc_test_applimit_idle_path_batch_send)
        || !CU_add_test(pSuite, "xqc_test_applimit_next_packet_flagged", xqc_test_applimit_next_packet_flagged)
        || !CU_add_test(pSuite, "xqc_test_applimit_pacing_held_packet", xqc_test_applimit_pacing_held_packet)
        || !CU_add_test(pSuite, "xqc_test_applimit_pacing_held_packet_wlb", xqc_test_applimit_pacing_held_packet_wlb)
        || !CU_add_test(pSuite, "xqc_test_applimit_cwnd_full", xqc_test_applimit_cwnd_full)
        || !CU_add_test(pSuite, "xqc_test_applimit_sndbuf_full", xqc_test_applimit_sndbuf_full)
        || !CU_add_test(pSuite, "xqc_test_applimit_lingering_ack_only", xqc_test_applimit_lingering_ack_only)
        || !CU_add_test(pSuite, "xqc_test_applimit_marker_value", xqc_test_applimit_marker_value)
        || !CU_add_test(pSuite, "xqc_test_applimit_pacer_untouched", xqc_test_applimit_pacer_untouched)
        || !CU_add_test(pSuite, "xqc_test_applimit_pacer_restart_credit", xqc_test_applimit_pacer_restart_credit)
        || !CU_add_test(pSuite, "xqc_test_applimit_pacer_restart_back_to_back", xqc_test_applimit_pacer_restart_back_to_back)
        || !CU_add_test(pSuite, "xqc_test_applimit_pacer_restart_write_patterns", xqc_test_applimit_pacer_restart_write_patterns)
        || !CU_add_test(pSuite, "xqc_test_h3bb_settings_propagate", xqc_test_h3bb_settings_propagate)
        || !CU_add_test(pSuite, "xqc_test_h3bb_high_water_alias", xqc_test_h3bb_high_water_alias)
        || !CU_add_test(pSuite, "xqc_test_h3bb_limit_zero_reads_all", xqc_test_h3bb_limit_zero_reads_all)
        || !CU_add_test(pSuite, "xqc_test_h3bb_fixture_engine_turn", xqc_test_h3bb_fixture_engine_turn)
        || !CU_add_test(pSuite, "xqc_test_h3bb_pause_at_limit", xqc_test_h3bb_pause_at_limit)
        || !CU_add_test(pSuite, "xqc_test_h3bb_paused_notify_reads_nothing", xqc_test_h3bb_paused_notify_reads_nothing)
        || !CU_add_test(pSuite, "xqc_test_h3bb_tiny_data_coalesced", xqc_test_h3bb_tiny_data_coalesced)
        || !CU_add_test(pSuite, "xqc_test_h3bb_no_pause_after_fin", xqc_test_h3bb_no_pause_after_fin)
        || !CU_add_test(pSuite, "xqc_test_h3bb_no_pause_after_reset", xqc_test_h3bb_no_pause_after_reset)
        || !CU_add_test(pSuite, "xqc_test_h3bb_no_pause_reliable_prefix_read", xqc_test_h3bb_no_pause_reliable_prefix_read)
        || !CU_add_test(pSuite, "xqc_test_h3bb_body_bytes_accounting", xqc_test_h3bb_body_bytes_accounting)
        || !CU_add_test(pSuite, "xqc_test_h3bb_resume_in_body_notify", xqc_test_h3bb_resume_in_body_notify)
        || !CU_add_test(pSuite, "xqc_test_h3bb_resume_in_engine_elsewhere", xqc_test_h3bb_resume_in_engine_elsewhere)
        || !CU_add_test(pSuite, "xqc_test_h3bb_resume_outside_engine", xqc_test_h3bb_resume_outside_engine)
        || !CU_add_test(pSuite, "xqc_test_h3bb_resume_loop_stops_on_conn_close", xqc_test_h3bb_resume_loop_stops_on_conn_close)
        || !CU_add_test(pSuite, "xqc_test_h3bb_resume_during_destroy_not_queued", xqc_test_h3bb_resume_during_destroy_not_queued)
        || !CU_add_test(pSuite, "xqc_test_h3bb_resume_loop_no_empty_notify", xqc_test_h3bb_resume_loop_no_empty_notify)
        || !CU_add_test(pSuite, "xqc_test_h3bb_resume_loop_no_notify_after_close", xqc_test_h3bb_resume_loop_no_notify_after_close)
        || !CU_add_test(pSuite, "xqc_test_h3bb_resume_loop_final_empty_data_fin", xqc_test_h3bb_resume_loop_final_empty_data_fin)
        || !CU_add_test(pSuite, "xqc_test_h3bb_qpack_blocked_pause", xqc_test_h3bb_qpack_blocked_pause)
        || !CU_add_test(pSuite, "xqc_test_h3bb_tiny_data_coalesced_replay", xqc_test_h3bb_tiny_data_coalesced_replay)
        || !CU_add_test(pSuite, "xqc_test_h3bb_qpack_blocked_replay_resumes", xqc_test_h3bb_qpack_blocked_replay_resumes)
        || !CU_add_test(pSuite, "xqc_test_h3bb_qpack_blocked_trailer_bounded", xqc_test_h3bb_qpack_blocked_trailer_bounded)
        || !CU_add_test(pSuite, "xqc_test_h3bb_close_paused_drains", xqc_test_h3bb_close_paused_drains)
        || !CU_add_test(pSuite, "xqc_test_h3bb_close_no_callbacks_after", xqc_test_h3bb_close_no_callbacks_after)
        || !CU_add_test(pSuite, "xqc_test_h3bb_close_in_body_notify_last_stream", xqc_test_h3bb_close_in_body_notify_last_stream)
        || !CU_add_test(pSuite, "xqc_test_h3bb_close_sibling_in_read_walk", xqc_test_h3bb_close_sibling_in_read_walk)
        || !CU_add_test(pSuite, "xqc_test_h3bb_close_before_trailer_notify", xqc_test_h3bb_close_before_trailer_notify)
        || !CU_add_test(pSuite, "xqc_test_h3bb_close_outside_engine_reliable_reset", xqc_test_h3bb_close_outside_engine_reliable_reset)
        || !CU_add_test(pSuite, "xqc_test_h3bb_close_goaway", xqc_test_h3bb_close_goaway)
        || !CU_add_test(pSuite, "xqc_test_h3bb_close_then_conn_close_in_callback", xqc_test_h3bb_close_then_conn_close_in_callback)
        || !CU_add_test(pSuite, "xqc_test_h3bb_teardown_close_sibling", xqc_test_h3bb_teardown_close_sibling)
        || !CU_add_test(pSuite, "xqc_test_h3bb_limit_zero_close_unchanged", xqc_test_h3bb_limit_zero_close_unchanged)
        || !CU_add_test(pSuite, "xqc_test_h3bb_close_in_create_notify", xqc_test_h3bb_close_in_create_notify)
        || !CU_add_test(pSuite, "xqc_test_h3bb_close_qpack_blocked_bounded", xqc_test_h3bb_close_qpack_blocked_bounded)
        || !CU_add_test(pSuite, "xqc_test_h3bb_close_self_in_replay_headers_cb", xqc_test_h3bb_close_self_in_replay_headers_cb)
        || !CU_add_test(pSuite, "xqc_test_h3bb_blocked_walk_sibling_close", xqc_test_h3bb_blocked_walk_sibling_close)
        || !CU_add_test(pSuite, "xqc_test_h3bb_teardown_close_after_decoder_destroyed", xqc_test_h3bb_teardown_close_after_decoder_destroyed)
        || !CU_add_test(pSuite, "xqc_test_h3bb_stream_cancel_emission", xqc_test_h3bb_stream_cancel_emission)
        || !CU_add_test(pSuite, "xqc_test_h3bb_blocked_walk_unblocks_met_replay", xqc_test_h3bb_blocked_walk_unblocks_met_replay)
        || !CU_add_test(pSuite, "xqc_test_h3bb_blocked_walk_keeps_failed_replay", xqc_test_h3bb_blocked_walk_keeps_failed_replay)
        || !CU_add_test(pSuite, "xqc_test_h3bb_teardown_blocked_sibling_close", xqc_test_h3bb_teardown_blocked_sibling_close)
        || !CU_add_test(pSuite, "xqc_test_h3bb_teardown_open_before_conn_close",
                        xqc_test_h3bb_teardown_open_before_conn_close)
        || !CU_add_test(pSuite,
                        "xqc_test_h3bb_teardown_blocked_before_conn_close",
                        xqc_test_h3bb_teardown_blocked_before_conn_close)
        || !CU_add_test(pSuite, "xqc_test_h3bb_failed_replay_closes_request",
                        xqc_test_h3bb_failed_replay_closes_request)
        || !CU_add_test(pSuite, "xqc_test_h3bb_close_cycles_exceed_window", xqc_test_h3bb_close_cycles_exceed_window)
        || !CU_add_test(pSuite, "xqc_test_h3bb_reset_while_paused", xqc_test_h3bb_reset_while_paused)
        || !CU_add_test(pSuite, "xqc_test_h3bb_conn_credit_on_paused_arrival", xqc_test_h3bb_conn_credit_on_paused_arrival)
        || !CU_add_test(pSuite, "xqc_test_h3bb_conn_credit_arrival_unread_fills_window", xqc_test_h3bb_conn_credit_arrival_unread_fills_window)
        || !CU_add_test(pSuite, "xqc_test_h3bb_small_frames_stay_under_frame_cap", xqc_test_h3bb_small_frames_stay_under_frame_cap)
        || !CU_add_test(pSuite, "xqc_test_h3bb_revisit_timer_cannot_fail", xqc_test_h3bb_revisit_timer_cannot_fail)
        || !CU_add_test(pSuite, "xqc_test_h3bb_revisit_timer_registered_at_creation", xqc_test_h3bb_revisit_timer_registered_at_creation)
        || !CU_add_test(pSuite, "xqc_test_h3bb_replay_unblocks_when_ric_met", xqc_test_h3bb_replay_unblocks_when_ric_met)
        || !CU_add_test(pSuite, "xqc_test_h3bb_walk_skips_stream_below_ric", xqc_test_h3bb_walk_skips_stream_below_ric)
        || !CU_add_test(pSuite, "xqc_test_h3bb_replay_keeps_block_when_blocked_again", xqc_test_h3bb_replay_keeps_block_when_blocked_again)
        || !CU_add_test(pSuite, "xqc_test_h3bb_body_node_freed_when_append_fails", xqc_test_h3bb_body_node_freed_when_append_fails)
        || !CU_add_test(pSuite, "xqc_test_h3bb_paused_stays_unread_until_low_water", xqc_test_h3bb_paused_stays_unread_until_low_water)
        /* ADD TESTS HERE */)
    {
        CU_cleanup_registry();
        return (int)CU_get_error();
    }

    CU_basic_set_mode(CU_BRM_VERBOSE);
    if (argc == 2) {
        pTest = CU_get_test_by_name(argv[1], pSuite);
        if (pTest == NULL) {
            fprintf(stderr, "unknown test: %s\n", argv[1]);
            CU_cleanup_registry();
            return 2;
        }

        CU_basic_run_test(pSuite, pTest);

    } else {
        CU_basic_run_tests();
    }

    failed_tests_count = CU_get_number_of_tests_failed();

    CU_cleanup_registry();
    if (CU_get_error() == CUE_SUCCESS) {
        return (int)failed_tests_count;
    } else {
        printf("CUnit Error: %s\n", CU_get_error_msg());
        return (int)CU_get_error();
    }
}
