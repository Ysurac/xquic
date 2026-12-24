/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_STREAM_FRAME_TEST_H_INCLUDED_
#define _XQC_STREAM_FRAME_TEST_H_INCLUDED_

void  xqc_test_stream_frame();
void  xqc_test_stream_frame_buffered_limit();
void  xqc_test_stream_frame_cap_liveness();
void  xqc_test_stream_frame_fin_only_no_accumulation();
void  xqc_test_stream_frame_cap_tolerant_drop();
void  xqc_test_stream_frame_fc_before_cap();
void  xqc_test_stream_frame_fin_rejected_then_retransmitted();
void  xqc_test_stream_frame_cap_liveness_real();
void  xqc_test_stream_frame_dense_buffer_budget();
void  xqc_test_stream_frame_dense_prefix_liveness();
void  xqc_test_stream_frame_prefix_respects_hard_cap();
void  xqc_test_stream_frame_fin_repair_skips_discarded();
void  xqc_test_stream_frame_cap_setting();
void  xqc_test_stream_frame_join_in_order();
void  xqc_test_stream_frame_join_boundary();
void  xqc_test_stream_frame_join_heals_reorder();
void  xqc_test_stream_frame_join_partially_read();
void  xqc_test_stream_frame_join_skips_overlap_and_empty();
void  xqc_test_stream_frame_join_realloc_failure();
void  xqc_test_stream_frame_coalesce_constants();
void  xqc_test_stream_frame_join_accounting();
void  xqc_test_conn_buffered_frame_count();
void  xqc_test_conn_buffered_frame_limit();
void  xqc_test_conn_buffered_frame_reset_release();
void  xqc_test_conn_buffered_frame_config();
void  xqc_test_conn_full_budget_duplicate(void);
void  xqc_test_conn_full_budget_new_frame(void);
void  xqc_test_stream_full_budget_duplicate(void);
void  xqc_test_stream_full_budget_new_frame(void);
void  xqc_test_stream_frame_final_size(void);

void  xqc_test_stop_sending_drops_queued_stream_packets();
void  xqc_test_stop_sending_spares_other_streams();

#endif /* _XQC_STREAM_FRAME_TEST_H_INCLUDED_ */
