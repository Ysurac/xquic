/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include "xqc_stream_frame_test.h"
#include <CUnit/CUnit.h>
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_stream.h"
#include "src/transport/xqc_defs.h"
#include "src/transport/xqc_packet_in.h"
#include <xquic/xqc_errno.h>
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_send_queue.h"
#include "xqc_common_test.h"
#include "src/common/utils/vint/xqc_variable_len_int.h"

void
xqc_test_stream_frame()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    xqc_stream_t *stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT(stream != NULL);

    char payload[100];
    xqc_stream_frame_t *frame[10];
    memset(frame, 0, sizeof(frame));

    for (int i = 0; i < 10; i++) {
        frame[i] = xqc_malloc(sizeof(xqc_stream_frame_t));
        memset(frame[i], 0, sizeof(*frame[i]));
        frame[i]->data_length = 10;
        frame[i]->data_offset = i * 10;
        memset(payload + i * 10, i, 10);
        frame[i]->data = xqc_malloc(10);
        memcpy(frame[i]->data, payload + i * 10, 10);
    }

    ret = xqc_insert_stream_frame(conn, stream, frame[1]);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.merged_offset_end == 0);

    ret = xqc_insert_stream_frame(conn, stream, frame[2]);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.merged_offset_end == 0);

    ret = xqc_insert_stream_frame(conn, stream, frame[0]);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.merged_offset_end == 30);

    ret = xqc_insert_stream_frame(conn, stream, frame[3]);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.merged_offset_end == 40);

    xqc_list_head_t *pos;
    xqc_stream_frame_t *pframe;
    uint64_t offset = 0;
    xqc_list_for_each(pos, &stream->stream_data_in.frames_tailq) {
        pframe = xqc_list_entry(pos, xqc_stream_frame_t, sf_list);
        CU_ASSERT(pframe->data_offset == offset);
        offset += 10;
    }

    char recv_buf[16];
    unsigned recv_buf_size = 16;
    unsigned char fin;
    offset = 0;
    do {
        ret = xqc_stream_recv(stream, recv_buf, recv_buf_size, &fin);
        CU_ASSERT(ret >= 0 || ret == -XQC_EAGAIN);
        if (ret > 0) {
            CU_ASSERT(memcmp(payload + offset, recv_buf, ret) == 0);
        }
        offset += ret;
    } while (ret > 0);

    xqc_stream_frame_t *empty_fin = xqc_calloc(1, sizeof(*empty_fin));
    CU_ASSERT_PTR_NOT_NULL(empty_fin);
    if (empty_fin != NULL) {
        empty_fin->data_offset = 40;
        empty_fin->fin = 1;
        ret = xqc_insert_stream_frame(conn, stream, empty_fin);
        CU_ASSERT_EQUAL(ret, XQC_OK);
        if (ret == XQC_OK) {
            stream->stream_data_in.stream_determined = XQC_TRUE;
            stream->stream_data_in.stream_length = 40;
            stream->stream_state_recv = XQC_RECV_STREAM_ST_DATA_RECVD;
            fin = 0;
            ret = xqc_stream_recv(stream, recv_buf, recv_buf_size, &fin);
            CU_ASSERT_EQUAL(ret, 0);
            CU_ASSERT_EQUAL(fin, 1);
        } else {
            xqc_free(empty_fin);
        }
    }

    for (int i = 4; i < 10; i++) {
        xqc_destroy_stream_frame(frame[i]);
    }

    xqc_engine_destroy(conn->engine);
}


static xqc_stream_frame_t *
test_mk_frame(uint64_t offset, unsigned length)
{
    xqc_stream_frame_t *f = xqc_calloc(1, sizeof(xqc_stream_frame_t));
    f->data_offset = offset;
    f->data_length = length;
    f->data = xqc_malloc(length);
    memset(f->data, 'x', length);
    return f;
}

/**
 * Test buffered_frame_count limit (CWE-770 mitigation for stream fragmentation attack)
 */
void
xqc_test_stream_frame_buffered_limit()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);
    if (conn == NULL) return;

    xqc_stream_t *stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT(stream != NULL);
    if (stream == NULL) { xqc_engine_destroy(conn->engine); return; }

    /* Each attempt uses its own allocation; a frame is freed here only when
     * the insert did NOT take ownership (any non-OK return), so an
     * unexpected accept cannot corrupt the list. */

    /* Simulate count at limit: should reject */
    xqc_stream_frame_t *fa = test_mk_frame(99999, 1);
    stream->stream_data_in.buffered_frame_count = XQC_MAX_STREAM_FRAME_BUFFERED_COUNT;
    ret = xqc_insert_stream_frame(conn, stream, fa);
    CU_ASSERT(ret == -XQC_ELIMIT);
    if (ret != XQC_OK) { xqc_free(fa->data); xqc_free(fa); }

    /* Beyond-hole frames stop at (limit - 1): the last slot is reserved for
     * a prefix-extending frame (liveness carve-out), so limit - 1 rejects too */
    xqc_stream_frame_t *fb = test_mk_frame(99999, 1);
    stream->stream_data_in.buffered_frame_count = XQC_MAX_STREAM_FRAME_BUFFERED_COUNT - 1;
    ret = xqc_insert_stream_frame(conn, stream, fb);
    CU_ASSERT(ret == -XQC_ELIMIT);
    if (ret != XQC_OK) { xqc_free(fb->data); xqc_free(fb); }

    /* Simulate count at limit - 2: should accept (count -> limit - 1) */
    xqc_stream_frame_t *fc = test_mk_frame(99999, 1);
    stream->stream_data_in.buffered_frame_count = XQC_MAX_STREAM_FRAME_BUFFERED_COUNT - 2;
    ret = xqc_insert_stream_frame(conn, stream, fc);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.buffered_frame_count == XQC_MAX_STREAM_FRAME_BUFFERED_COUNT - 1);
    if (ret != XQC_OK) { xqc_free(fc->data); xqc_free(fc); }

    /* Next beyond-hole insert should be rejected (count == limit - 1 now) */
    xqc_stream_frame_t *fd = test_mk_frame(199999, 1);
    ret = xqc_insert_stream_frame(conn, stream, fd);
    CU_ASSERT(ret == -XQC_ELIMIT);
    if (ret != XQC_OK) { xqc_free(fd->data); xqc_free(fd); }

    xqc_engine_destroy(conn->engine);
}


/* Build a minimal 1-frame packet_in and run it through
 * xqc_process_stream_frame. buf must hold exactly one wire-encoded STREAM
 * frame. */
static xqc_int_t
test_process_stream_bytes(xqc_connection_t *conn, const unsigned char *buf,
                          size_t len, xqc_pkt_type_t pkt_type)
{
    xqc_packet_in_t packet_in;
    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.buf = buf;
    packet_in.buf_size = len;
    packet_in.pos = (unsigned char *)buf;
    packet_in.last = (unsigned char *)buf + len;
    packet_in.pi_pkt.pkt_type = pkt_type;
    return xqc_process_stream_frame(conn, &packet_in);
}

static xqc_stream_t *
test_stream_with_fc(xqc_connection_t *conn, uint64_t stream_fc, uint64_t conn_fc)
{
    xqc_stream_t *stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    if (stream == NULL) {
        return NULL;
    }
    stream->stream_flow_ctl.fc_max_stream_data_can_recv = stream_fc;
    conn->conn_flow_ctl.fc_max_data_can_recv = conn_fc;
    return stream;
}

/**
 * At the cap, a frame that extends the contiguous prefix (fills the leftmost
 * hole) must still be admitted into the reserved slot — rejecting it would
 * make the hole unfillable and livelock the stream — while the total node
 * count stays hard-bounded at the cap.
 */
void
xqc_test_stream_frame_cap_liveness()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);
    if (conn == NULL) return;

    xqc_stream_t *stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT(stream != NULL);
    if (stream == NULL) { xqc_engine_destroy(conn->engine); return; }

    /* one real beyond-hole frame at [20,30) so the list is non-empty.
     * Ownership rule throughout: free a frame here only when the insert
     * did NOT take it (non-OK return), so an unexpected accept under old
     * semantics degrades to an assert failure, not list corruption. */
    xqc_stream_frame_t *seed = test_mk_frame(20, 10);
    ret = xqc_insert_stream_frame(conn, stream, seed);
    CU_ASSERT(ret == XQC_OK);
    if (ret != XQC_OK) { xqc_free(seed->data); xqc_free(seed); }

    /* simulate a buffer full of beyond-hole frames */
    stream->stream_data_in.buffered_frame_count = XQC_MAX_STREAM_FRAME_BUFFERED_COUNT - 1;

    /* beyond-hole frame: rejected (reserved slot must not be consumed) */
    xqc_stream_frame_t *bh = test_mk_frame(100, 10);
    ret = xqc_insert_stream_frame(conn, stream, bh);
    CU_ASSERT(ret == -XQC_ELIMIT);
    if (ret != XQC_OK) { xqc_free(bh->data); xqc_free(bh); }

    /* prefix-extending frame [0,10): admitted into the reserved slot */
    xqc_stream_frame_t *pf = test_mk_frame(0, 10);
    ret = xqc_insert_stream_frame(conn, stream, pf);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.merged_offset_end == 10);
    CU_ASSERT(stream->stream_data_in.buffered_frame_count
              == XQC_MAX_STREAM_FRAME_BUFFERED_COUNT);
    if (ret != XQC_OK) { xqc_free(pf->data); xqc_free(pf); }

    /* at the hard bound even a prefix-extender is rejected (wait for drain) */
    xqc_stream_frame_t *pf2 = test_mk_frame(10, 5);
    ret = xqc_insert_stream_frame(conn, stream, pf2);
    CU_ASSERT(ret == -XQC_ELIMIT);
    if (ret != XQC_OK) { xqc_free(pf2->data); xqc_free(pf2); }

    /* after the app drains one node, prefix admission resumes */
    stream->stream_data_in.buffered_frame_count = XQC_MAX_STREAM_FRAME_BUFFERED_COUNT - 1;
    xqc_stream_frame_t *pf3 = test_mk_frame(10, 5);
    ret = xqc_insert_stream_frame(conn, stream, pf3);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.merged_offset_end == 15);
    if (ret != XQC_OK) { xqc_free(pf3->data); xqc_free(pf3); }

    xqc_engine_destroy(conn->engine);
}

/**
 * Retransmitted FIN-only frames for an already-determined stream must not
 * accumulate zero-length frame nodes (they consume no flow-control credit,
 * so unbounded accumulation would be a resource-exhaustion vector).
 */
void
xqc_test_stream_frame_fin_only_no_accumulation()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);
    if (conn == NULL) return;

    xqc_stream_t *stream = test_stream_with_fc(conn, 1 << 20, 1 << 20);
    CU_ASSERT(stream != NULL);
    if (stream == NULL) { xqc_engine_destroy(conn->engine); return; }
    CU_ASSERT(stream->stream_id < 64); /* 1-byte varint below */

    /* STREAM frame, LEN|FIN, no OFF: offset 0, length 0, fin */
    unsigned char fin_only[3] = { 0x0b, (unsigned char)stream->stream_id, 0x00 };

    for (int i = 0; i < 5; i++) {
        ret = test_process_stream_bytes(conn, fin_only, sizeof(fin_only),
                                        XQC_PTYPE_SHORT_HEADER);
        CU_ASSERT(ret == XQC_OK);
    }

    CU_ASSERT(stream->stream_data_in.stream_determined == XQC_TRUE);
    CU_ASSERT(stream->stream_data_in.buffered_frame_count <= 1);

    xqc_engine_destroy(conn->engine);
}

/**
 * A beyond-hole STREAM frame rejected by the reassembly cap must surface as
 * a tolerant whole-packet drop (-XQC_EIGNORE_PKT, packet never acked) for
 * short-header packets — not as a connection error. Long-header (0-RTT)
 * packets keep the generic error path because the tolerant handling would
 * skip coalesced follow-up packets (RFC 9000 §12.2).
 */
void
xqc_test_stream_frame_cap_tolerant_drop()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);
    if (conn == NULL) return;

    xqc_stream_t *stream = test_stream_with_fc(conn, 1 << 20, 1 << 20);
    CU_ASSERT(stream != NULL);
    if (stream == NULL) { xqc_engine_destroy(conn->engine); return; }
    CU_ASSERT(stream->stream_id < 64);

    stream->stream_data_in.buffered_frame_count = XQC_MAX_STREAM_FRAME_BUFFERED_COUNT;

    /* STREAM frame, OFF|LEN: offset 200 (beyond hole), length 10 */
    unsigned char beyond[15] = { 0x0e, (unsigned char)stream->stream_id,
                                 0x40, 0xc8, 0x0a,
                                 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x' };

    ret = test_process_stream_bytes(conn, beyond, sizeof(beyond),
                                    XQC_PTYPE_SHORT_HEADER);
    CU_ASSERT(ret == -XQC_EIGNORE_PKT);
    CU_ASSERT(conn->conn_err == 0);

    ret = test_process_stream_bytes(conn, beyond, sizeof(beyond),
                                    XQC_PTYPE_0RTT);
    CU_ASSERT(ret == -XQC_ELIMIT);
    CU_ASSERT(conn->conn_err == 0);

    xqc_engine_destroy(conn->engine);
}

/**
 * Mandatory flow-control validation must run before the resource-pressure
 * rejection: a frame past the advertised limit is a FLOW_CONTROL_ERROR
 * connection error even while the reassembly buffer is at the cap, and must
 * not be masked by the tolerant packet drop.
 */
void
xqc_test_stream_frame_fc_before_cap()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);
    if (conn == NULL) return;

    xqc_stream_t *stream = test_stream_with_fc(conn, 100, 1 << 20);
    CU_ASSERT(stream != NULL);
    if (stream == NULL) { xqc_engine_destroy(conn->engine); return; }
    CU_ASSERT(stream->stream_id < 64);

    stream->stream_data_in.buffered_frame_count = XQC_MAX_STREAM_FRAME_BUFFERED_COUNT;

    /* STREAM frame, OFF|LEN: offset 96, length 10 -> final 106 > limit 100 */
    unsigned char violating[15] = { 0x0e, (unsigned char)stream->stream_id,
                                    0x40, 0x60, 0x0a,
                                    'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x', 'x' };

    ret = test_process_stream_bytes(conn, violating, sizeof(violating),
                                    XQC_PTYPE_SHORT_HEADER);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_FLOW_CONTROL_ERROR);

    /* connection-level flow control must be enforced the same way: reset the
     * sticky conn error, open the stream limit, shrink the conn limit */
    conn->conn_err = 0;
    stream->stream_flow_ctl.fc_max_stream_data_can_recv = 1 << 20;
    conn->conn_flow_ctl.fc_max_data_can_recv = 100;

    ret = test_process_stream_bytes(conn, violating, sizeof(violating),
                                    XQC_PTYPE_SHORT_HEADER);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_FLOW_CONTROL_ERROR);

    xqc_engine_destroy(conn->engine);
}

/**
 * A FIN whose frame node is rejected by the reassembly cap still records the
 * final size (stream_determined/SIZE_KNOWN) before admission. The rejected
 * packet is unacked, so the peer retransmits the FIN; that retransmission is
 * swallowed by the already-recvd duplicate path — which must then perform
 * the missed SIZE_KNOWN -> DATA_RECVD completion and wake the reader, or the
 * stream stalls forever with the connection alive.
 */
void
xqc_test_stream_frame_fin_rejected_then_retransmitted()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);
    if (conn == NULL) return;

    xqc_stream_t *stream = test_stream_with_fc(conn, 1 << 20, 1 << 20);
    CU_ASSERT(stream != NULL);
    if (stream == NULL) { xqc_engine_destroy(conn->engine); return; }
    CU_ASSERT(stream->stream_id < 64);

    /* deliver [0,10) so merged_offset_end == 10 (STREAM, LEN only) */
    unsigned char data10[13] = { 0x0a, (unsigned char)stream->stream_id, 0x0a,
                                 'd', 'd', 'd', 'd', 'd', 'd', 'd', 'd', 'd', 'd' };
    ret = test_process_stream_bytes(conn, data10, sizeof(data10),
                                    XQC_PTYPE_SHORT_HEADER);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.merged_offset_end == 10);

    /* FIN-only frame [10,10) arriving while the buffer is at the cap:
     * node rejected (zero-length never extends the prefix), but the final
     * size was already recorded (STREAM, OFF|LEN|FIN) */
    stream->stream_data_in.buffered_frame_count = XQC_MAX_STREAM_FRAME_BUFFERED_COUNT;
    unsigned char fin_at_10[4] = { 0x0f, (unsigned char)stream->stream_id, 0x0a, 0x00 };
    ret = test_process_stream_bytes(conn, fin_at_10, sizeof(fin_at_10),
                                    XQC_PTYPE_SHORT_HEADER);
    CU_ASSERT(ret == -XQC_EIGNORE_PKT);
    CU_ASSERT(stream->stream_data_in.stream_determined == XQC_TRUE);
    CU_ASSERT(stream->stream_state_recv == XQC_RECV_STREAM_ST_SIZE_KNOWN);

    /* cap pressure gone; the peer retransmits the FIN (unacked packet).
     * The duplicate path must repair the completion state. */
    stream->stream_data_in.buffered_frame_count = 1;
    ret = test_process_stream_bytes(conn, fin_at_10, sizeof(fin_at_10),
                                    XQC_PTYPE_SHORT_HEADER);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_state_recv == XQC_RECV_STREAM_ST_DATA_RECVD);

    /* and the reader actually observes fin */
    char buf[64];
    unsigned char fin = 0;
    ret = xqc_stream_recv(stream, buf, sizeof(buf), &fin);
    CU_ASSERT(ret == 10);
    CU_ASSERT(fin == 1);

    xqc_engine_destroy(conn->engine);
}

/**
 * Reserved-slot liveness with real frame nodes end to end: fill the buffer
 * with beyond-hole frames up to (cap - 1), verify rejection, admit the
 * hole-filling frame through the reserved slot, drain via xqc_stream_recv,
 * and verify admission resumes after the drain.
 */
void
xqc_test_stream_frame_cap_liveness_real()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);
    if (conn == NULL) return;

    xqc_stream_t *stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT(stream != NULL);
    if (stream == NULL) { xqc_engine_destroy(conn->engine); return; }

    /* hole at [0,10); beyond-hole frames from offset 10, each overlapping
     * the previous by one byte so that none is adjacent (and joined) */
    uint64_t i;
    for (i = 0; i + 1 < XQC_MAX_STREAM_FRAME_BUFFERED_COUNT; i++) {
        xqc_stream_frame_t *f = test_mk_frame(10 + i * 9, 10);
        ret = xqc_insert_stream_frame(conn, stream, f);
        if (ret != XQC_OK) {
            xqc_free(f->data);
            xqc_free(f);
            break;
        }
    }
    CU_ASSERT(stream->stream_data_in.buffered_frame_count
              == XQC_MAX_STREAM_FRAME_BUFFERED_COUNT - 1);

    /* beyond-hole insert now rejected */
    xqc_stream_frame_t *bh = test_mk_frame(10 + i * 9, 10);
    ret = xqc_insert_stream_frame(conn, stream, bh);
    CU_ASSERT(ret == -XQC_ELIMIT);
    if (ret != XQC_OK) { xqc_free(bh->data); xqc_free(bh); }

    /* hole filler admitted through the reserved slot; merge cascades */
    xqc_stream_frame_t *pf = test_mk_frame(0, 11);
    ret = xqc_insert_stream_frame(conn, stream, pf);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.buffered_frame_count
              == XQC_MAX_STREAM_FRAME_BUFFERED_COUNT);
    CU_ASSERT(stream->stream_data_in.merged_offset_end
              == 9 * (uint64_t)XQC_MAX_STREAM_FRAME_BUFFERED_COUNT + 2);
    if (ret != XQC_OK) { xqc_free(pf->data); xqc_free(pf); }

    /* application drain frees the nodes */
    char buf[4096];
    unsigned char fin = 0;
    do {
        ret = xqc_stream_recv(stream, buf, sizeof(buf), &fin);
    } while (ret > 0);
    CU_ASSERT(stream->stream_data_in.buffered_frame_count == 0);

    /* admission resumes */
    xqc_stream_frame_t *nf =
        test_mk_frame(9 * (uint64_t)XQC_MAX_STREAM_FRAME_BUFFERED_COUNT + 12, 10);
    ret = xqc_insert_stream_frame(conn, stream, nf);
    CU_ASSERT(ret == XQC_OK);
    if (ret != XQC_OK) { xqc_free(nf->data); xqc_free(nf); }

    xqc_engine_destroy(conn->engine);
}

/**
 * The duplicate-path completion repair must never reactivate a DISCARDED
 * stream: stream_create_notify failed, so no user context exists and
 * stream_read_notify must not fire. A retransmitted FIN on a discarded
 * stream stays inert.
 */
void
xqc_test_stream_frame_fin_repair_skips_discarded()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);
    if (conn == NULL) return;

    xqc_stream_t *stream = test_stream_with_fc(conn, 1 << 20, 1 << 20);
    CU_ASSERT(stream != NULL);
    if (stream == NULL) { xqc_engine_destroy(conn->engine); return; }
    CU_ASSERT(stream->stream_id < 64);

    stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;

    /* first FIN-only [0,0): records SIZE_KNOWN, then hits the discard path */
    unsigned char fin_only[3] = { 0x0b, (unsigned char)stream->stream_id, 0x00 };
    ret = test_process_stream_bytes(conn, fin_only, sizeof(fin_only),
                                    XQC_PTYPE_SHORT_HEADER);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.stream_determined == XQC_TRUE);
    CU_ASSERT(stream->stream_state_recv == XQC_RECV_STREAM_ST_SIZE_KNOWN);
    stream->stream_flag &= ~XQC_STREAM_FLAG_READY_TO_READ;

    /* retransmitted FIN: swallowed as duplicate, must NOT repair a
     * discarded stream nor queue it for reading */
    ret = test_process_stream_bytes(conn, fin_only, sizeof(fin_only),
                                    XQC_PTYPE_SHORT_HEADER);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_state_recv == XQC_RECV_STREAM_ST_SIZE_KNOWN);
    CU_ASSERT(!(stream->stream_flag & XQC_STREAM_FLAG_READY_TO_READ));

    xqc_engine_destroy(conn->engine);
}

/**
 * conn_settings.max_stream_frame_buffered_cnt overrides the built-in cap
 * (0 keeps the default); reserved-slot arithmetic follows the override.
 */
void
xqc_test_stream_frame_cap_setting()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);
    if (conn == NULL) return;

    xqc_stream_t *stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT(stream != NULL);
    if (stream == NULL) { xqc_engine_destroy(conn->engine); return; }

    conn->conn_settings.max_stream_frame_buffered_cnt = 16;

    /* beyond-hole stops at cap-1 = 15 */
    xqc_stream_frame_t *fa = test_mk_frame(1000, 1);
    stream->stream_data_in.buffered_frame_count = 15;
    ret = xqc_insert_stream_frame(conn, stream, fa);
    CU_ASSERT(ret == -XQC_ELIMIT);
    if (ret != XQC_OK) { xqc_free(fa->data); xqc_free(fa); }

    xqc_stream_frame_t *fb = test_mk_frame(1000, 1);
    stream->stream_data_in.buffered_frame_count = 14;
    ret = xqc_insert_stream_frame(conn, stream, fb);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.buffered_frame_count == 15);
    if (ret != XQC_OK) { xqc_free(fb->data); xqc_free(fb); }

    /* prefix-extender may use the reserved slot up to the override cap */
    xqc_stream_frame_t *pf = test_mk_frame(0, 10);
    ret = xqc_insert_stream_frame(conn, stream, pf);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.buffered_frame_count == 16);
    if (ret != XQC_OK) { xqc_free(pf->data); xqc_free(pf); }

    xqc_stream_frame_t *pf2 = test_mk_frame(10, 5);
    ret = xqc_insert_stream_frame(conn, stream, pf2);
    CU_ASSERT(ret == -XQC_ELIMIT);
    if (ret != XQC_OK) { xqc_free(pf2->data); xqc_free(pf2); }

    xqc_engine_destroy(conn->engine);
}

/**
 * A full-size receive window can legitimately contain more than 8192 packet-sized
 * STREAM frames while the application is backpressured or a multipath gap is being
 * repaired.  The sparse-fragment guard must keep rejecting tiny-frame amplification,
 * but it must not close a healthy connection whose buffered nodes carry substantial
 * payload.
 */
void
xqc_test_stream_frame_dense_buffer_budget()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);

    stream->stream_data_in.buffered_frame_count = XQC_MAX_STREAM_FRAME_BUFFERED_COUNT;
    stream->stream_data_in.buffered_data_bytes =
        XQC_MAX_STREAM_FRAME_BUFFERED_COUNT * 1024;

    xqc_stream_frame_t *frame = xqc_calloc(1, sizeof(*frame));
    CU_ASSERT_PTR_NOT_NULL_FATAL(frame);
    frame->data_length = 1024;
    frame->data_offset = stream->stream_data_in.buffered_data_bytes + 4096;
    const uint64_t frame_end = frame->data_offset + frame->data_length;
    frame->data = xqc_malloc(frame->data_length);
    CU_ASSERT_PTR_NOT_NULL_FATAL(frame->data);

    CU_ASSERT_EQUAL(xqc_insert_stream_frame(conn, stream, frame), XQC_OK);
    CU_ASSERT_EQUAL(stream->stream_data_in.buffered_data_bytes,
                    (XQC_MAX_STREAM_FRAME_BUFFERED_COUNT + 1) * 1024);

    xqc_stream_frame_t *hard_frame = xqc_calloc(1, sizeof(*hard_frame));
    CU_ASSERT_PTR_NOT_NULL_FATAL(hard_frame);
    hard_frame->data_length = 1024;
    hard_frame->data_offset = frame_end + 4096;
    hard_frame->data = xqc_malloc(hard_frame->data_length);
    CU_ASSERT_PTR_NOT_NULL_FATAL(hard_frame->data);

    stream->stream_data_in.buffered_frame_count =
        XQC_MAX_STREAM_FRAME_BUFFERED_COUNT_HARD;
    stream->stream_data_in.buffered_data_bytes =
        XQC_MAX_STREAM_FRAME_BUFFERED_COUNT_HARD * 1024;
    CU_ASSERT_EQUAL(xqc_insert_stream_frame(conn, stream, hard_frame), -XQC_ELIMIT);
    xqc_destroy_stream_frame(hard_frame);

    xqc_engine_destroy(conn->engine);
}

/**
 * The reserved prefix slot has to survive the sparse-density tier as well as
 * the node-count tier. A stream at the sparse threshold with exactly the
 * minimum density would otherwise reject the one small frame that fills the
 * leftmost hole, because charging the density budget at the real post-insert
 * count makes that node drop the average below the minimum. Nothing about
 * the stream changes on rejection, so the retransmission is refused forever
 * and the stream livelocks.
 *
 * The exemption is reusable but not farmable, and this pins why: admission
 * under the density tier requires B + L >= C*m, so after insertion
 * B' >= (C'-1)*m always holds. The average may sit one reserved node below
 * the minimum and no lower, however many prefix frames arrive, and the
 * application never has to drain for that bound to hold (reclamation happens
 * in xqc_stream_recv, not here).
 */
void
xqc_test_stream_frame_dense_prefix_liveness()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);

    const uint64_t m = XQC_MIN_STREAM_BUFFERED_BYTES_PER_FRAME;
    const uint64_t c0 = XQC_MAX_STREAM_FRAME_BUFFERED_COUNT;

    stream->stream_data_in.merged_offset_end = 0;
    stream->stream_data_in.buffered_frame_count = c0;
    stream->stream_data_in.buffered_data_bytes = c0 * m;

    /* Beyond-hole first, so the state it sees is the pristine one and no
     * accepted node is left in the list behind a reset counter. */
    xqc_stream_frame_t *beyond = xqc_calloc(1, sizeof(*beyond));
    CU_ASSERT_PTR_NOT_NULL_FATAL(beyond);
    beyond->data_offset = 1ULL << 20;
    beyond->data_length = 1;
    beyond->data = xqc_malloc(beyond->data_length);
    CU_ASSERT_PTR_NOT_NULL_FATAL(beyond->data);
    CU_ASSERT_EQUAL(xqc_insert_stream_frame(conn, stream, beyond), -XQC_ELIMIT);
    CU_ASSERT_EQUAL(stream->stream_data_in.buffered_frame_count, c0);
    CU_ASSERT_EQUAL(stream->stream_data_in.buffered_data_bytes, c0 * m);
    xqc_destroy_stream_frame(beyond);

    /* The prefix-extender takes the reserved node. */
    xqc_stream_frame_t *prefix = xqc_calloc(1, sizeof(*prefix));
    CU_ASSERT_PTR_NOT_NULL_FATAL(prefix);
    prefix->data_offset = 0;
    prefix->data_length = 1;
    prefix->data = xqc_malloc(prefix->data_length);
    CU_ASSERT_PTR_NOT_NULL_FATAL(prefix->data);
    CU_ASSERT_EQUAL(xqc_insert_stream_frame(conn, stream, prefix), XQC_OK);
    CU_ASSERT_EQUAL(stream->stream_data_in.buffered_frame_count, c0 + 1);
    CU_ASSERT_EQUAL(stream->stream_data_in.buffered_data_bytes, c0 * m + 1);
    CU_ASSERT_EQUAL(stream->stream_data_in.merged_offset_end, 1);

    /* Reusing it immediately, with no drain, buys nothing: the credit is
     * spent and a second one-byte prefix cannot pay for its own node. */
    xqc_stream_frame_t *again = xqc_calloc(1, sizeof(*again));
    CU_ASSERT_PTR_NOT_NULL_FATAL(again);
    again->data_offset = 1;
    again->data_length = 1;
    again->data = xqc_malloc(again->data_length);
    CU_ASSERT_PTR_NOT_NULL_FATAL(again->data);
    CU_ASSERT_EQUAL(xqc_insert_stream_frame(conn, stream, again), -XQC_ELIMIT);
    CU_ASSERT_EQUAL(stream->stream_data_in.buffered_frame_count, c0 + 1);
    CU_ASSERT_EQUAL(stream->stream_data_in.buffered_data_bytes, c0 * m + 1);
    xqc_destroy_stream_frame(again);

    /* One that does pay for its node is admitted, and the invariant holds. */
    xqc_stream_frame_t *paid = xqc_calloc(1, sizeof(*paid));
    CU_ASSERT_PTR_NOT_NULL_FATAL(paid);
    paid->data_offset = 0; /* overlaps the prefix node, so it is not joined */
    paid->data_length = (unsigned)(m - 1);
    paid->data = xqc_malloc(paid->data_length);
    CU_ASSERT_PTR_NOT_NULL_FATAL(paid->data);
    CU_ASSERT_EQUAL(xqc_insert_stream_frame(conn, stream, paid), XQC_OK);
    CU_ASSERT_EQUAL(stream->stream_data_in.buffered_frame_count, c0 + 2);
    CU_ASSERT_EQUAL(stream->stream_data_in.buffered_data_bytes, (c0 + 1) * m);
    CU_ASSERT_TRUE(stream->stream_data_in.buffered_data_bytes
                   >= (stream->stream_data_in.buffered_frame_count - 1) * m);

    xqc_engine_destroy(conn->engine);
}

/**
 * The reserved node is exempt from density, never from the hard ceiling: a
 * prefix-extender may reach exactly the hard cap and no frame may pass it.
 */
void
xqc_test_stream_frame_prefix_respects_hard_cap()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);

    const uint64_t m = XQC_MIN_STREAM_BUFFERED_BYTES_PER_FRAME;
    const uint64_t hard = XQC_MAX_STREAM_FRAME_BUFFERED_COUNT_HARD;

    stream->stream_data_in.merged_offset_end = 0;
    stream->stream_data_in.buffered_frame_count = hard - 1;
    stream->stream_data_in.buffered_data_bytes = (hard - 1) * m;

    xqc_stream_frame_t *last = xqc_calloc(1, sizeof(*last));
    CU_ASSERT_PTR_NOT_NULL_FATAL(last);
    last->data_offset = 0;
    last->data_length = (unsigned)m;
    last->data = xqc_malloc(last->data_length);
    CU_ASSERT_PTR_NOT_NULL_FATAL(last->data);
    CU_ASSERT_EQUAL(xqc_insert_stream_frame(conn, stream, last), XQC_OK);
    CU_ASSERT_EQUAL(stream->stream_data_in.buffered_frame_count, hard);

    xqc_stream_frame_t *over = xqc_calloc(1, sizeof(*over));
    CU_ASSERT_PTR_NOT_NULL_FATAL(over);
    over->data_offset = m;
    over->data_length = (unsigned)m;
    over->data = xqc_malloc(over->data_length);
    CU_ASSERT_PTR_NOT_NULL_FATAL(over->data);
    CU_ASSERT_EQUAL(xqc_insert_stream_frame(conn, stream, over), -XQC_ELIMIT);
    CU_ASSERT_EQUAL(stream->stream_data_in.buffered_frame_count, hard);
    xqc_destroy_stream_frame(over);

    xqc_engine_destroy(conn->engine);
}


/* Count packets carrying a STREAM frame for stream_id. */
static int
test_ss_count_stream_packets(xqc_connection_t *conn, xqc_stream_id_t sid)
{
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_list_head_t  *queues[4];
    xqc_list_head_t  *pos, *next;
    xqc_packet_out_t *po;
    int               n = 0;
    int               q, i;

    queues[0] = &sq->sndq_send_packets;
    queues[1] = &sq->sndq_unacked_packets[XQC_PNS_APP_DATA];
    queues[2] = &sq->sndq_lost_packets;
    queues[3] = &sq->sndq_pto_probe_packets;

    for (q = 0; q < 4; q++) {
        xqc_list_for_each_safe(pos, next, queues[q]) {
            po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
            if (!(po->po_frame_types & XQC_FRAME_BIT_STREAM)) {
                continue;
            }
            for (i = 0; i < XQC_MAX_STREAM_FRAME_IN_PO; i++) {
                if (po->po_stream_frames[i].ps_is_used == 0) {
                    break;
                }
                if (po->po_stream_frames[i].ps_stream_id == sid
                    && !po->po_stream_frames[i].ps_is_reset)
                {
                    n++;
                    break;
                }
            }
        }
    }

    return n;
}

/* Count packets carrying a RESET_STREAM frame for stream_id. */
static int
test_ss_count_reset_packets(xqc_connection_t *conn, xqc_stream_id_t sid)
{
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_list_head_t  *queues[4];
    xqc_list_head_t  *pos, *next;
    xqc_packet_out_t *po;
    int               n = 0;
    int               q, i;

    queues[0] = &sq->sndq_send_packets;
    queues[1] = &sq->sndq_unacked_packets[XQC_PNS_APP_DATA];
    queues[2] = &sq->sndq_lost_packets;
    queues[3] = &sq->sndq_pto_probe_packets;

    for (q = 0; q < 4; q++) {
        xqc_list_for_each_safe(pos, next, queues[q]) {
            po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
            if (!(po->po_frame_types & XQC_FRAME_BIT_RESET_STREAM)) {
                continue;
            }
            for (i = 0; i < XQC_MAX_STREAM_FRAME_IN_PO; i++) {
                if (po->po_stream_frames[i].ps_is_used == 0) {
                    break;
                }
                if (po->po_stream_frames[i].ps_stream_id == sid
                    && po->po_stream_frames[i].ps_is_reset)
                {
                    n++;
                    break;
                }
            }
        }
    }

    return n;
}

/* Build one STOP_SENDING frame: type 0x05, stream id, error code. */
static size_t
test_ss_put_stop_sending(unsigned char *out, uint64_t stream_id, uint64_t err)
{
    out[0] = 0x05;
    out[1] = (unsigned char) stream_id;
    out[2] = (unsigned char) err;
    return 3;
}

void
xqc_test_stop_sending_drops_queued_stream_packets()
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_stream_t     *stream;
    xqc_packet_in_t   pi;
    unsigned char     frame[8];
    unsigned char     payload[1024];
    size_t            written = 0;
    int               queued_before, i, ret;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    /* the frame below encodes the stream id as a one-byte varint */
    CU_ASSERT_FATAL(stream->stream_id < 64);

    /* enough credit that flow control is not what stops the writes */
    stream->stream_flow_ctl.fc_max_stream_data_can_send = 1024 * 1024;
    conn->conn_flow_ctl.fc_max_data_can_send = 8 * 1024 * 1024;
    /* without this the RESET_STREAM goes to sndq_buff_1rtt_packets */
    conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT;

    memset(payload, 'z', sizeof(payload));
    for (i = 0; i < 8; i++) {
        written = 0;
        ret = xqc_write_stream_frame_to_packet(conn, stream,
                                               XQC_PTYPE_SHORT_HEADER, 0,
                                               payload, sizeof(payload),
                                               &written);
        if (ret < 0) {
            break;
        }
    }

    queued_before = test_ss_count_stream_packets(conn, stream->stream_id);
    CU_ASSERT_FATAL(queued_before > 0);
    CU_ASSERT_EQUAL(test_ss_count_reset_packets(conn, stream->stream_id), 0);
    CU_ASSERT(stream->stream_state_send < XQC_SEND_STREAM_ST_RESET_SENT);

    /* the peer asks us to stop */
    memset(&pi, 0, sizeof(pi));
    pi.pos = frame;
    pi.last = frame + test_ss_put_stop_sending(frame, stream->stream_id, 0x02);

    CU_ASSERT_EQUAL(xqc_process_stop_sending_frame(conn, &pi), XQC_OK);

    /* RESET_STREAM is written */
    CU_ASSERT(test_ss_count_reset_packets(conn, stream->stream_id) > 0);

    /* and the queued STREAM packets for that stream are gone */
    CU_ASSERT_EQUAL(test_ss_count_stream_packets(conn, stream->stream_id), 0);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_stop_sending_spares_other_streams()
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_stream_t     *victim, *bystander;
    xqc_packet_in_t   pi;
    unsigned char     frame[8];
    unsigned char     payload[1024];
    size_t            written = 0;
    int               bystander_before, i, ret;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    victim = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    bystander = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(victim);
    CU_ASSERT_PTR_NOT_NULL_FATAL(bystander);
    CU_ASSERT_FATAL(victim->stream_id < 64);

    victim->stream_flow_ctl.fc_max_stream_data_can_send = 1024 * 1024;
    bystander->stream_flow_ctl.fc_max_stream_data_can_send = 1024 * 1024;
    conn->conn_flow_ctl.fc_max_data_can_send = 8 * 1024 * 1024;
    conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT;

    memset(payload, 'z', sizeof(payload));
    for (i = 0; i < 6; i++) {
        written = 0;
        ret = xqc_write_stream_frame_to_packet(conn, victim,
                                               XQC_PTYPE_SHORT_HEADER, 0,
                                               payload, sizeof(payload),
                                               &written);
        if (ret < 0) {
            break;
        }
        written = 0;
        ret = xqc_write_stream_frame_to_packet(conn, bystander,
                                               XQC_PTYPE_SHORT_HEADER, 0,
                                               payload, sizeof(payload),
                                               &written);
        if (ret < 0) {
            break;
        }
    }

    bystander_before = test_ss_count_stream_packets(conn,
                                                    bystander->stream_id);
    CU_ASSERT_FATAL(bystander_before > 0);
    CU_ASSERT_FATAL(test_ss_count_stream_packets(conn, victim->stream_id) > 0);

    memset(&pi, 0, sizeof(pi));
    pi.pos = frame;
    pi.last = frame + test_ss_put_stop_sending(frame, victim->stream_id, 0x02);
    CU_ASSERT_EQUAL(xqc_process_stop_sending_frame(conn, &pi), XQC_OK);

    CU_ASSERT_EQUAL(test_ss_count_stream_packets(conn, victim->stream_id), 0);
    /* the bystander keeps every one of its packets */
    CU_ASSERT_EQUAL(test_ss_count_stream_packets(conn, bystander->stream_id),
                    bystander_before);

    xqc_engine_destroy(conn->engine);
}


#ifdef XQC_TEST_ALLOC_WRAP
#include "xqc_alloc_fail_test.h"
#endif

#define TEST_PAT(off) ((unsigned char) ((off) * 7 + 3))

/* a frame whose bytes depend only on their stream offset */
static xqc_stream_frame_t *
test_mk_pat_frame(uint64_t offset, unsigned length)
{
    xqc_stream_frame_t *f = test_mk_frame(offset, length);
    for (unsigned i = 0; i < length; i++) {
        f->data[i] = TEST_PAT(offset + i);
    }
    return f;
}

/* insert a pattern frame; the frame is freed here only if not owned */
static xqc_int_t
test_ins(xqc_connection_t *conn, xqc_stream_t *stream, uint64_t offset,
         unsigned length)
{
    xqc_stream_frame_t *f = test_mk_pat_frame(offset, length);
    xqc_int_t ret = xqc_insert_stream_frame(conn, stream, f);
    if (ret != XQC_OK) {
        xqc_destroy_stream_frame(f);
    }
    return ret;
}

/* read until EAGAIN and compare with the pattern from `from`; returns bytes */
static uint64_t
test_read_all_pat(xqc_stream_t *stream, uint64_t from)
{
    unsigned char buf[4096];
    uint8_t fin;
    uint64_t total = 0;
    xqc_int_t n;

    while ((n = xqc_stream_recv(stream, buf, sizeof(buf), &fin)) > 0) {
        for (xqc_int_t i = 0; i < n; i++) {
            if (buf[i] != TEST_PAT(from + total + i)) {
                CU_FAIL("stream data differs from pattern");
                return total;
            }
        }
        total += n;
    }
    return total;
}

static xqc_stream_t *
test_pat_stream(xqc_connection_t *conn)
{
    xqc_stream_t *s = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(s);
    return s;
}

#define TEST_CNT(s) ((s)->stream_data_in.buffered_frame_count)
#define TEST_MOE(s) ((s)->stream_data_in.merged_offset_end)

void
xqc_test_stream_frame_join_in_order()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_stream_t *stream = test_pat_stream(conn);

    for (int i = 0; i < 100; i++) {
        CU_ASSERT(test_ins(conn, stream, i * 100, 100) == XQC_OK);
    }
    CU_ASSERT(TEST_CNT(stream) == 5);
    CU_ASSERT(stream->stream_data_in.buffered_data_bytes == 10000);
    CU_ASSERT(TEST_MOE(stream) == 10000);

    CU_ASSERT(test_ins(conn, stream, 300, 100) == -XQC_EDUP_FRAME);
    CU_ASSERT(TEST_CNT(stream) == 5);

    CU_ASSERT(test_read_all_pat(stream, 0) == 10000);
    CU_ASSERT(TEST_CNT(stream) == 0);
    CU_ASSERT(stream->stream_data_in.buffered_data_bytes == 0);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_stream_frame_join_boundary()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *a = test_pat_stream(conn);
    CU_ASSERT(test_ins(conn, a, 0, 1024) == XQC_OK);
    CU_ASSERT(test_ins(conn, a, 1024, 1024) == XQC_OK);
    CU_ASSERT(TEST_CNT(a) == 1);

    xqc_stream_t *b = test_pat_stream(conn);
    CU_ASSERT(test_ins(conn, b, 0, 1024) == XQC_OK);
    CU_ASSERT(test_ins(conn, b, 1024, 1025) == XQC_OK);
    CU_ASSERT(TEST_CNT(b) == 2);

    CU_ASSERT(test_read_all_pat(a, 0) == 2048);
    CU_ASSERT(test_read_all_pat(b, 0) == 2049);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_stream_frame_join_heals_reorder()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *a = test_pat_stream(conn);
    CU_ASSERT(test_ins(conn, a, 200, 100) == XQC_OK);
    CU_ASSERT(test_ins(conn, a, 0, 100) == XQC_OK);
    CU_ASSERT(TEST_CNT(a) == 2);
    CU_ASSERT(TEST_MOE(a) == 100);
    CU_ASSERT(test_ins(conn, a, 100, 100) == XQC_OK);
    CU_ASSERT(TEST_CNT(a) == 1);
    CU_ASSERT(TEST_MOE(a) == 300);
    CU_ASSERT(test_read_all_pat(a, 0) == 300);

    xqc_stream_t *b = test_pat_stream(conn);
    for (int i = 0; i < 20; i += 2) {
        CU_ASSERT(test_ins(conn, b, (i + 1) * 100, 100) == XQC_OK);
        CU_ASSERT(test_ins(conn, b, i * 100, 100) == XQC_OK);
    }
    CU_ASSERT(TEST_CNT(b) == 1);
    CU_ASSERT(TEST_MOE(b) == 2000);
    CU_ASSERT(test_read_all_pat(b, 0) == 2000);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_stream_frame_join_partially_read()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_stream_t *stream = test_pat_stream(conn);

    unsigned char buf[64];
    uint8_t fin;

    CU_ASSERT(test_ins(conn, stream, 0, 100) == XQC_OK);
    CU_ASSERT(xqc_stream_recv(stream, buf, 40, &fin) == 40);
    CU_ASSERT(test_ins(conn, stream, 100, 100) == XQC_OK);
    CU_ASSERT(TEST_CNT(stream) == 1);
    CU_ASSERT(test_read_all_pat(stream, 40) == 160);
    CU_ASSERT(TEST_CNT(stream) == 0);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_stream_frame_join_skips_overlap_and_empty()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_stream_t *stream = test_pat_stream(conn);

    CU_ASSERT(test_ins(conn, stream, 0, 100) == XQC_OK);
    CU_ASSERT(test_ins(conn, stream, 50, 100) == XQC_OK);
    CU_ASSERT(TEST_CNT(stream) == 2);

    CU_ASSERT(test_ins(conn, stream, 150, 0) == XQC_OK);
    CU_ASSERT(TEST_CNT(stream) == 3);

    CU_ASSERT(test_ins(conn, stream, 150, 2000) == XQC_OK);
    CU_ASSERT(test_ins(conn, stream, 2150, 100) == XQC_OK);
    CU_ASSERT(test_ins(conn, stream, 2100, 200) == XQC_OK);

    CU_ASSERT(test_read_all_pat(stream, 0) == 2300);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_stream_frame_join_realloc_failure()
{
#ifdef XQC_TEST_ALLOC_WRAP
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_stream_t *stream = test_pat_stream(conn);

    CU_ASSERT(test_ins(conn, stream, 0, 100) == XQC_OK);

    xqc_stream_frame_t *f = test_mk_pat_frame(100, 100);
    /* the next allocation is the join's realloc */
    xqc_test_af_arm(1);
    xqc_int_t ret = xqc_insert_stream_frame(conn, stream, f);
    CU_ASSERT(xqc_test_af_disarm());
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(TEST_CNT(stream) == 2);
    CU_ASSERT(test_read_all_pat(stream, 0) == 200);

    xqc_engine_destroy(conn->engine);
#endif
}

void
xqc_test_stream_frame_coalesce_constants()
{
    CU_ASSERT(XQC_STREAM_FRAME_COALESCE_BYTES / 2
              >= XQC_MIN_STREAM_BUFFERED_BYTES_PER_FRAME);
    CU_ASSERT((uint64_t) (XQC_MAX_STREAM_FRAME_BUFFERED_COUNT_HARD / 2)
                  * XQC_STREAM_FRAME_COALESCE_BYTES
              >= XQC_MAX_RECV_WINDOW);
}

void
xqc_test_stream_frame_join_accounting()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_stream_t *stream = test_stream_with_fc(conn, 1 << 20, 1 << 20);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    CU_ASSERT_FATAL(stream->stream_id < 64);

    uint64_t recved0 = conn->conn_flow_ctl.fc_data_recved;
    unsigned char buf[8 + 100];

    for (int i = 0; i < 3; i++) {
        /* STREAM with OFF|LEN (|FIN on the last), two-byte varints */
        unsigned char *p = buf;
        *p++ = (i == 2) ? 0x0f : 0x0e;
        *p++ = (unsigned char) stream->stream_id;
        *p++ = 0x40;
        *p++ = (unsigned char) (i * 100);
        *p++ = 0x40;
        *p++ = 100;
        for (int j = 0; j < 100; j++) {
            *p++ = TEST_PAT(i * 100 + j);
        }
        CU_ASSERT(test_process_stream_bytes(conn, buf, p - buf,
                                            XQC_PTYPE_SHORT_HEADER) == XQC_OK);
    }

    CU_ASSERT(TEST_CNT(stream) == 1);
    CU_ASSERT(stream->stream_max_recv_offset == 300);
    CU_ASSERT(conn->conn_flow_ctl.fc_data_recved == recved0 + 300);
    CU_ASSERT(conn->conn_err == 0);

    unsigned char out[512];
    uint8_t fin = 0;
    CU_ASSERT(xqc_stream_recv(stream, out, sizeof(out), &fin) == 300);
    CU_ASSERT(fin == 1);

    xqc_engine_destroy(conn->engine);
}

/* Allocate a 1-byte STREAM frame at the given offset. */
static xqc_stream_frame_t *
xqc_test_alloc_byte_frame(uint64_t offset)
{
    xqc_stream_frame_t *frame = xqc_malloc(sizeof(xqc_stream_frame_t));
    memset(frame, 0, sizeof(*frame));
    frame->data_length = 1;
    frame->data_offset = offset;
    frame->data = xqc_malloc(1);
    frame->data[0] = 'x';
    return frame;
}

static void
xqc_test_free_byte_frame(xqc_stream_frame_t *frame)
{
    xqc_free(frame->data);
    xqc_free(frame);
}

/**
 * Connection-level buffered frame counter: tracks inserts, duplicates,
 * read-side consumption and stream destruction (XQ-02, RFC 9000 §21.7).
 */
void
xqc_test_conn_buffered_frame_count(void)
{
    xqc_int_t     ret;
    unsigned char fin;
    char          recv_buf[4];

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *stream
        = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);

    /* default budget comes from the settings fallback chain */
    CU_ASSERT(conn->conn_settings.max_buffered_stream_frames
              == XQC_DEFAULT_CONN_STREAM_FRAME_BUFFERED_COUNT);
    CU_ASSERT(conn->buffered_stream_frame_count == 0);

    /* out-of-order inserts stay buffered and count against the connection */
    CU_ASSERT(
        xqc_insert_stream_frame(conn, stream, xqc_test_alloc_byte_frame(10))
        == XQC_OK);
    CU_ASSERT(
        xqc_insert_stream_frame(conn, stream, xqc_test_alloc_byte_frame(20))
        == XQC_OK);
    CU_ASSERT(stream->stream_data_in.buffered_frame_count == 2);
    CU_ASSERT(conn->buffered_stream_frame_count == 2);

    /* a duplicate neither inserts nor counts */
    xqc_stream_frame_t *dup = xqc_test_alloc_byte_frame(10);
    ret = xqc_insert_stream_frame(conn, stream, dup);
    CU_ASSERT(ret == -XQC_EDUP_FRAME);
    CU_ASSERT(conn->buffered_stream_frame_count == 2);
    xqc_test_free_byte_frame(dup);

    /* reading releases budget once frames become contiguous */
    CU_ASSERT(
        xqc_insert_stream_frame(conn, stream, xqc_test_alloc_byte_frame(0))
        == XQC_OK);
    CU_ASSERT(conn->buffered_stream_frame_count == 3);
    ret = xqc_stream_recv(stream, recv_buf, sizeof(recv_buf), &fin);
    CU_ASSERT(ret == 1);
    CU_ASSERT(stream->stream_data_in.buffered_frame_count == 2);
    CU_ASSERT(conn->buffered_stream_frame_count == 2);

    /* destroying the stream returns the remaining budget */
    xqc_destroy_stream(stream);
    CU_ASSERT(conn->buffered_stream_frame_count == 0);

    xqc_engine_destroy(conn->engine);
}

/**
 * Connection-level cap: buffered fragments across streams are rejected once
 * the aggregate budget is exhausted; released budget is usable again
 * (XQ-02, CWE-770).
 */
void
xqc_test_conn_buffered_frame_limit(void)
{
    unsigned char fin;
    char          recv_buf[4];

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *s1
        = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    xqc_stream_t *s2
        = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(s1);
    CU_ASSERT_PTR_NOT_NULL_FATAL(s2);

    /* shrink the budget to keep the test small */
    conn->conn_settings.max_buffered_stream_frames = 2;

    /* the per-stream cap is untouched, aggregation is connection-wide */
    CU_ASSERT(xqc_insert_stream_frame(conn, s1, xqc_test_alloc_byte_frame(1))
              == XQC_OK);
    CU_ASSERT(xqc_insert_stream_frame(conn, s2, xqc_test_alloc_byte_frame(1))
              == XQC_OK);
    CU_ASSERT(conn->buffered_stream_frame_count == 2);

    xqc_stream_frame_t *f = xqc_test_alloc_byte_frame(3);
    CU_ASSERT(xqc_insert_stream_frame(conn, s1, f) == -XQC_ELIMIT);
    CU_ASSERT(xqc_insert_stream_frame(conn, s2, f) == -XQC_ELIMIT);
    CU_ASSERT(conn->buffered_stream_frame_count == 2);
    xqc_test_free_byte_frame(f);

    /* destroying a stream returns its share of the budget */
    xqc_destroy_stream(s2);
    CU_ASSERT(conn->buffered_stream_frame_count == 1);

    CU_ASSERT(xqc_insert_stream_frame(conn, s1, xqc_test_alloc_byte_frame(0))
              == XQC_OK);
    /* the fork joins the adjacent bytes 0 and 1 into one node */
    CU_ASSERT(conn->buffered_stream_frame_count == 1);

    /* reading contiguous data frees the budget again */
    CU_ASSERT(xqc_stream_recv(s1, recv_buf, sizeof(recv_buf), &fin) == 2);
    CU_ASSERT(conn->buffered_stream_frame_count == 0);

    xqc_engine_destroy(conn->engine);
}

/**
 * A completed stream reset must return the stream's buffered frames to the
 * connection budget (XQ-02).
 */
void
xqc_test_conn_buffered_frame_reset_release(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *s1
        = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    xqc_stream_t *s2
        = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(s1);
    CU_ASSERT_PTR_NOT_NULL_FATAL(s2);

    CU_ASSERT(xqc_insert_stream_frame(conn, s1, xqc_test_alloc_byte_frame(1))
              == XQC_OK);
    CU_ASSERT(xqc_insert_stream_frame(conn, s1, xqc_test_alloc_byte_frame(3))
              == XQC_OK);
    CU_ASSERT(xqc_insert_stream_frame(conn, s2, xqc_test_alloc_byte_frame(1))
              == XQC_OK);
    CU_ASSERT(conn->buffered_stream_frame_count == 3);

    xqc_stream_complete_recv_reset(s1, 0, 4, XQC_FALSE);
    CU_ASSERT(s1->stream_data_in.buffered_frame_count == 0);
    CU_ASSERT(conn->buffered_stream_frame_count == 1);

    xqc_engine_destroy(conn->engine);
}

static xqc_int_t
xqc_test_receive_byte_frame(xqc_connection_t *conn, xqc_stream_t *stream,
                            uint64_t offset)
{
    unsigned char buf[32], *p = buf;
    *p++ = 0x0e;
    p = xqc_put_varint(p, stream->stream_id);
    p = xqc_put_varint(p, offset);
    *p++ = 1;
    *p++ = 'x';
    xqc_packet_in_t pi = {0};
    pi.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    pi.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    pi.pos = buf;
    pi.last = p;
    xqc_int_t ret = xqc_process_frames(conn, &pi);
    CU_ASSERT_PTR_EQUAL(pi.pos, pi.last);
    return ret;
}

static void
xqc_test_full_frame_budget(int per_stream, int duplicate)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_stream_t *stream
        = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    /* the fork keeps one node of a stream for a frame that extends the prefix */
    uint64_t count = per_stream ? XQC_MAX_STREAM_FRAME_BUFFERED_COUNT - 1 : 2;
    conn->conn_settings.max_buffered_stream_frames
        = per_stream ? count + 1 : count;
    for (uint64_t i = 0; i < count; i++) {
        CU_ASSERT_EQUAL_FATAL(
            xqc_test_receive_byte_frame(conn, stream, 2 * i + 1), XQC_OK);
    }
    CU_ASSERT_EQUAL(stream->stream_data_in.merged_offset_end, 0);
    xqc_list_head_t *first = stream->stream_data_in.frames_tailq.next;
    xqc_list_head_t *last = stream->stream_data_in.frames_tailq.prev;
    /*
     * In the fork a stream at its cap still admits byte 0, which extends the
     * prefix, and a frame it refuses drops the packet unacknowledged.
     */
    if (duplicate || !per_stream) {
        CU_ASSERT_EQUAL(
            xqc_test_receive_byte_frame(conn, stream, duplicate ? 1 : 0),
            duplicate ? XQC_OK : -XQC_ELIMIT);
    }
    if (!duplicate) {
        CU_ASSERT_EQUAL(
            xqc_test_receive_byte_frame(conn, stream, 2 * count + 1),
            per_stream ? -XQC_EIGNORE_PKT : -XQC_ELIMIT);
    }
    CU_ASSERT_PTR_EQUAL(stream->stream_data_in.frames_tailq.next, first);
    CU_ASSERT_PTR_EQUAL(stream->stream_data_in.frames_tailq.prev, last);
    CU_ASSERT_EQUAL(stream->stream_data_in.buffered_frame_count, count);
    CU_ASSERT_EQUAL(conn->buffered_stream_frame_count, count);
    CU_ASSERT_EQUAL(stream->stream_data_in.merged_offset_end, 0);
    CU_ASSERT_EQUAL(XQC_CONN_ERR_CODE(conn->conn_err),
                    !duplicate && !per_stream ? TRA_INTERNAL_ERROR : 0);
    uint64_t         nodes = 0;
    xqc_list_head_t *pos;
    xqc_list_for_each(pos, &stream->stream_data_in.frames_tailq)
    {
        xqc_stream_frame_t *frame
            = xqc_list_entry(pos, xqc_stream_frame_t, sf_list);
        CU_ASSERT_EQUAL(frame->data_offset, 2 * nodes + 1);
        CU_ASSERT_EQUAL(frame->data_length, 1);
        CU_ASSERT_EQUAL(frame->data[0], 'x');
        nodes++;
    }
    CU_ASSERT_EQUAL(nodes, count);
    xqc_destroy_stream(stream);
    CU_ASSERT_EQUAL(conn->buffered_stream_frame_count, 0);
    xqc_engine_destroy(conn->engine);
}

void
xqc_test_conn_full_budget_duplicate(void)
{
    xqc_test_full_frame_budget(0, 1);
}

void
xqc_test_conn_full_budget_new_frame(void)
{
    xqc_test_full_frame_budget(0, 0);
}

void
xqc_test_stream_full_budget_duplicate(void)
{
    xqc_test_full_frame_budget(1, 1);
}

void
xqc_test_stream_full_budget_new_frame(void)
{
    xqc_test_full_frame_budget(1, 0);
}

/**
 * max_buffered_stream_frames propagates: an explicit value is honoured,
 * zero falls back to the internal default (XQ-02).
 */
void
xqc_test_conn_buffered_frame_config(void)
{
    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);

    xqc_conn_settings_t conn_settings;
    memset(&conn_settings, 0, sizeof(xqc_conn_settings_t));
    conn_settings.proto_version = XQC_VERSION_V1;
    conn_settings.max_buffered_stream_frames = 7;

    xqc_conn_ssl_config_t conn_ssl_config;
    memset(&conn_ssl_config, 0, sizeof(conn_ssl_config));

    const xqc_cid_t *cid
        = xqc_connect(engine, &conn_settings, NULL, 0, "", 0, &conn_ssl_config,
                      NULL, 0, "transport", NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(cid);
    xqc_connection_t *conn = xqc_engine_conns_hash_find(engine, cid, 's');
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT(conn->conn_settings.max_buffered_stream_frames == 7);
    xqc_engine_destroy(engine);

    /* zero means: take the default budget */
    engine = test_create_engine();
    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);
    memset(&conn_settings, 0, sizeof(xqc_conn_settings_t));
    conn_settings.proto_version = XQC_VERSION_V1;
    cid = xqc_connect(engine, &conn_settings, NULL, 0, "", 0, &conn_ssl_config,
                      NULL, 0, "transport", NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(cid);
    conn = xqc_engine_conns_hash_find(engine, cid, 's');
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT(conn->conn_settings.max_buffered_stream_frames
              == XQC_DEFAULT_CONN_STREAM_FRAME_BUFFERED_COUNT);
    xqc_engine_destroy(engine);
}

static xqc_int_t
xqc_test_process_stream_bytes(xqc_connection_t *conn, unsigned char *frame,
                              size_t len)
{
    xqc_packet_in_t pi;
    memset(&pi, 0, sizeof(pi));
    pi.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    pi.pos = frame;
    pi.last = frame + len;
    return xqc_process_stream_frame(conn, &pi);
}

/*
 * RFC 9000 Section 4.5 and Section 20: a STREAM frame with FIN cannot end
 * the stream below data already received, nor change a final size that is
 * already known, even when all of its data was received before.
 */
void
xqc_test_stream_frame_final_size(void)
{
    /* stream 0, LEN: 10 bytes */
    unsigned char data10[3 + 10] = {0x0a, 0x00, 0x0a};
    /* stream 0, LEN and FIN: 5 bytes, final size 5 */
    unsigned char fin5[3 + 5] = {0x0b, 0x00, 0x05};
    /* stream 0, LEN and FIN: 10 bytes, final size 10 */
    unsigned char     fin10[3 + 10] = {0x0b, 0x00, 0x0a};
    xqc_connection_t *conn;
    xqc_stream_t     *stream;

    /* a FIN below the 10 bytes received */
    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    CU_ASSERT(stream->stream_id == 0);
    CU_ASSERT(xqc_test_process_stream_bytes(conn, data10, sizeof(data10))
              == XQC_OK);
    CU_ASSERT(xqc_test_process_stream_bytes(conn, fin5, sizeof(fin5))
              == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_FINAL_SIZE_ERROR);
    CU_ASSERT(!stream->stream_data_in.stream_determined);
    xqc_engine_destroy(conn->engine);

    /* a FIN that moves the final size of 10 into data received before */
    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    CU_ASSERT(xqc_test_process_stream_bytes(conn, fin10, sizeof(fin10))
              == XQC_OK);
    CU_ASSERT(stream->stream_data_in.stream_length == 10);
    /* a retransmission of the same FIN is accepted */
    CU_ASSERT(xqc_test_process_stream_bytes(conn, fin10, sizeof(fin10))
              == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT(xqc_test_process_stream_bytes(conn, fin5, sizeof(fin5))
              == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_FINAL_SIZE_ERROR);
    CU_ASSERT(stream->stream_data_in.stream_length == 10);
    xqc_engine_destroy(conn->engine);
}
