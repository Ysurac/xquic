/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <CUnit/CUnit.h>
#include <xquic/xquic_typedef.h>

#include "xqc_send_ctl_test.h"
#include "xqc_common_test.h"
#include "xqc_test_clock.h"
#include "xqc_alloc_wrap.h"
#include "xqc_test_clock.h"

#include "src/common/xqc_malloc.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_send_queue.h"
#include "src/transport/xqc_reinjection.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_transport_params.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_frame_parser.h"
#include "src/congestion_control/xqc_cubic.h"
#include "src/transport/xqc_frame_parser.h"
#include "src/transport/xqc_recv_record.h"

/*
 * Issue #599 regression test.
 *
 * RFC 9002 6.2.1 requires PTO to be computed from the peer-reported
 * max_ack_delay. Pre-fix, xqc_send_ctl_calc_pto used local_settings,
 * which collapsed to the right value only when both endpoints happened
 * to advertise the same delay. This test sets local and remote to
 * distinct values and asserts the formula consumes remote_settings.
 *
 * Formula (xqc_send_ctl.h):
 *   pto = srtt + max(4*rttvar, kGranularity*1000)
 *       + remote_settings.max_ack_delay * 1000
 *
 * We pin srtt and rttvar so the floor term collapses to
 * XQC_kGranularity * 1000, isolating the max_ack_delay contribution.
 */
void
xqc_test_pto_uses_remote_max_ack_delay(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);

    /* Pin RTT terms so floor = XQC_kGranularity * 1000. */
    send_ctl->ctl_srtt   = 1000; /* 1 ms in usec */
    send_ctl->ctl_rttvar = 0;    /* 4*rttvar = 0 -> floor wins */

    /* Distinct local vs remote so a wrong source is observable. */
    conn->local_settings.max_ack_delay  = 25;
    conn->remote_settings.max_ack_delay = 100;

    xqc_usec_t got = xqc_send_ctl_calc_pto(send_ctl);

    xqc_usec_t expected_remote = 1000
        + XQC_kGranularity * 1000
        + conn->remote_settings.max_ack_delay * 1000;
    xqc_usec_t expected_local_bug = 1000
        + XQC_kGranularity * 1000
        + conn->local_settings.max_ack_delay * 1000;

    /* Positive assertion: matches RFC 9002 6.2.1 formula with remote. */
    CU_ASSERT_EQUAL(got, expected_remote);

    /* Negative control: must NOT equal the buggy local-based formula.
     * Difference is (remote - local) * 1000 = 75000 usec. */
    CU_ASSERT_NOT_EQUAL(got, expected_local_bug);

    xqc_engine_destroy(conn->engine);
}


/*
 * Defensive guard: even when the peer has not yet advertised transport
 * parameters, remote_settings.max_ack_delay is initialized to
 * XQC_DEFAULT_MAX_ACK_DELAY (25) by xqc_conn_set_default_settings. The
 * formula must yield a sane positive value with no UB.
 */
void
xqc_test_pto_remote_default_when_unset(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);

    /* Do NOT touch remote_settings: keep the default from conn create. */
    CU_ASSERT_EQUAL(conn->remote_settings.max_ack_delay,
                    XQC_DEFAULT_MAX_ACK_DELAY);

    send_ctl->ctl_srtt   = 1000;
    send_ctl->ctl_rttvar = 0;

    xqc_usec_t got = xqc_send_ctl_calc_pto(send_ctl);
    xqc_usec_t expected = 1000
        + XQC_kGranularity * 1000
        + XQC_DEFAULT_MAX_ACK_DELAY * 1000;

    CU_ASSERT_EQUAL(got, expected);
    CU_ASSERT(got > 0);

    xqc_engine_destroy(conn->engine);
}


#ifdef XQC_TEST_ALLOC_WRAP

/*
 * xqc_pn_ctl_create() allocates a ring of sent ACKs for each packet number
 * space. Each of its allocations fails in turn (xqc_alloc_wrap.h): the
 * creation fails, and once the engine is destroyed, nothing allocated since
 * the engine was created is left. The sweep ends with a run in which
 * nothing fails and the packet number control is created.
 */
void
xqc_test_pn_ctl_create_alloc_failures(void)
{
    long n;

    /* the first connection makes the allocations made once per process */
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_engine_destroy(conn->engine);

    for (n = 1; n < 100000; n++) {
        xqc_test_alloc_live = 0;
        xqc_test_alloc_tracking = 1;
        conn = test_engine_connect();
        CU_ASSERT_FATAL(conn != NULL);

        xqc_test_alloc_failed = 0;
        xqc_test_alloc_fail_at = n;
        xqc_test_alloc_count = 0;
        xqc_pn_ctl_t *pn_ctl = xqc_pn_ctl_create(conn);
        xqc_test_alloc_count = -1;
        CU_ASSERT((pn_ctl == NULL) == xqc_test_alloc_failed);
        if (pn_ctl != NULL) {
            xqc_pn_ctl_destroy(pn_ctl);
        }

        xqc_engine_destroy(conn->engine);
        xqc_test_alloc_tracking = 0;
        CU_ASSERT(xqc_test_alloc_live == 0);

        if (!xqc_test_alloc_failed) {
            /* nothing failed: the packet number control was created */
            break;
        }
    }
    CU_ASSERT(n > 1);
}

#else

void
xqc_test_pn_ctl_create_alloc_failures(void)
{
    /* needs the linker's --wrap (see tests/CMakeLists.txt) */
}

#endif


static xqc_path_ctx_t *
xqc_test_path_validation_create_path(xqc_connection_t *conn)
{
    xqc_path_ctx_t *path = xqc_calloc(1, sizeof(xqc_path_ctx_t));
    if (path == NULL) {
        return NULL;
    }

    path->parent_conn = conn;
    path->path_id = 1;
    path->app_path_status = XQC_APP_PATH_STATUS_AVAILABLE;
    path->path_send_ctl = xqc_send_ctl_create(path);
    if (path->path_send_ctl == NULL) {
        xqc_free(path);
        return NULL;
    }

    return path;
}


static void
xqc_test_path_validation_destroy_path(xqc_path_ctx_t *path)
{
    xqc_send_ctl_destroy(path->path_send_ctl);
    xqc_free(path);
}


/*
 * a packet of len bytes with frames on path, before the AEAD tag; what
 * xqc_send_ctl_amplification_allows() decides for it after pending bytes
 */
static xqc_bool_t
xqc_test_new_path_allows(xqc_path_ctx_t *path, xqc_packet_out_t *po,
    uint64_t frames, size_t len, size_t pending)
{
    xqc_memzero(po, sizeof(*po));
    po->po_frame_types = frames;
    po->po_used_size = len;
    return xqc_send_ctl_amplification_allows(path->path_send_ctl, po,
                                             pending);
}


/*
 * RFC 9000 Sections 8.1, 8.2.1 and 8.2.2: a server sends to the peer address
 * of a new path, before validating it, at most three times the bytes it
 * received from it, the datagram being sent included, and expands a
 * PATH_CHALLENGE or PATH_RESPONSE datagram to 1200 bytes only within that.
 */
void
xqc_test_new_path_anti_amplification(void)
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_path_ctx_t *path;
    xqc_send_ctl_t *send_ctl;
    xqc_packet_out_t po;
    size_t dgram = 30 + XQC_TLS_AEAD_OVERHEAD_MAX_LEN;

    CU_ASSERT_FATAL(conn != NULL);
    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->enable_multipath = XQC_TRUE;
    path = xqc_test_path_validation_create_path(conn);
    CU_ASSERT_FATAL(path != NULL);
    path->path_state = XQC_PATH_STATE_VALIDATING;
    send_ctl = path->path_send_ctl;

    /* no byte received: not even the first datagram */
    CU_ASSERT_TRUE(xqc_send_ctl_check_anti_amplification(send_ctl, 0));
    CU_ASSERT_FALSE(xqc_test_new_path_allows(path, &po,
                        XQC_FRAME_BIT_PATH_RESPONSE, 30, 0));

    /* 38 bytes received: two small datagrams, unexpanded */
    send_ctl->ctl_bytes_recv = 38;
    CU_ASSERT_TRUE(xqc_test_new_path_allows(path, &po,
                       XQC_FRAME_BIT_PATH_RESPONSE, 30, 0));
    CU_ASSERT(po.po_flag & XQC_POF_NO_PATH_PADDING);
    CU_ASSERT_FALSE(path->path_challenge_unpadded);
    CU_ASSERT_TRUE(xqc_test_new_path_allows(path, &po,
                       XQC_FRAME_BIT_PATH_CHALLENGE, 30, dgram));
    CU_ASSERT(po.po_flag & XQC_POF_NO_PATH_PADDING);
    CU_ASSERT_TRUE(path->path_challenge_unpadded);
    CU_ASSERT_FALSE(xqc_test_new_path_allows(path, &po,
                        XQC_FRAME_BIT_PATH_CHALLENGE, 30, 2 * dgram));

    /* room for 1200 bytes: expanded to 1200 bytes, not more */
    send_ctl->ctl_bytes_recv = 400;
    CU_ASSERT_TRUE(xqc_test_new_path_allows(path, &po,
                       XQC_FRAME_BIT_PATH_RESPONSE, 30, 0));
    CU_ASSERT(po.po_flag & XQC_POF_PATH_MIN_PADDING);
    CU_ASSERT_FALSE(po.po_flag & XQC_POF_NO_PATH_PADDING);
    CU_ASSERT_TRUE(xqc_test_new_path_allows(path, &po,
                       XQC_FRAME_BIT_PATH_RESPONSE, 30, 1));
    CU_ASSERT(po.po_flag & XQC_POF_NO_PATH_PADDING);

    /* the bytes sent on the path count */
    send_ctl->ctl_bytes_send = 1200;
    CU_ASSERT_FALSE(xqc_test_new_path_allows(path, &po,
                        XQC_FRAME_BIT_STREAM, 30, 0));

    /* a validated path, and a client, are not limited */
    path->path_state = XQC_PATH_STATE_ACTIVE;
    CU_ASSERT_TRUE(xqc_test_new_path_allows(path, &po,
                       XQC_FRAME_BIT_PATH_CHALLENGE, 1300, 0));
    CU_ASSERT_FALSE(po.po_flag
                    & (XQC_POF_NO_PATH_PADDING | XQC_POF_PATH_MIN_PADDING));
    path->path_state = XQC_PATH_STATE_VALIDATING;
    conn->conn_type = XQC_CONN_TYPE_CLIENT;
    CU_ASSERT_TRUE(xqc_test_new_path_allows(path, &po,
                       XQC_FRAME_BIT_PATH_CHALLENGE, 1300, 0));

    xqc_test_path_validation_destroy_path(path);
    xqc_engine_destroy(conn->engine);
}


/*
 * a packet of len bytes with frames, expanded to 1200 bytes as when it first
 * went out: what a PTO probe or a retransmission copies
 */
static void
xqc_test_new_path_expanded(xqc_connection_t *conn, xqc_packet_out_t *po,
    unsigned char *buf, uint64_t frames, size_t len)
{
    xqc_memzero(po, sizeof(*po));
    po->po_buf = buf;
    po->po_buf_size = XQC_PACKET_OUT_BUF_CAP;
    po->po_frame_types = frames;
    po->po_used_size = len;
    xqc_gen_padding_frame(conn, po);
}


/*
 * RFC 9000 Sections 8.2.1 and 8.2.2: a PATH_CHALLENGE or PATH_RESPONSE sent
 * again on a new path that the server has not validated goes out without the
 * padding of its first transmission when less than 1200 bytes are left
 * under the anti-amplification limit, and keeps it when 1200 bytes are.
 */
void
xqc_test_new_path_anti_amplification_resend(void)
{
    static const uint64_t frames[] = {
        XQC_FRAME_BIT_PATH_CHALLENGE,
        XQC_FRAME_BIT_PATH_RESPONSE,
    };
    xqc_connection_t *conn = test_engine_connect();
    unsigned char buf[XQC_PACKET_OUT_BUF_CAP];
    xqc_path_ctx_t *path;
    xqc_send_ctl_t *send_ctl;
    xqc_packet_out_t po;
    size_t len = 30, dgram = 30 + XQC_TLS_AEAD_OVERHEAD_MAX_LEN;

    CU_ASSERT_FATAL(conn != NULL);
    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->enable_multipath = XQC_TRUE;
    path = xqc_test_path_validation_create_path(conn);
    CU_ASSERT_FATAL(path != NULL);
    path->path_state = XQC_PATH_STATE_VALIDATING;
    send_ctl = path->path_send_ctl;

    /* one expanded datagram received */
    send_ctl->ctl_bytes_recv = XQC_QUIC_MIN_MSS;

    for (size_t i = 0; i < sizeof(frames) / sizeof(frames[0]); i++) {
        /* two expanded datagrams and an ACK sent: 1164 bytes left */
        send_ctl->ctl_bytes_send = 2 * XQC_QUIC_MIN_MSS + 36;
        path->path_challenge_unpadded = XQC_FALSE;
        xqc_test_new_path_expanded(conn, &po, buf, frames[i], len);
        CU_ASSERT_EQUAL(po.po_used_size + XQC_TLS_AEAD_OVERHEAD_MAX_LEN,
                        XQC_QUIC_MIN_MSS);
        CU_ASSERT_TRUE(xqc_send_ctl_amplification_allows(send_ctl, &po, 0));
        CU_ASSERT_EQUAL(po.po_used_size, len);
        CU_ASSERT_PTR_NULL(po.po_padding);
        CU_ASSERT_FALSE(po.po_frame_types & XQC_FRAME_BIT_PADDING);
        CU_ASSERT(po.po_flag & XQC_POF_NO_PATH_PADDING);
        CU_ASSERT_EQUAL(path->path_challenge_unpadded,
                        frames[i] == XQC_FRAME_BIT_PATH_CHALLENGE);

        /* 1200 bytes left: it goes out expanded again */
        send_ctl->ctl_bytes_send = 2 * XQC_QUIC_MIN_MSS;
        xqc_test_new_path_expanded(conn, &po, buf, frames[i], len);
        CU_ASSERT_TRUE(xqc_send_ctl_amplification_allows(send_ctl, &po, 0));
        CU_ASSERT_EQUAL(po.po_used_size + XQC_TLS_AEAD_OVERHEAD_MAX_LEN,
                        XQC_QUIC_MIN_MSS);
        CU_ASSERT(po.po_flag & XQC_POF_PATH_MIN_PADDING);

        /*
         * room for less than the unexpanded datagram: it waits, and is
         * expanded once 1200 bytes are left
         */
        send_ctl->ctl_bytes_send = 3 * XQC_QUIC_MIN_MSS - dgram + 1;
        xqc_test_new_path_expanded(conn, &po, buf, frames[i], len);
        CU_ASSERT_FALSE(xqc_send_ctl_amplification_allows(send_ctl, &po, 0));
        send_ctl->ctl_bytes_recv = 2 * XQC_QUIC_MIN_MSS;
        CU_ASSERT_TRUE(xqc_send_ctl_amplification_allows(send_ctl, &po, 0));
        CU_ASSERT(po.po_flag & XQC_POF_PATH_MIN_PADDING);
        send_ctl->ctl_bytes_recv = XQC_QUIC_MIN_MSS;
    }

    xqc_test_path_validation_destroy_path(path);
    xqc_engine_destroy(conn->engine);
}


/* the number of queued packets that carry a PATH_CHALLENGE */
static int
xqc_test_queued_path_challenges(xqc_connection_t *conn)
{
    xqc_list_head_t *pos;
    xqc_packet_out_t *po;
    int n = 0;

    xqc_list_for_each(pos, &conn->conn_send_queue->sndq_send_packets_high_pri)
    {
        po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if (po->po_frame_types & XQC_FRAME_BIT_PATH_CHALLENGE) {
            n++;
        }
    }

    return n;
}


/*
 * RFC 9000 Sections 8.2.1 and 8.2.3: a path validated by an unexpanded
 * PATH_CHALLENGE is challenged again with a new payload, now expanded.
 */
void
xqc_test_new_path_mtu_validation(void)
{
    xqc_connection_t *conn = test_engine_connect();
    unsigned char first[XQC_PATH_CHALLENGE_DATA_LEN];
    xqc_path_ctx_t *path;
    int queued;

    CU_ASSERT_FATAL(conn != NULL);
    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->enable_multipath = XQC_TRUE;

    for (int unpadded = 0; unpadded <= 1; unpadded++) {
        path = xqc_test_path_validation_create_path(conn);
        CU_ASSERT_FATAL(path != NULL);
        CU_ASSERT_EQUAL(xqc_path_init(path, conn), XQC_OK);
        CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_VALIDATING);

        path->path_challenge_unpadded = unpadded;
        xqc_memcpy(first, path->path_challenge_data, sizeof(first));
        queued = xqc_test_queued_path_challenges(conn);

        xqc_path_validate(path);
        CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_ACTIVE);
        CU_ASSERT_FALSE(path->path_challenge_unpadded);
        CU_ASSERT_EQUAL(xqc_test_queued_path_challenges(conn),
                        queued + unpadded);
        CU_ASSERT_EQUAL(memcmp(first, path->path_challenge_data,
                               sizeof(first)) != 0, unpadded);

        xqc_test_path_validation_destroy_path(path);
    }

    xqc_engine_destroy(conn->engine);
}

/*
 * A path whose peer address changed, as after a NAT rebinding, keeps the RTT
 * of the old address. The new address is still validated within three times
 * the PTO of a new path, from the initial RTT, when that PTO is the larger.
 */
void
xqc_test_path_validation_timeout_initial_rtt(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_path_ctx_t *path = conn->conn_initial_path;
    CU_ASSERT_FATAL(path != NULL);

    conn->remote_settings.max_ack_delay = 25;
    conn->conn_settings.initial_rtt = 250000;

    /* the RTT of the old address: 10 ms */
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    send_ctl->ctl_srtt = 10000;
    send_ctl->ctl_rttvar = 5000;

    xqc_usec_t current_pto = 10000 + 4 * 5000 + 25 * 1000;
    xqc_usec_t new_path_pto = 250000 + 4 * 125000 + 25 * 1000;
    CU_ASSERT(new_path_pto > current_pto);
    CU_ASSERT_EQUAL(xqc_path_get_validation_timeout(path), 3 * new_path_pto);

    /* the server validates the MTU of the client's new address */
    struct sockaddr_in addr;
    xqc_memzero(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->conn_flag &= ~XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    CU_ASSERT_EQUAL(xqc_memcpy_with_cap(path->rebinding.addr,
                                        sizeof(path->rebinding.addr), &addr,
                                        sizeof(addr)),
                    XQC_OK);
    path->rebinding.addrlen = sizeof(addr);
    path->rebinding.recv_bytes = 400;
    path->rebinding.state = XQC_REBINDING_MTU_VALIDATING;

    xqc_usec_t now = xqc_test_clock_now();
    xqc_path_rebinding_on_timeout(conn, path, now);
    xqc_timer_t *timer
        = &send_ctl->path_timer_manager.timer[XQC_TIMER_NAT_REBINDING];
    CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_MTU_VALIDATING);
    CU_ASSERT(timer->timer_is_set);
    CU_ASSERT_EQUAL(timer->expire_time, now + 3 * new_path_pto);

    /* a current PTO above that of a new path still sets the window */
    send_ctl->ctl_srtt = 2000000;
    current_pto = 2000000 + 4 * 5000 + 25 * 1000;
    CU_ASSERT_EQUAL(xqc_path_get_validation_timeout(path), 3 * current_pto);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

void
xqc_test_path_validation_timeout_current_pto_dominates(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    conn->enable_multipath = XQC_TRUE;
    conn->remote_settings.max_ack_delay = 25;
    conn->conn_settings.initial_rtt = 100000;

    xqc_send_ctl_t *current = conn->conn_initial_path->path_send_ctl;
    current->ctl_srtt = 400000;
    current->ctl_rttvar = 50000;

    xqc_path_ctx_t *path = xqc_test_path_validation_create_path(conn);
    CU_ASSERT_FATAL(path != NULL);

    xqc_usec_t current_pto = 400000 + 4 * 50000 + 25 * 1000;
    xqc_usec_t new_path_pto = 100000 + 4 * 50000 + 25 * 1000;
    CU_ASSERT(current_pto > new_path_pto);

    xqc_usec_t before = xqc_test_clock_now();
    xqc_int_t ret = xqc_path_init(path, conn);
    xqc_usec_t after = xqc_test_clock_now();
    CU_ASSERT_EQUAL(ret, XQC_OK);

    xqc_timer_t *timer = &path->path_send_ctl->path_timer_manager
                          .timer[XQC_TIMER_PATH_IDLE];
    xqc_usec_t expected = 3 * current_pto;
    CU_ASSERT(timer->timer_is_set);
    CU_ASSERT(timer->expire_time >= before + expected);
    CU_ASSERT(timer->expire_time <= after + expected);
    CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_VALIDATING);

    xqc_test_path_validation_destroy_path(path);
    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}


void
xqc_test_path_validation_timeout_new_path_pto_dominates(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    conn->enable_multipath = XQC_TRUE;
    conn->remote_settings.max_ack_delay = 25;
    conn->conn_settings.initial_rtt = 400000;

    xqc_send_ctl_t *current = conn->conn_initial_path->path_send_ctl;
    current->ctl_srtt = 10000;
    current->ctl_rttvar = 0;

    xqc_path_ctx_t *path = xqc_test_path_validation_create_path(conn);
    CU_ASSERT_FATAL(path != NULL);

    xqc_usec_t current_pto = 10000 + XQC_kGranularity * 1000
                             + 25 * 1000;
    xqc_usec_t new_path_pto = 400000 + 4 * 200000 + 25 * 1000;
    CU_ASSERT(new_path_pto > current_pto);

    xqc_usec_t before = xqc_test_clock_now();
    xqc_int_t ret = xqc_path_init(path, conn);
    xqc_usec_t after = xqc_test_clock_now();
    CU_ASSERT_EQUAL(ret, XQC_OK);

    xqc_timer_t *timer = &path->path_send_ctl->path_timer_manager
                          .timer[XQC_TIMER_PATH_IDLE];
    xqc_usec_t expected = 3 * new_path_pto;
    CU_ASSERT(timer->timer_is_set);
    CU_ASSERT(timer->expire_time >= before + expected);
    CU_ASSERT(timer->expire_time <= after + expected);

    xqc_test_path_validation_destroy_path(path);
    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}


void
xqc_test_path_validation_timer_not_extended_by_packet(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    conn->enable_multipath = XQC_TRUE;
    xqc_path_ctx_t *path = conn->conn_initial_path;
    CU_ASSERT_FATAL(xqc_conn_find_path_by_scid(conn, &path->path_scid)
                    == path);

    path->path_state = XQC_PATH_STATE_VALIDATING;
    xqc_timer_t *timer = &path->path_send_ctl->path_timer_manager
                          .timer[XQC_TIMER_PATH_IDLE];
    timer->timer_is_set = XQC_TRUE;
    timer->expire_time = 123456789;

    xqc_conn_process_packet_recved_path(conn, &path->path_scid, 1200,
                                        200000000);
    CU_ASSERT_EQUAL(timer->expire_time, 123456789);

    xqc_usec_t before = xqc_test_clock_now();
    xqc_path_validate(path);
    xqc_usec_t after = xqc_test_clock_now();
    xqc_usec_t idle = xqc_path_get_idle_timeout(path) * 1000;
    CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_ACTIVE);
    CU_ASSERT(timer->expire_time >= before + idle);
    CU_ASSERT(timer->expire_time <= after + idle);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}


/* the queued PATH_CHALLENGE of a path that no acknowledgment covered yet */
static xqc_packet_out_t *
xqc_test_path_challenge_unacked(xqc_connection_t *conn, uint64_t path_id)
{
    xqc_list_head_t *pos;
    xqc_packet_out_t *po;

    xqc_list_for_each(pos, &conn->conn_send_queue->sndq_send_packets_high_pri) {
        po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if ((po->po_frame_types & XQC_FRAME_BIT_PATH_CHALLENGE)
            && po->po_path_id == path_id && !po->po_acked)
        {
            return po;
        }
    }

    return NULL;
}


static void
xqc_test_path_challenge_ack(xqc_send_ctl_t *send_ctl, xqc_packet_out_t *po,
    xqc_usec_t now)
{
    po->po_flag |= XQC_POF_IN_FLIGHT;
    xqc_send_ctl_on_packet_acked(send_ctl, po, now, 0);
}


/*
 * RFC 9000 Sections 8.2.2 and 8.2.4: the peer answers a PATH_CHALLENGE with a
 * single PATH_RESPONSE, so a PATH_CHALLENGE acknowledged while its path is
 * still validating is followed a PTO later by another one, with a new payload
 * (Section 13.3), and after a doubled interval when that one is acknowledged
 * unanswered too, until a PATH_RESPONSE validates the path.
 */
void
xqc_test_path_challenge_resent_after_unanswered_ack(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    conn->enable_multipath = XQC_TRUE;
    conn->remote_settings.max_ack_delay = 25;

    xqc_path_ctx_t *path = xqc_test_path_validation_create_path(conn);
    CU_ASSERT_FATAL(path != NULL);
    xqc_list_add_tail(&path->path_list, &conn->conn_paths_list);
    CU_ASSERT_FATAL(xqc_path_init(path, conn) == XQC_OK);
    CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_VALIDATING);

    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_timer_t *timer = &send_ctl->path_timer_manager
                          .timer[XQC_TIMER_PATH_CHALLENGE];
    xqc_packet_out_t *challenge = xqc_test_path_challenge_unacked(conn, 1);
    CU_ASSERT_FATAL(challenge != NULL);
    CU_ASSERT(!timer->timer_is_set);

    /* the acknowledgment gave the path its first RTT sample */
    send_ctl->ctl_srtt = 10000;
    send_ctl->ctl_rttvar = 5000;
    xqc_usec_t pto = 10000 + 4 * 5000 + 25 * 1000;

    xqc_usec_t now = xqc_monotonic_timestamp();
    xqc_test_path_challenge_ack(send_ctl, challenge, now);
    CU_ASSERT(timer->timer_is_set);
    CU_ASSERT_EQUAL(timer->expire_time, now + pto);
    CU_ASSERT(xqc_test_path_challenge_unacked(conn, 1) == NULL);

    /* the acknowledgment of a copy of it leaves the timer alone */
    xqc_test_path_challenge_ack(send_ctl, challenge, now + 1000);
    CU_ASSERT_EQUAL(timer->expire_time, now + pto);

    /* a PTO later, a PATH_CHALLENGE with a new payload is sent */
    unsigned char first_data[XQC_PATH_CHALLENGE_DATA_LEN];
    memcpy(first_data, path->path_challenge_data, sizeof(first_data));
    timer->timeout_cb(XQC_TIMER_PATH_CHALLENGE, timer->expire_time,
                      timer->user_data);
    xqc_timer_unset(&send_ctl->path_timer_manager, XQC_TIMER_PATH_CHALLENGE);
    CU_ASSERT_EQUAL(path->path_challenge_resends, 1);
    challenge = xqc_test_path_challenge_unacked(conn, 1);
    CU_ASSERT_FATAL(challenge != NULL);
    CU_ASSERT_FATAL(challenge->po_payload != NULL);
    CU_ASSERT_EQUAL(challenge->po_payload[0], 0x1a);
    CU_ASSERT(memcmp(challenge->po_payload + 1, path->path_challenge_data,
                     XQC_PATH_CHALLENGE_DATA_LEN) == 0);
    CU_ASSERT(memcmp(first_data, path->path_challenge_data,
                     XQC_PATH_CHALLENGE_DATA_LEN) != 0);

    /* acknowledged unanswered again: the interval doubles */
    now = xqc_monotonic_timestamp();
    xqc_test_path_challenge_ack(send_ctl, challenge, now);
    CU_ASSERT(timer->timer_is_set);
    CU_ASSERT_EQUAL(timer->expire_time, now + 2 * pto);

    /* a PATH_RESPONSE validates the path and stops the challenges */
    xqc_path_validate(path);
    CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_ACTIVE);
    CU_ASSERT(!timer->timer_is_set);

    xqc_list_del_init(&path->path_list);
    xqc_test_path_validation_destroy_path(path);
    xqc_engine_destroy(conn->engine);
}


/*
 * A PATH_CHALLENGE is not sent again once a PATH_RESPONSE validated its path,
 * when its acknowledgment comes after that response, nor while the path or
 * the connection is closing.
 */
void
xqc_test_path_challenge_not_resent_once_answered(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    conn->enable_multipath = XQC_TRUE;

    xqc_path_ctx_t *path = xqc_test_path_validation_create_path(conn);
    CU_ASSERT_FATAL(path != NULL);
    xqc_list_add_tail(&path->path_list, &conn->conn_paths_list);
    CU_ASSERT_FATAL(xqc_path_init(path, conn) == XQC_OK);

    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_timer_t *timer = &send_ctl->path_timer_manager
                          .timer[XQC_TIMER_PATH_CHALLENGE];
    xqc_packet_out_t *challenge = xqc_test_path_challenge_unacked(conn, 1);
    CU_ASSERT_FATAL(challenge != NULL);
    xqc_usec_t now = xqc_monotonic_timestamp();

    /* the connection closes while the path validates */
    xqc_test_path_challenge_ack(send_ctl, challenge, now);
    CU_ASSERT(timer->timer_is_set);
    xqc_conn_state_t state = conn->conn_state;
    conn->conn_state = XQC_CONN_STATE_CLOSING;
    timer->timeout_cb(XQC_TIMER_PATH_CHALLENGE, timer->expire_time,
                      timer->user_data);
    xqc_timer_unset(&send_ctl->path_timer_manager, XQC_TIMER_PATH_CHALLENGE);
    conn->conn_state = state;
    CU_ASSERT(xqc_test_path_challenge_unacked(conn, 1) == NULL);
    CU_ASSERT_EQUAL(path->path_challenge_resends, 0);

    /* the PATH_RESPONSE arrives before a late acknowledgment */
    xqc_path_resend_challenge(path);
    challenge = xqc_test_path_challenge_unacked(conn, 1);
    CU_ASSERT_FATAL(challenge != NULL);
    xqc_path_validate(path);
    xqc_test_path_challenge_ack(send_ctl, challenge, now);
    CU_ASSERT(!timer->timer_is_set);

    /* a timer armed before the validation sends nothing */
    xqc_path_resend_challenge(path);
    CU_ASSERT(xqc_test_path_challenge_unacked(conn, 1) == NULL);
    CU_ASSERT_EQUAL(path->path_challenge_resends, 1);

    /* a path abandoned while validating is not challenged again */
    path->path_state = XQC_PATH_STATE_CLOSING;
    xqc_path_on_challenge_acked(path, now);
    CU_ASSERT(!timer->timer_is_set);
    xqc_path_resend_challenge(path);
    CU_ASSERT(xqc_test_path_challenge_unacked(conn, 1) == NULL);

    xqc_list_del_init(&path->path_list);
    xqc_test_path_validation_destroy_path(path);
    xqc_engine_destroy(conn->engine);
}


/* path 1 of a connection, validating, its first PATH_CHALLENGE queued */
static xqc_path_ctx_t *
xqc_test_path_challenge_validating_path(xqc_connection_t *conn)
{
    xqc_path_ctx_t *path;

    conn->enable_multipath = XQC_TRUE;
    conn->remote_settings.max_ack_delay = 25;

    path = xqc_test_path_validation_create_path(conn);
    if (path == NULL) {
        return NULL;
    }

    xqc_list_add_tail(&path->path_list, &conn->conn_paths_list);
    if (xqc_path_init(path, conn) != XQC_OK) {
        xqc_list_del_init(&path->path_list);
        xqc_test_path_validation_destroy_path(path);
        return NULL;
    }

    return path;
}


static void
xqc_test_path_challenge_destroy(xqc_connection_t *conn, xqc_path_ctx_t *path)
{
    xqc_list_del_init(&path->path_list);
    xqc_test_path_validation_destroy_path(path);
    xqc_engine_destroy(conn->engine);
}


/* a PATH_RESPONSE frame echoing data, received on path 1 */
static xqc_int_t
xqc_test_path_response_recv(xqc_connection_t *conn, const unsigned char *data)
{
    unsigned char frame[1 + XQC_PATH_CHALLENGE_DATA_LEN];
    xqc_packet_in_t packet_in;

    frame[0] = 0x1b;
    memcpy(frame + 1, data, XQC_PATH_CHALLENGE_DATA_LEN);

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    packet_in.pi_path_id = 1;
    packet_in.pos = frame;
    packet_in.last = frame + sizeof(frame);

    return xqc_process_path_response_frame(conn, &packet_in);
}


/*
 * Path 1 sends n PATH_CHALLENGE frames after its first one, each once the
 * previous one was acknowledged without a PATH_RESPONSE. data[i] receives the
 * payload of PATH_CHALLENGE i, 0 being the first one.
 */
static void
xqc_test_path_challenge_resend_unanswered(xqc_connection_t *conn,
    xqc_path_ctx_t *path, uint32_t n,
    unsigned char data[][XQC_PATH_CHALLENGE_DATA_LEN])
{
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_timer_t *timer = &send_ctl->path_timer_manager
                          .timer[XQC_TIMER_PATH_CHALLENGE];
    xqc_packet_out_t *challenge;
    uint32_t i;

    memcpy(data[0], path->path_challenge_data, XQC_PATH_CHALLENGE_DATA_LEN);
    for (i = 1; i <= n; i++) {
        challenge = xqc_test_path_challenge_unacked(conn, 1);
        CU_ASSERT_FATAL(challenge != NULL);
        xqc_test_path_challenge_ack(send_ctl, challenge,
                                    xqc_monotonic_timestamp());
        CU_ASSERT_FATAL(timer->timer_is_set);
        timer->timeout_cb(XQC_TIMER_PATH_CHALLENGE, timer->expire_time,
                          timer->user_data);
        xqc_timer_unset(&send_ctl->path_timer_manager,
                        XQC_TIMER_PATH_CHALLENGE);
        CU_ASSERT_FATAL(path->path_challenge_resends == i);
        memcpy(data[i], path->path_challenge_data,
               XQC_PATH_CHALLENGE_DATA_LEN);
    }
}


/*
 * A copy of a PATH_CHALLENGE packet, still in flight when the packet was
 * acknowledged, is acknowledged through it later, by loss detection, a PTO
 * probe or a closing path (xqc_send_ctl_indirectly_ack_or_drop_po()), which
 * pass no time. After the next PATH_CHALLENGE, that arms the timer a doubled
 * PTO from now, and no PATH_CHALLENGE is sent at once.
 */
void
xqc_test_path_challenge_not_resent_at_once(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_path_ctx_t *path = xqc_test_path_challenge_validating_path(conn);
    CU_ASSERT_FATAL(path != NULL);

    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_timer_manager_t *timers = &send_ctl->path_timer_manager;
    xqc_timer_t *timer = &timers->timer[XQC_TIMER_PATH_CHALLENGE];
    xqc_packet_out_t *challenge = xqc_test_path_challenge_unacked(conn, 1);
    CU_ASSERT_FATAL(challenge != NULL);

    /* a PTO probe copies the PATH_CHALLENGE, and the copy is sent */
    xqc_send_queue_copy_to_probe(challenge, conn->conn_send_queue, path);
    xqc_packet_out_t *copy = xqc_list_entry(
        conn->conn_send_queue->sndq_pto_probe_packets.prev,
        xqc_packet_out_t, po_list);
    CU_ASSERT_FATAL(copy->po_origin == challenge);
    copy->po_flag |= XQC_POF_IN_FLIGHT;

    /* the PATH_CHALLENGE is acknowledged unanswered and sent again */
    xqc_test_path_challenge_ack(send_ctl, challenge,
                                xqc_monotonic_timestamp());
    CU_ASSERT_FATAL(timer->timer_is_set);
    xqc_timer_expire(timers, timer->expire_time);
    CU_ASSERT_EQUAL(path->path_challenge_resends, 1);
    CU_ASSERT(!timer->timer_is_set);

    /* then the copy is acknowledged through it */
    xqc_usec_t now = xqc_monotonic_timestamp();
    xqc_usec_t interval = xqc_send_ctl_calc_pto(send_ctl) << 1;
    CU_ASSERT(xqc_send_ctl_indirectly_ack_or_drop_po(conn, copy));
    CU_ASSERT(timer->timer_is_set);
    CU_ASSERT(timer->expire_time >= now + interval);

    xqc_timer_expire(timers, xqc_monotonic_timestamp());
    CU_ASSERT_EQUAL(path->path_challenge_resends, 1);

    xqc_test_path_challenge_destroy(conn, path);
}


/*
 * RFC 9000 Section 8.2.3: a PATH_RESPONSE echoing an earlier PATH_CHALLENGE
 * of the validation, delayed past the next ones, validates the path until
 * more than XQC_PATH_CHALLENGE_PREV_N were sent after it. One echoing data
 * that no PATH_CHALLENGE carried does not.
 */
void
xqc_test_path_challenge_earlier_response_validates(void)
{
    unsigned char data[XQC_PATH_CHALLENGE_PREV_N + 2]
                      [XQC_PATH_CHALLENGE_DATA_LEN];
    unsigned char other[XQC_PATH_CHALLENGE_DATA_LEN];
    xqc_connection_t *conn;
    xqc_path_ctx_t *path;
    int answered;

    /* the response to the first or the second of three PATH_CHALLENGEs */
    for (answered = 0; answered < 2; answered++) {
        conn = test_engine_connect();
        CU_ASSERT_FATAL(conn != NULL);
        path = xqc_test_path_challenge_validating_path(conn);
        CU_ASSERT_FATAL(path != NULL);
        xqc_test_path_challenge_resend_unanswered(conn, path, 2, data);

        memcpy(other, data[answered], sizeof(other));
        other[0] ^= 0xff;
        CU_ASSERT_EQUAL(xqc_test_path_response_recv(conn, other), XQC_OK);
        CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_VALIDATING);

        CU_ASSERT_EQUAL(xqc_test_path_response_recv(conn, data[answered]),
                        XQC_OK);
        CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_ACTIVE);
        xqc_test_path_challenge_destroy(conn, path);
    }

    /*
     * XQC_PATH_CHALLENGE_PREV_N + 1 PATH_CHALLENGEs after the first one, the
     * first one no longer matches, and each later one does
     */
    for (answered = 1; answered <= XQC_PATH_CHALLENGE_PREV_N + 1; answered++) {
        conn = test_engine_connect();
        CU_ASSERT_FATAL(conn != NULL);
        path = xqc_test_path_challenge_validating_path(conn);
        CU_ASSERT_FATAL(path != NULL);
        xqc_test_path_challenge_resend_unanswered(conn, path,
                                                  XQC_PATH_CHALLENGE_PREV_N + 1,
                                                  data);

        CU_ASSERT_EQUAL(xqc_test_path_response_recv(conn, data[0]), XQC_OK);
        CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_VALIDATING);

        CU_ASSERT_EQUAL(xqc_test_path_response_recv(conn, data[answered]),
                        XQC_OK);
        CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_ACTIVE);
        xqc_test_path_challenge_destroy(conn, path);
    }
}


/*
 * A PATH_CHALLENGE that cannot be written leaves the payload of the last one
 * sent, whose PATH_RESPONSE still validates the path.
 */
void
xqc_test_path_challenge_write_error_keeps_payload(void)
{
    unsigned char sent[XQC_PATH_CHALLENGE_DATA_LEN];

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_path_ctx_t *path = xqc_test_path_challenge_validating_path(conn);
    CU_ASSERT_FATAL(path != NULL);

    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_timer_t *timer = &send_ctl->path_timer_manager
                          .timer[XQC_TIMER_PATH_CHALLENGE];
    xqc_packet_out_t *challenge = xqc_test_path_challenge_unacked(conn, 1);
    CU_ASSERT_FATAL(challenge != NULL);
    memcpy(sent, path->path_challenge_data, sizeof(sent));

    xqc_test_path_challenge_ack(send_ctl, challenge,
                                xqc_monotonic_timestamp());
    CU_ASSERT_FATAL(timer->timer_is_set);

    /* packet header construction fails when the timer fires */
    size_t pkt_out_size = conn->pkt_out_size;
    conn->pkt_out_size = 0;
    timer->timeout_cb(XQC_TIMER_PATH_CHALLENGE, timer->expire_time,
                      timer->user_data);
    xqc_timer_unset(&send_ctl->path_timer_manager, XQC_TIMER_PATH_CHALLENGE);
    conn->pkt_out_size = pkt_out_size;

    CU_ASSERT(xqc_test_path_challenge_unacked(conn, 1) == NULL);
    CU_ASSERT_EQUAL(path->path_challenge_resends, 0);
    CU_ASSERT(memcmp(path->path_challenge_data, sent, sizeof(sent)) == 0);

    CU_ASSERT_EQUAL(xqc_test_path_response_recv(conn, sent), XQC_OK);
    CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_ACTIVE);

    xqc_test_path_challenge_destroy(conn, path);
}


/*
 * RFC 9000 Sections 8.2.1 and 8.2.3: a PATH_RESPONSE to one of the two copies
 * of an unexpanded PATH_CHALLENGE that a PTO sends validates the path, which
 * is challenged again for its MTU with a new payload, and the PATH_RESPONSE to
 * the other copy still matches. When that PATH_CHALLENGE cannot be written,
 * the payload already sent stays.
 */
void
xqc_test_new_path_mtu_challenge_keeps_payload(void)
{
    unsigned char sent[XQC_PATH_CHALLENGE_DATA_LEN];
    unsigned char other[XQC_PATH_CHALLENGE_DATA_LEN];
    xqc_connection_t *conn;
    xqc_path_ctx_t *path;
    size_t pkt_out_size;
    int queued;

    for (int write_fails = 0; write_fails <= 1; write_fails++) {
        conn = test_engine_connect();
        CU_ASSERT_FATAL(conn != NULL);
        conn->conn_type = XQC_CONN_TYPE_SERVER;
        path = xqc_test_path_challenge_validating_path(conn);
        CU_ASSERT_FATAL(path != NULL);

        /* its PATH_CHALLENGE went out unexpanded */
        path->path_challenge_unpadded = XQC_TRUE;
        memcpy(sent, path->path_challenge_data, sizeof(sent));
        queued = xqc_test_queued_path_challenges(conn);

        /* packet header construction fails for the next PATH_CHALLENGE */
        pkt_out_size = conn->pkt_out_size;
        if (write_fails) {
            conn->pkt_out_size = 0;
        }

        CU_ASSERT_EQUAL(xqc_test_path_response_recv(conn, sent), XQC_OK);
        conn->pkt_out_size = pkt_out_size;
        CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_ACTIVE);

        if (write_fails) {
            CU_ASSERT_EQUAL(xqc_test_queued_path_challenges(conn), queued);
            CU_ASSERT_EQUAL(path->path_challenge_resends, 0);
            CU_ASSERT(memcmp(path->path_challenge_data, sent,
                             sizeof(sent)) == 0);

        } else {
            CU_ASSERT_EQUAL(xqc_test_queued_path_challenges(conn),
                            queued + 1);
            CU_ASSERT(memcmp(path->path_challenge_data, sent,
                             sizeof(sent)) != 0);
        }

        CU_ASSERT_TRUE(xqc_path_challenge_data_match(path, sent));

        /* no PATH_CHALLENGE carried this payload */
        memcpy(other, sent, sizeof(other));
        other[0] ^= 0xff;
        CU_ASSERT_FALSE(xqc_path_challenge_data_match(path, other));

        xqc_test_path_challenge_destroy(conn, path);
    }
}


typedef struct xqc_rtt_case_s {
    const char     *name;
    xqc_bool_t      hsk_confirmed;
    /* the ACK arrived before the confirmation, processed after it */
    xqc_bool_t      ack_before_confirmation;
    xqc_bool_t      first_sample;
    xqc_bool_t      sample_ignored;
    uint64_t        remote_max_ack_delay_ms;
    xqc_usec_t      input_ack_delay;
    xqc_usec_t      latest_rtt;
    xqc_usec_t      pre_minrtt;
    xqc_usec_t      pre_srtt;
    xqc_usec_t      pre_rttvar;
    xqc_usec_t      expected_srtt;
    xqc_usec_t      expected_rttvar;
    xqc_usec_t      expected_minrtt;
} xqc_rtt_case_t;


static void
xqc_test_send_ctl_run_rtt_case(xqc_connection_t *conn, xqc_path_ctx_t *path,
    const xqc_rtt_case_t *tc)
{
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;

    send_ctl->ctl_conn  = conn;
    send_ctl->ctl_srtt  = tc->pre_srtt;
    send_ctl->ctl_rttvar = tc->pre_rttvar;
    send_ctl->ctl_minrtt = tc->pre_minrtt;
    send_ctl->ctl_latest_rtt = 1;
    send_ctl->ctl_first_rtt_sample_time = tc->first_sample ? 0 : 1;

    xqc_usec_t ack_recv_time = 2000000;

    if (tc->hsk_confirmed) {
        conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
        conn->handshake_confirmed_time = tc->ack_before_confirmation
                                         ? ack_recv_time + 1
                                         : ack_recv_time - 1;

    } else {
        conn->conn_flag &= ~XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
        conn->handshake_confirmed_time = 0;
    }
    conn->remote_settings.max_ack_delay = tc->remote_max_ack_delay_ms;

    xqc_usec_t latest = tc->latest_rtt;
    xqc_send_ctl_update_rtt(send_ctl, &latest, tc->input_ack_delay,
                            ack_recv_time);

    if (send_ctl->ctl_srtt != tc->expected_srtt
        || send_ctl->ctl_rttvar != tc->expected_rttvar
        || send_ctl->ctl_minrtt != tc->expected_minrtt)
    {
        fprintf(stderr,
                "case [%s] mismatch: srtt got=%llu want=%llu, "
                "rttvar got=%llu want=%llu, minrtt got=%llu want=%llu\n",
                tc->name,
                (unsigned long long) send_ctl->ctl_srtt,
                (unsigned long long) tc->expected_srtt,
                (unsigned long long) send_ctl->ctl_rttvar,
                (unsigned long long) tc->expected_rttvar,
                (unsigned long long) send_ctl->ctl_minrtt,
                (unsigned long long) tc->expected_minrtt);
    }

    CU_ASSERT(send_ctl->ctl_srtt == tc->expected_srtt);
    CU_ASSERT(send_ctl->ctl_rttvar == tc->expected_rttvar);
    CU_ASSERT(send_ctl->ctl_minrtt == tc->expected_minrtt);
    CU_ASSERT(send_ctl->ctl_latest_rtt
              == (tc->sample_ignored ? 1 : tc->latest_rtt));
}


void
xqc_test_send_ctl_update_rtt_subtracts_at_min_rtt(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_rtt_case_t tc = {
        .name = "subtracts_at_min_rtt",
        .hsk_confirmed = XQC_FALSE,
        .first_sample  = XQC_FALSE,
        .remote_max_ack_delay_ms = 100,
        .input_ack_delay = 10000,
        .latest_rtt      = 20000,
        .pre_minrtt      = 10000,
        .pre_srtt        = 20000,
        .pre_rttvar      = 1000,
        .expected_srtt   = 18750,
        .expected_rttvar = 3250,
        .expected_minrtt = 10000,
    };

    xqc_test_send_ctl_run_rtt_case(conn, conn->conn_initial_path, &tc);
    xqc_engine_destroy(conn->engine);
}


void
xqc_test_send_ctl_update_rtt_rejects_below_min_rtt(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_rtt_case_t tc = {
        .name = "rejects_below_min_rtt",
        .hsk_confirmed = XQC_TRUE,
        .first_sample  = XQC_FALSE,
        .remote_max_ack_delay_ms = 100,
        .input_ack_delay = 10000,
        .latest_rtt      = 19999,
        .pre_minrtt      = 10000,
        .pre_srtt        = 20000,
        .pre_rttvar      = 1000,
        .expected_srtt   = 19999,
        .expected_rttvar = 750,
        .expected_minrtt = 10000,
    };

    xqc_test_send_ctl_run_rtt_case(conn, conn->conn_initial_path, &tc);
    xqc_engine_destroy(conn->engine);
}


void
xqc_test_send_ctl_update_rtt_ack_delay_cap(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_path_ctx_t *path = xqc_calloc(1, sizeof(xqc_path_ctx_t));
    CU_ASSERT_FATAL(path != NULL);
    path->path_send_ctl = xqc_calloc(1, sizeof(xqc_send_ctl_t));
    CU_ASSERT_FATAL(path->path_send_ctl != NULL);

    conn->conn_initial_path = path;

    /*
     * Pre-condition: srtt=200ms, rttvar=50ms, minrtt=10ms, second-or-later
     * sample. RFC 9002 5.3: until the handshake is confirmed, ack_delay is
     * not capped, and a sample that it would take below min_rtt is ignored;
     * after confirmation it is capped by the negotiated max_ack_delay.
     */
    xqc_rtt_case_t cases[] = {
        {
            .name = "hsk_not_confirmed_large_ack_delay",
            .hsk_confirmed = XQC_FALSE,
            .first_sample  = XQC_FALSE,
            .remote_max_ack_delay_ms = 100,
            .input_ack_delay = 200000,
            .latest_rtt      = 250000,
            .pre_minrtt      = 10000,
            .pre_srtt        = 200000,
            .pre_rttvar      = 50000,
            /* not capped; adjusted = 50ms */
            .expected_srtt   = 181250,
            .expected_rttvar = 75000,
            .expected_minrtt = 10000,
        },
        {
            .name = "hsk_confirmed_large_ack_delay",
            .hsk_confirmed = XQC_TRUE,
            .first_sample  = XQC_FALSE,
            .remote_max_ack_delay_ms = 100,
            .input_ack_delay = 200000,
            .latest_rtt      = 250000,
            .pre_minrtt      = 10000,
            .pre_srtt        = 200000,
            .pre_rttvar      = 50000,
            /* ack_delay capped to negotiated 100ms; adjusted = 150ms */
            .expected_srtt   = 193750,
            .expected_rttvar = 50000,
            .expected_minrtt = 10000,
        },
        {
            .name = "hsk_not_confirmed_small_ack_delay",
            .hsk_confirmed = XQC_FALSE,
            .first_sample  = XQC_FALSE,
            .remote_max_ack_delay_ms = 100,
            .input_ack_delay = 10000,
            .latest_rtt      = 50000,
            .pre_minrtt      = 10000,
            .pre_srtt        = 200000,
            .pre_rttvar      = 50000,
            /* adjusted = 40ms */
            .expected_srtt   = 180000,
            .expected_rttvar = 77500,
            .expected_minrtt = 10000,
        },
        {
            .name = "hsk_confirmed_remote_smaller_than_default",
            .hsk_confirmed = XQC_TRUE,
            .first_sample  = XQC_FALSE,
            .remote_max_ack_delay_ms = 5,
            .input_ack_delay = 30000,
            .latest_rtt      = 50000,
            .pre_minrtt      = 10000,
            .pre_srtt        = 200000,
            .pre_rttvar      = 50000,
            /* capped to negotiated 5ms; adjusted = 45ms */
            .expected_srtt   = 180625,
            .expected_rttvar = 76250,
            .expected_minrtt = 10000,
        },
        {
            .name = "first_sample_skips_ack_delay_cap",
            .hsk_confirmed = XQC_FALSE,
            .first_sample  = XQC_TRUE,
            .remote_max_ack_delay_ms = 100,
            .input_ack_delay = 200000,
            .latest_rtt      = 50000,
            .pre_minrtt      = 0,
            .pre_srtt        = 0,
            .pre_rttvar      = 0,
            /* first sample: srtt = latest_rtt, rttvar = latest_rtt/2 */
            .expected_srtt   = 50000,
            .expected_rttvar = 25000,
            .expected_minrtt = 50000,
        },
        {
            .name = "ack_delay_zero",
            .hsk_confirmed = XQC_FALSE,
            .first_sample  = XQC_FALSE,
            .remote_max_ack_delay_ms = 100,
            .input_ack_delay = 0,
            .latest_rtt      = 50000,
            .pre_minrtt      = 10000,
            .pre_srtt        = 200000,
            .pre_rttvar      = 50000,
            /* cap path harmless; adjusted = 50ms */
            .expected_srtt   = 181250,
            .expected_rttvar = 75000,
            .expected_minrtt = 10000,
        },
        {
            .name = "plausibility_blocks_subtraction",
            .hsk_confirmed = XQC_TRUE,
            .first_sample  = XQC_FALSE,
            .remote_max_ack_delay_ms = 100,
            .input_ack_delay = 10000,
            .latest_rtt      = 12000,
            .pre_minrtt      = 11000,
            .pre_srtt        = 12000,
            .pre_rttvar      = 1000,
            /*
             * latest_rtt = 12000us is below minrtt + ack_delay = 21000us,
             * so ack_delay is not subtracted.
             */
            .expected_srtt   = 12000,
            .expected_rttvar = 750,
            .expected_minrtt = 11000,
        },
        {
            .name = "hsk_confirmed_remote_zero_cap",
            .hsk_confirmed = XQC_TRUE,
            .first_sample  = XQC_FALSE,
            .remote_max_ack_delay_ms = 0,
            .input_ack_delay = 50000,
            .latest_rtt      = 50000,
            .pre_minrtt      = 10000,
            .pre_srtt        = 200000,
            .pre_rttvar      = 50000,
            /* cap to 0 forces ack_delay to 0; adjusted = 50ms */
            .expected_srtt   = 181250,
            .expected_rttvar = 75000,
            .expected_minrtt = 10000,
        },
        {
            .name = "hsk_not_confirmed_ignores_below_min_rtt",
            .hsk_confirmed = XQC_FALSE,
            .first_sample  = XQC_FALSE,
            .sample_ignored = XQC_TRUE,
            .remote_max_ack_delay_ms = 100,
            .input_ack_delay = 10000,
            .latest_rtt      = 12000,
            .pre_minrtt      = 11000,
            .pre_srtt        = 12000,
            .pre_rttvar      = 1000,
            /* 12000us - 10000us < minrtt: the sample is ignored */
            .expected_srtt   = 12000,
            .expected_rttvar = 1000,
            .expected_minrtt = 11000,
        },
        {
            /*
             * A server reads the 1-RTT packet carrying the ACK of its
             * 0.5-RTT data only once the client's Finished confirms the
             * handshake. The client could not decrypt that data for 7.5 s
             * of handshake retransmissions and said so in ack_delay.
             */
            .name = "ack_arrived_before_confirmation",
            .hsk_confirmed = XQC_TRUE,
            .ack_before_confirmation = XQC_TRUE,
            .first_sample  = XQC_FALSE,
            .remote_max_ack_delay_ms = 25,
            .input_ack_delay = 7517152,
            .latest_rtt      = 7531191,
            .pre_minrtt      = 8385,
            .pre_srtt        = 8385,
            .pre_rttvar      = 4192,
            /* not capped; adjusted = 14039us */
            .expected_srtt   = 9091,
            .expected_rttvar = 4557,
            .expected_minrtt = 8385,
        },
        {
            .name = "ack_arrived_after_confirmation",
            .hsk_confirmed = XQC_TRUE,
            .first_sample  = XQC_FALSE,
            .remote_max_ack_delay_ms = 25,
            .input_ack_delay = 7517152,
            .latest_rtt      = 7531191,
            .pre_minrtt      = 8385,
            .pre_srtt        = 8385,
            .pre_rttvar      = 4192,
            /* capped to 25ms; adjusted = 7506191us */
            .expected_srtt   = 945610,
            .expected_rttvar = 1877595,
            .expected_minrtt = 8385,
        },
    };

    size_t n = sizeof(cases) / sizeof(cases[0]);
    for (size_t i = 0; i < n; i++) {
        xqc_test_send_ctl_run_rtt_case(conn, path, &cases[i]);
    }

    xqc_engine_destroy(conn->engine);
    xqc_free(path->path_send_ctl);
    xqc_free(path);
}


/*
 * Issue #739 regression tests.
 *
 * Pre-fix, xqc_send_ctl_detect_lost only reset cwnd on persistent
 * congestion; min_rtt/srtt/rttvar were left at their pre-disruption
 * values. After a major path event that triggers persistent
 * congestion, the stale (smaller) srtt and rttvar made every
 * downstream PTO and persistent-congestion duration computation use
 * RTT that no longer reflects the path, repeatedly mis-triggering
 * loss detection. RFC 9002 5.2 SHOULD reset min_rtt to the newest
 * sample; ngtcp2 (lib/ngtcp2_rtb.c persistent_congestion path)
 * additionally resets srtt/rttvar to initial and clears the
 * first-sample timestamp so the next sample re-seeds the estimator.
 *
 * The fix in xqc_send_ctl_detect_lost performs exactly that reset.
 * These tests pin its observable effects and guard against
 * regressions in two directions:
 *   - that the reset is *not* applied to ordinary loss
 *   - that the early-return guard for "no RTT sample yet" still
 *     short-circuits before any reset can fire
 */


/*
 * Seed a single in-flight, ack-eliciting packet on the connection's
 * initial path. po_sent_time/pkt_num are caller-supplied so the
 * caller controls the persistent-congestion duration arithmetic.
 *
 * po_used_size is left at 0 so xqc_send_ctl_decrease_inflight is a
 * no-op on inflight bookkeeping; we only need the packet to be on
 * the unacked list and on the right path so detect_lost picks it up.
 */
static xqc_packet_out_t *
xqc_test_send_ctl_seed_lost_packet(xqc_connection_t *conn,
    xqc_packet_number_t pkt_num, xqc_usec_t po_sent_time)
{
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;

    xqc_packet_out_t *po = xqc_packet_out_get(sq);
    if (po == NULL) {
        return NULL;
    }

    po->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    po->po_pkt.pkt_pns  = XQC_PNS_APP_DATA;
    po->po_pkt.pkt_num  = pkt_num;
    po->po_path_id      = send_ctl->ctl_path->path_id;
    po->po_sent_time    = po_sent_time;
    po->po_flag         = XQC_POF_IN_FLIGHT;
    /* PING is ack-eliciting and is not in XQC_NEED_REPAIR. */
    po->po_frame_types  = XQC_FRAME_BIT_PING;
    po->po_used_size    = 0;

    xqc_send_queue_insert_unacked(po, &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);
    return po;
}


void
xqc_test_send_ctl_granularity_marks_at_boundary(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);

    send_ctl->ctl_srtt = 0;
    send_ctl->ctl_latest_rtt = 0;
    send_ctl->ctl_largest_acked[XQC_PNS_APP_DATA] = 100;
    send_ctl->ctl_reordering_packet_threshold = XQC_kPacketThreshold;

    xqc_packet_out_t *po = xqc_test_send_ctl_seed_lost_packet(conn, 99, 1);
    CU_ASSERT_FATAL(po != NULL);

    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue,
                             XQC_PNS_APP_DATA, 1001);

    CU_ASSERT_EQUAL(conn->detected_loss_cnt, 1);
    CU_ASSERT_EQUAL(send_ctl->sampler.loss, 1);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_send_ctl_granularity_defers_before_boundary(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);

    send_ctl->ctl_srtt = 0;
    send_ctl->ctl_latest_rtt = 0;
    send_ctl->ctl_largest_acked[XQC_PNS_APP_DATA] = 100;
    send_ctl->ctl_reordering_packet_threshold = XQC_kPacketThreshold;

    xqc_packet_out_t *po = xqc_test_send_ctl_seed_lost_packet(conn, 99, 1);
    CU_ASSERT_FATAL(po != NULL);

    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue,
                             XQC_PNS_APP_DATA, 1000);

    CU_ASSERT_EQUAL(conn->detected_loss_cnt, 0);
    CU_ASSERT_EQUAL(send_ctl->sampler.loss, 0);
    CU_ASSERT_EQUAL(send_ctl->ctl_loss_time[XQC_PNS_APP_DATA], 1001);

    xqc_engine_destroy(conn->engine);
}


/*
 * RFC 9002 Appendix A.10: a packet is lost by time once loss_delay has
 * passed since it was sent, also with a clock that started less than
 * loss_delay ago (loss_delay is kGranularity, 1 ms, here).
 */
static void
xqc_test_send_ctl_small_clock_case(xqc_usec_t now, uint64_t expected_lost,
                                   xqc_usec_t expected_loss_time)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    send_ctl->ctl_srtt = 0;
    send_ctl->ctl_latest_rtt = 0;
    send_ctl->ctl_largest_acked[XQC_PNS_APP_DATA] = 100;
    send_ctl->ctl_reordering_packet_threshold = XQC_kPacketThreshold;

    xqc_packet_out_t *po = xqc_test_send_ctl_seed_lost_packet(conn, 99, 0);
    CU_ASSERT_FATAL(po != NULL);

    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue, XQC_PNS_APP_DATA,
                             now);

    CU_ASSERT_EQUAL(conn->detected_loss_cnt, expected_lost);
    CU_ASSERT_EQUAL(send_ctl->ctl_loss_time[XQC_PNS_APP_DATA],
                    expected_loss_time);

    xqc_engine_destroy(conn->engine);
}

/* sent at 0, 1 ms ago: lost */
void
xqc_test_send_ctl_small_clock_marks_at_loss_delay(void)
{
    xqc_test_send_ctl_small_clock_case(1000, 1, 0);
}

/* sent at 0, 0.5 ms ago: not lost yet, the loss timer waits for 1 ms */
void
xqc_test_send_ctl_small_clock_defers_before_loss_delay(void)
{
    xqc_test_send_ctl_small_clock_case(500, 0, 1000);
}

/*
 * A clock that goes backwards, as gettimeofday() does when the system time
 * is stepped back: a packet acknowledged before the time it was sent gives
 * no RTT sample (RFC 9002 Section 5.1 measures ack_time - send_time).
 */
static void
xqc_test_send_ctl_ack_case(xqc_usec_t sent_time, xqc_usec_t ack_time,
                           xqc_usec_t expected_srtt, xqc_usec_t expected_latest)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_pn_ctl_t   *pn_ctl = conn->conn_initial_path->path_pn_ctl;
    xqc_ack_info_t  ack_info;

    send_ctl->ctl_srtt = 100000;
    send_ctl->ctl_rttvar = 50000;
    send_ctl->ctl_minrtt = 80000;
    send_ctl->ctl_latest_rtt = 90000;
    send_ctl->ctl_first_rtt_sample_time = 1;

    xqc_packet_out_t *po
        = xqc_test_send_ctl_seed_lost_packet(conn, 5, sent_time);
    CU_ASSERT_FATAL(po != NULL);
    pn_ctl->ctl_largest_sent[XQC_PNS_APP_DATA] = 5;

    memset(&ack_info, 0, sizeof(ack_info));
    ack_info.pns = XQC_PNS_APP_DATA;
    ack_info.n_ranges = 1;
    ack_info.ranges[0].low = 5;
    ack_info.ranges[0].high = 5;
    ack_info.largest_acked = 5;
    CU_ASSERT_EQUAL(xqc_send_ctl_on_ack_received(send_ctl, pn_ctl,
                                                 conn->conn_send_queue,
                                                 &ack_info, ack_time, XQC_TRUE),
                    XQC_OK);

    CU_ASSERT_EQUAL(send_ctl->ctl_largest_acked[XQC_PNS_APP_DATA], 5);
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, expected_srtt);
    CU_ASSERT_EQUAL(send_ctl->ctl_latest_rtt, expected_latest);

    xqc_engine_destroy(conn->engine);
}

/* acknowledged 60 ms after it was sent: srtt = 7/8 * 100 + 1/8 * 60 ms */
void
xqc_test_send_ctl_rtt_sample(void)
{
    xqc_test_send_ctl_ack_case(1000000000, 1000060000, 95000, 60000);
}

/* acknowledged at a time 1 s before it was sent: the estimate is kept */
void
xqc_test_send_ctl_rtt_clock_backwards(void)
{
    xqc_test_send_ctl_ack_case(1000000000, 999000000, 100000, 90000);
}

/*
 * RFC 9002 Section 7.6: persistent congestion needs the lost packets to
 * span the persistent congestion duration; with the clock gone back before
 * the time the lost packet was sent, no time has elapsed.
 */
void
xqc_test_send_ctl_persistent_congestion_clock_backwards(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    conn->remote_settings.max_ack_delay = 25;

    /* srtt 10 ms, rttvar 2 ms, pto_count 2, largest acknowledged 10 */
    send_ctl->ctl_srtt = 10000;
    send_ctl->ctl_rttvar = 2000;
    send_ctl->ctl_minrtt = 8000;
    send_ctl->ctl_latest_rtt = 10000;
    send_ctl->ctl_first_rtt_sample_time = 1;
    send_ctl->ctl_pto_count = 2;
    send_ctl->ctl_largest_acked[XQC_PNS_APP_DATA] = 10;

    /* lost by the packet threshold, at a time before it was sent */
    xqc_packet_out_t *po
        = xqc_test_send_ctl_seed_lost_packet(conn, 1, 1000000000);
    CU_ASSERT_FATAL(po != NULL);
    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue, XQC_PNS_APP_DATA,
                             999999999);

    CU_ASSERT_EQUAL(conn->detected_loss_cnt, 1);
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, 10000);
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, 8000);
    CU_ASSERT(send_ctl->ctl_first_rtt_sample_time != 0);

    xqc_engine_destroy(conn->engine);
}

/*
 * RFC 9000 Section 13.2.5: the ACK Delay is the time since the largest
 * acknowledged packet was received; 0 when the clock went back since.
 */
static void
xqc_test_ack_delay_case(xqc_usec_t now, xqc_usec_t recv_time,
                        xqc_usec_t expected_delay)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_recv_record_t   record;
    xqc_packet_in_t     packet_in;
    xqc_ack_info_t      ack_info;
    xqc_packet_number_t largest = 0;
    int                 has_gap = 0;

    memset(&record, 0, sizeof(record));
    xqc_init_list_head(&record.list_head);
    xqc_recv_record_add(&record, 5);

    xqc_packet_out_t *po = xqc_packet_out_get(conn->conn_send_queue);
    CU_ASSERT_FATAL(po != NULL);
    po->po_pkt.pkt_pns = XQC_PNS_APP_DATA;

    ssize_t len = xqc_gen_ack_frame(conn, po, now, 3, &record, recv_time,
                                    &has_gap, &largest);
    CU_ASSERT_FATAL(len > 0);

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pos = po->po_buf;
    packet_in.last = po->po_buf + len;
    packet_in.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    memset(&ack_info, 0, sizeof(ack_info));
    conn->remote_settings.ack_delay_exponent = 3;
    CU_ASSERT_EQUAL(xqc_parse_ack_frame(&packet_in, conn, &ack_info), XQC_OK);
    CU_ASSERT_EQUAL(ack_info.largest_acked, 5);
    CU_ASSERT_EQUAL(ack_info.ack_delay, expected_delay);

    xqc_recv_record_destroy(&record);
    xqc_send_queue_insert_free(po, &conn->conn_send_queue->sndq_free_packets,
                               conn->conn_send_queue);
    xqc_engine_destroy(conn->engine);
}

/* acknowledged 8 ms after receipt */
void
xqc_test_ack_delay(void)
{
    xqc_test_ack_delay_case(1008000, 1000000, 8000);
}

/* acknowledged at a time 1 s before receipt */
void
xqc_test_ack_delay_clock_backwards(void)
{
    xqc_test_ack_delay_case(1000000, 2000000, 0);
}

/*
 * Build a send_ctl state in which packets lost over a long enough period
 * establish persistent congestion (RFC 9002 7.6.2):
 *   - an RTT sample and a confirmed handshake at 1 us, before our packets
 *   - srtt/rttvar small so duration is bounded and easy to exceed
 *   - largest_acked[APP_DATA] >= our packets' pkt_num so the loop
 *     considers them
 */
static void
xqc_test_send_ctl_arm_pc_state(xqc_send_ctl_t *send_ctl,
    xqc_usec_t srtt, xqc_usec_t rttvar, xqc_usec_t minrtt,
    xqc_packet_number_t largest_acked)
{
    send_ctl->ctl_conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    send_ctl->ctl_conn->handshake_confirmed_time = 1;
    send_ctl->ctl_srtt    = srtt;
    send_ctl->ctl_rttvar  = rttvar;
    send_ctl->ctl_minrtt  = minrtt;
    send_ctl->ctl_latest_rtt = srtt;
    send_ctl->ctl_first_rtt_sample_time = 1;
    send_ctl->ctl_largest_acked[XQC_PNS_APP_DATA] = largest_acked;
}


void
xqc_test_send_ctl_persistent_congestion_resets_rtt(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);
    CU_ASSERT_FATAL(send_ctl->ctl_cong_callback != NULL);
    CU_ASSERT_FATAL(send_ctl->ctl_cong_callback->xqc_cong_ctl_reset_cwnd != NULL);
    CU_ASSERT_FATAL(send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd != NULL);

    /* initial_rtt is the post-reset srtt; assert it is non-zero so the
     * test does not silently accept an unintended 0/0 outcome. */
    CU_ASSERT_FATAL(conn->conn_settings.initial_rtt > 0);
    conn->remote_settings.max_ack_delay = 25; /* ms */

    /* Pin RTT estimator at a small, converged value. With srtt=10ms,
     * rttvar=2ms, max_ack_delay=25ms, the persistent-congestion
     * duration is (10 + max(8,2) + 25)ms * 3 = 129ms. Two packets
     * sent 200ms apart and lost, with none acknowledged in between,
     * go well past the 129ms threshold. */
    xqc_test_send_ctl_arm_pc_state(send_ctl,
                                   /* srtt   */ 10000,
                                   /* rttvar */  2000,
                                   /* minrtt */  8000,
                                   /* largest_acked */ 2);

    CU_ASSERT_FATAL(xqc_test_send_ctl_seed_lost_packet(conn, 1, 2) != NULL);
    CU_ASSERT_FATAL(xqc_test_send_ctl_seed_lost_packet(conn, 2, 200002)
                    != NULL);

    uint64_t cwnd_before = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(
        send_ctl->ctl_cong);
    /* Cubic default init_cwnd = 10*MSS, which must exceed min_cwnd (4*MSS).
     * If this invariant ever flips, the cwnd-reset assertion below would
     * become a tautology, so guard it explicitly. */
    CU_ASSERT_FATAL(cwnd_before > 0);

    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue,
                             XQC_PNS_APP_DATA, 1000000);

    /* min_rtt resets to the xquic sentinel (XQC_MAX_UINT32_VALUE), not
     * UINT64_MAX, to stay consistent with xqc_send_ctl_create. */
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, XQC_MAX_UINT32_VALUE);
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, conn->conn_settings.initial_rtt);
    CU_ASSERT_EQUAL(send_ctl->ctl_rttvar, conn->conn_settings.initial_rtt / 2);
    CU_ASSERT_EQUAL(send_ctl->ctl_first_rtt_sample_time, 0);

    uint64_t cwnd_after = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(
        send_ctl->ctl_cong);
    /* Cubic reset_cwnd collapses cwnd to min_cwnd; cubic_init sets
     * cwnd = init_cwnd > min_cwnd. So cwnd must strictly shrink. */
    CU_ASSERT(cwnd_after < cwnd_before);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_send_ctl_persistent_congestion_rtt_reseeds_from_new_sample(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);
    CU_ASSERT_FATAL(conn->conn_settings.initial_rtt > 0);
    conn->remote_settings.max_ack_delay = 25;

    /* Drive the persistent-congestion path identically to Test A so the
     * state on entry to update_rtt is exactly what the fix produces. */
    xqc_test_send_ctl_arm_pc_state(send_ctl, 10000, 2000, 8000, 2);
    CU_ASSERT_FATAL(xqc_test_send_ctl_seed_lost_packet(conn, 1, 2) != NULL);
    CU_ASSERT_FATAL(xqc_test_send_ctl_seed_lost_packet(conn, 2, 200002)
                    != NULL);
    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue,
                             XQC_PNS_APP_DATA, 1000000);

    CU_ASSERT_FATAL(send_ctl->ctl_first_rtt_sample_time == 0);

    /* Inject a new RTT sample that is orders of magnitude larger than
     * the pre-reset estimator (8ms minrtt -> 300ms latest_rtt). Without
     * the first_rtt_sample_time clear, the existing min(latest, minrtt)
     * code in update_rtt would have left minrtt pegged at 8ms — the
     * exact bug. With the clear, the first-sample branch takes the
     * value directly. */
    xqc_usec_t latest = 300000;
    xqc_send_ctl_update_rtt(send_ctl, &latest, 0, 1000000);

    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, 300000);
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt,   300000);
    CU_ASSERT_EQUAL(send_ctl->ctl_rttvar, 150000);
    CU_ASSERT(send_ctl->ctl_first_rtt_sample_time != 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_send_ctl_single_loss_does_not_reset_rtt(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);
    conn->remote_settings.max_ack_delay = 25;

    /* Same RTT state as Test A, and two PTOs, but a single packet
     * lost, sent ~1s before the loss is detected: persistent
     * congestion takes two lost packets (RFC 9002 7.6.2), whatever
     * the time since the last one was sent or the PTO count. The
     * packet is still marked lost (single loss), but the RTT estimator
     * must remain untouched. */
    xqc_test_send_ctl_arm_pc_state(send_ctl, 10000, 2000, 8000, 1);
    send_ctl->ctl_pto_count = 2;

    xqc_packet_out_t *po = xqc_test_send_ctl_seed_lost_packet(conn, 1, 2);
    CU_ASSERT_FATAL(po != NULL);

    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue,
                             XQC_PNS_APP_DATA, 1000000);

    /* All four RTT fields must equal their pre-call values. */
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt,   10000);
    CU_ASSERT_EQUAL(send_ctl->ctl_rttvar,  2000);
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt,  8000);
    CU_ASSERT(send_ctl->ctl_first_rtt_sample_time != 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_send_ctl_persistent_congestion_no_rtt_sample_early_return(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);
    conn->remote_settings.max_ack_delay = 25;

    /* Arm a state where the duration check WOULD pass if reached, then
     * clear first_rtt_sample_time so the guard at the top of the
     * OnPacketsLost block returns before the persistent-congestion
     * branch can fire. This pins existing behavior: the fix must not
     * change what happens before RTT has been measured. */
    xqc_test_send_ctl_arm_pc_state(send_ctl, 10000, 2000, 8000, 2);
    send_ctl->ctl_first_rtt_sample_time = 0;

    CU_ASSERT_FATAL(xqc_test_send_ctl_seed_lost_packet(conn, 1, 2) != NULL);
    CU_ASSERT_FATAL(xqc_test_send_ctl_seed_lost_packet(conn, 2, 200002)
                    != NULL);

    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue,
                             XQC_PNS_APP_DATA, 1000000);

    /* No mutation, including first_rtt_sample_time itself. */
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt,   10000);
    CU_ASSERT_EQUAL(send_ctl->ctl_rttvar,  2000);
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt,  8000);
    CU_ASSERT_EQUAL(send_ctl->ctl_first_rtt_sample_time, 0);

    xqc_engine_destroy(conn->engine);
}


/*
 * RFC 9002 7.6.2: persistent congestion takes two lost ack-eliciting
 * packets sent after an RTT sample, with no packet acknowledged in
 * between, over longer than the duration of 7.6.1. Most tests below drive
 * the example of RFC 9002 7.6.3 through the peer's ACKs, one time unit
 * being 10 ms: srtt 10 ms, rttvar 1 ms and the peer's max_ack_delay 6 ms
 * give 10 + 4 + 6 = 20 ms, and a duration of 60 ms. The handshake is
 * confirmed and the RTT sampled before t0.
 */
#define XQC_TEST_PC_T0          1000000

/* ms milliseconds after t0 */
#define xqc_test_pc_ms(ms)      (XQC_TEST_PC_T0 + (xqc_usec_t) (ms) * 1000)

static void
xqc_test_pc_setup(xqc_path_ctx_t *path)
{
    xqc_connection_t *conn = path->parent_conn;
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;

    conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    conn->handshake_confirmed_time = XQC_TEST_PC_T0 - 2;
    conn->remote_settings.max_ack_delay = 6;
    send_ctl->ctl_srtt = 10000;
    send_ctl->ctl_rttvar = 1000;
    send_ctl->ctl_minrtt = 10000;
    send_ctl->ctl_latest_rtt = 10000;
    send_ctl->ctl_first_rtt_sample_time = XQC_TEST_PC_T0 - 1;
}


/* an ack-eliciting packet sent on the path ms milliseconds after t0 */
static void
xqc_test_pc_send(xqc_path_ctx_t *path, xqc_packet_number_t pkt_num,
    xqc_usec_t ms)
{
    xqc_connection_t *conn = path->parent_conn;
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_packet_out_t *po = xqc_packet_out_get(sq);

    CU_ASSERT_FATAL(po != NULL);
    po->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    po->po_pkt.pkt_pns  = XQC_PNS_APP_DATA;
    po->po_pkt.pkt_num  = pkt_num;
    po->po_path_id      = path->path_id;
    po->po_sent_time    = xqc_test_pc_ms(ms);
    po->po_frame_types  = XQC_FRAME_BIT_PING;
    po->po_used_size    = 100;

    xqc_send_queue_insert_unacked(po,
        &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);
    xqc_send_ctl_increase_inflight(conn, po);
    path->path_pn_ctl->ctl_largest_sent[XQC_PNS_APP_DATA] = pkt_num;
}


/*
 * The peer acknowledges the ranges, highest first, ms milliseconds after
 * t0. They give no RTT sample, as if they came on another path, so that
 * the duration stays 60 ms.
 */
static void
xqc_test_pc_ack(xqc_path_ctx_t *path, xqc_usec_t ms,
    const xqc_pktno_range_t *ranges, unsigned n_ranges)
{
    xqc_ack_info_t ack_info;

    memset(&ack_info, 0, sizeof(ack_info));
    ack_info.pns = XQC_PNS_APP_DATA;
    ack_info.path_id = path->path_id;
    ack_info.n_ranges = n_ranges;
    memcpy(ack_info.ranges, ranges, n_ranges * sizeof(ranges[0]));
    ack_info.largest_acked = ranges[0].high;

    CU_ASSERT_EQUAL(xqc_send_ctl_on_ack_received(path->path_send_ctl,
                        path->path_pn_ctl, path->parent_conn->conn_send_queue,
                        &ack_info, xqc_test_pc_ms(ms), XQC_FALSE),
                    XQC_OK);
}


/* persistent congestion resets the RTT estimator of the path */
static xqc_bool_t
xqc_test_pc_declared(xqc_path_ctx_t *path)
{
    return path->path_send_ctl->ctl_first_rtt_sample_time == 0
           && path->path_send_ctl->ctl_srtt
              == path->parent_conn->conn_settings.initial_rtt;
}


/*
 * Table 1 of RFC 9002 7.6.3 on the path: packet 1 acknowledged at 12 ms,
 * packets 2 to 7 every 10 ms, 8 at 80 ms and 9 at 120 ms (PTOs 1 and 2),
 * then the ACK of packet 9, and of packet 5 too if ack_5, at ack_ms. The
 * packets in between are declared lost; whether that establishes
 * persistent congestion is returned.
 */
static xqc_bool_t
xqc_test_pc_example(xqc_path_ctx_t *path, xqc_usec_t ack_ms,
    xqc_bool_t ack_5)
{
    xqc_connection_t *conn = path->parent_conn;
    xqc_pktno_range_t ack_1[] = {{.low = 1, .high = 1}};
    xqc_pktno_range_t ack_9[] = {{.low = 9, .high = 9},
                                 {.low = 5, .high = 5}};
    uint64_t lost = conn->detected_loss_cnt;

    xqc_test_pc_send(path, 1, 0);
    xqc_test_pc_send(path, 2, 10);
    xqc_test_pc_ack(path, 12, ack_1, 1);
    for (xqc_packet_number_t pn = 3; pn <= 7; pn++) {
        xqc_test_pc_send(path, pn, (pn - 1) * 10);
    }
    xqc_test_pc_send(path, 8, 80);
    xqc_test_pc_send(path, 9, 120);
    path->path_send_ctl->ctl_pto_count = 2;

    xqc_test_pc_ack(path, ack_ms, ack_9, ack_5 ? 2 : 1);
    CU_ASSERT_EQUAL(conn->detected_loss_cnt, lost + (ack_5 ? 6 : 7));

    return xqc_test_pc_declared(path);
}


/*
 * Packets 2 and 3, sent 990 ms apart, are lost by the time threshold when
 * packet 4, sent at 1100 ms, is acknowledged at 1110 ms: persistent
 * congestion. same_path decides whether the ACK gives an RTT sample.
 */
static void
xqc_test_pc_lost_then_ack_4(xqc_path_ctx_t *path, xqc_bool_t same_path)
{
    xqc_connection_t *conn = path->parent_conn;
    xqc_pktno_range_t ack_1[] = {{.low = 1, .high = 1}};
    xqc_pktno_range_t ack_4[] = {{.low = 4, .high = 4}};
    xqc_ack_info_t ack_info;

    xqc_test_pc_setup(path);
    CU_ASSERT_FATAL(conn->conn_settings.initial_rtt != 10000);

    xqc_test_pc_send(path, 1, 0);
    xqc_test_pc_ack(path, 12, ack_1, 1);
    xqc_test_pc_send(path, 2, 10);
    xqc_test_pc_send(path, 3, 1000);
    xqc_test_pc_send(path, 4, 1100);

    memset(&ack_info, 0, sizeof(ack_info));
    ack_info.pns = XQC_PNS_APP_DATA;
    ack_info.path_id = path->path_id;
    ack_info.n_ranges = 1;
    memcpy(ack_info.ranges, ack_4, sizeof(ack_4));
    ack_info.largest_acked = 4;
    CU_ASSERT_EQUAL(xqc_send_ctl_on_ack_received(path->path_send_ctl,
                        path->path_pn_ctl, conn->conn_send_queue, &ack_info,
                        xqc_test_pc_ms(1110), same_path),
                    XQC_OK);

    /* persistent congestion collapsed the window */
    CU_ASSERT_EQUAL(path->path_send_ctl->ctl_max_bytes_in_flight, 0);
}


/*
 * RFC 9002 5.2: the ACK that establishes persistent congestion also gives
 * an RTT sample on the path; the estimator starts again from that sample,
 * not from the initial RTT.
 */
void
xqc_test_send_ctl_pc_keeps_rtt_sample_of_the_ack(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;

    xqc_test_pc_lost_then_ack_4(conn->conn_initial_path, XQC_TRUE);

    /* the 10 ms sample of this ACK */
    CU_ASSERT(send_ctl->ctl_first_rtt_sample_time != 0);
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, 10000);
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, 10000);
    CU_ASSERT_EQUAL(send_ctl->ctl_rttvar, 5000);

    xqc_engine_destroy(conn->engine);
}


/*
 * The same ACK on another path gives no RTT sample: nothing is seeded, and
 * the path keeps the initial RTT until one of its packets is acknowledged.
 */
void
xqc_test_send_ctl_pc_without_rtt_sample_keeps_initial_rtt(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;

    xqc_test_pc_lost_then_ack_4(conn->conn_initial_path, XQC_FALSE);

    CU_ASSERT_EQUAL(send_ctl->ctl_first_rtt_sample_time, 0);
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, conn->conn_settings.initial_rtt);
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, XQC_MAX_UINT32_VALUE);

    xqc_engine_destroy(conn->engine);
}


/*
 * Happy path, as in RFC 9002 7.6.3: packets 2 to 8, sent over 70 ms, are
 * declared lost by the ACK of packet 9, with none acknowledged in between.
 * The ACK comes 2 ms after packet 9 was sent: the time since packet 8 was
 * sent, 42 ms, plays no role.
 */
void
xqc_test_send_ctl_pc_rfc9002_example(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_path_ctx_t *path = conn->conn_initial_path;
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;

    xqc_test_pc_setup(path);

    /* the period must exceed the duration */
    CU_ASSERT(!xqc_send_ctl_in_persistent_congestion(send_ctl, 60000));
    CU_ASSERT(xqc_send_ctl_in_persistent_congestion(send_ctl, 60001));

    CU_ASSERT(xqc_test_pc_example(path, 122, XQC_FALSE));
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, XQC_MAX_UINT32_VALUE);
    CU_ASSERT_EQUAL(send_ctl->ctl_rttvar,
                    conn->conn_settings.initial_rtt / 2);

    xqc_engine_destroy(conn->engine);
}


/*
 * RFC 9002 7.6.2: "none of the packets sent between the send times of
 * these two packets are acknowledged". The ACK of packet 9 comes at 150 ms,
 * 70 ms after packet 8 was sent, but a packet sent at 40 ms was
 * acknowledged: the lost packets make two periods, of 20 and 30 ms. The
 * acknowledged packet is packet 5, acknowledged with packet 9, or an
 * ACK-only packet, acknowledged on its own and no longer reported with
 * packet 9.
 */
void
xqc_test_send_ctl_pc_acked_in_between(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_path_ctx_t *path = conn->conn_initial_path;

    xqc_test_pc_setup(path);
    CU_ASSERT(!xqc_test_pc_example(path, 150, XQC_TRUE));
    CU_ASSERT_EQUAL(path->path_send_ctl->ctl_srtt, 10000);
    xqc_engine_destroy(conn->engine);

    conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    path = conn->conn_initial_path;
    xqc_test_pc_setup(path);

    xqc_pktno_range_t ack_1[] = {{.low = 1, .high = 1}};
    xqc_pktno_range_t ack_5[] = {{.low = 5, .high = 5}};
    xqc_pktno_range_t ack_9[] = {{.low = 9, .high = 9}};
    uint64_t lost = conn->detected_loss_cnt;

    xqc_test_pc_send(path, 1, 0);
    xqc_test_pc_send(path, 2, 10);
    xqc_test_pc_ack(path, 12, ack_1, 1);
    xqc_test_pc_send(path, 3, 20);
    xqc_test_pc_send(path, 4, 30);
    /* packet 5 is ACK-only: it does not enter the unacked list */
    path->path_pn_ctl->ctl_largest_sent[XQC_PNS_APP_DATA] = 5;
    xqc_test_pc_ack(path, 45, ack_5, 1);
    xqc_test_pc_send(path, 6, 50);
    xqc_test_pc_send(path, 7, 60);
    xqc_test_pc_send(path, 8, 80);
    xqc_test_pc_send(path, 9, 120);
    path->path_send_ctl->ctl_pto_count = 2;
    xqc_test_pc_ack(path, 150, ack_9, 1);

    CU_ASSERT_EQUAL(conn->detected_loss_cnt, lost + 6);
    CU_ASSERT(!xqc_test_pc_declared(path));
    CU_ASSERT_EQUAL(path->path_send_ctl->ctl_srtt, 10000);
    xqc_engine_destroy(conn->engine);
}


/*
 * RFC 9002 7.6.2: "a prior RTT sample existed when these two packets were
 * sent". Before the handshake is confirmed, max_ack_delay does not bound
 * the peer's ACK delays (RFC 9002 5.3), and the duration counts on it:
 * packets sent before do not count either. With the first RTT sample or
 * the confirmation at 25 ms, the packets lost from 30 ms on make a period
 * of 50 ms; without the confirmation, none counts.
 */
void
xqc_test_send_ctl_pc_needs_sample_and_confirmation(void)
{
    for (int i = 0; i < 4; i++) {
        xqc_connection_t *conn = test_engine_connect();
        CU_ASSERT_FATAL(conn != NULL);
        xqc_path_ctx_t *path = conn->conn_initial_path;

        xqc_test_pc_setup(path);
        if (i == 1) {
            path->path_send_ctl->ctl_first_rtt_sample_time =
                xqc_test_pc_ms(25);

        } else if (i == 2) {
            conn->handshake_confirmed_time = xqc_test_pc_ms(25);

        } else if (i == 3) {
            conn->conn_flag &= ~XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
        }

        /* i == 0: both before t0, the period is 70 ms */
        CU_ASSERT_EQUAL(xqc_test_pc_example(path, 150, XQC_FALSE), i == 0);
        xqc_engine_destroy(conn->engine);
    }
}


/*
 * A failure of case 727 (stream_reassembly_cap_happy): the server's ACK
 * declared lost six packets sent within 2.1 ms, the last one 449 ms
 * before, after two PTOs, with srtt 1.8 ms and rttvar 0.9 ms. That is
 * no persistent congestion: the duration is (1835 + 4 * 933 + 25000) * 3
 * = 91.7 ms, and the period 2.1 ms. Taking the time since the last lost
 * packet was sent reset the RTT estimate to 250 ms and its PTO backed off
 * past the client's idle timeout.
 */
void
xqc_test_send_ctl_pc_lost_close_together(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_packet_number_t pn[] = {2010, 2026, 2034, 2036, 2045, 2047};
    xqc_usec_t sent[] = {0, 1076, 1358, 1424, 2063, 2127};
    uint64_t lost = conn->detected_loss_cnt;

    conn->remote_settings.max_ack_delay = 25;
    xqc_test_send_ctl_arm_pc_state(send_ctl, 1835, 933, 204, 2056);
    send_ctl->ctl_pto_count = 2;
    for (int i = 0; i < 6; i++) {
        CU_ASSERT_FATAL(xqc_test_send_ctl_seed_lost_packet(conn, pn[i],
                            XQC_TEST_PC_T0 + sent[i]) != NULL);
    }

    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue,
                             XQC_PNS_APP_DATA, XQC_TEST_PC_T0 + 451425);

    CU_ASSERT_EQUAL(conn->detected_loss_cnt, lost + 6);
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, 1835);
    CU_ASSERT_EQUAL(send_ctl->ctl_rttvar, 933);
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, 204);
    CU_ASSERT(send_ctl->ctl_first_rtt_sample_time != 0);

    xqc_engine_destroy(conn->engine);
}


/* xqc_timer.c has no public prototype for the loss detection callback */
void xqc_timer_loss_detection_timeout(xqc_timer_type_t type, xqc_usec_t now,
    void *user_data);

/*
 * The other caller of xqc_send_ctl_detect_lost: the loss timer declares
 * lost the packets that an ACK left to the time threshold. It looks at the
 * period over which they were sent too, not at the time since: firing
 * late, 500 ms after packets sent 1 ms apart, it finds no persistent
 * congestion, whatever the PTO count.
 */
void
xqc_test_send_ctl_pc_loss_timer(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_path_ctx_t *path = conn->conn_initial_path;
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_pktno_range_t ack_4[] = {{.low = 4, .high = 4}};
    uint64_t lost = conn->detected_loss_cnt;

    xqc_test_pc_setup(path);
    for (xqc_packet_number_t pn = 1; pn <= 4; pn++) {
        xqc_test_pc_send(path, pn, pn - 1);
    }

    /* packet 1 is lost by the packet threshold, 2 and 3 not yet */
    xqc_test_pc_ack(path, 5, ack_4, 1);
    CU_ASSERT_EQUAL(conn->detected_loss_cnt, lost + 1);
    CU_ASSERT(send_ctl->ctl_loss_time[XQC_PNS_APP_DATA] != 0);

    send_ctl->ctl_pto_count = 2;
    xqc_timer_loss_detection_timeout(XQC_TIMER_LOSS_DETECTION,
                                     xqc_test_pc_ms(500), send_ctl);

    CU_ASSERT_EQUAL(conn->detected_loss_cnt, lost + 3);
    CU_ASSERT(!xqc_test_pc_declared(path));
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, 10000);

    xqc_engine_destroy(conn->engine);
}


/* the packet leaves the path at t0 + ms with that number */
static void
xqc_test_pc_sent(xqc_path_ctx_t *path, xqc_packet_out_t *po,
    xqc_packet_number_t pkt_num, xqc_usec_t ms)
{
    xqc_send_queue_t *sq = path->parent_conn->conn_send_queue;

    po->po_pkt.pkt_num = pkt_num;
    po->po_sent_time = xqc_test_pc_ms(ms);
    xqc_send_ctl_on_packet_sent(path->path_send_ctl, path->path_pn_ctl, po,
                                po->po_sent_time);
    xqc_send_queue_insert_unacked(po,
        &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);
}


/* a packet of STREAM data, which a PTO copies */
static void
xqc_test_pc_send_stream(xqc_path_ctx_t *path, xqc_packet_number_t pkt_num,
    xqc_usec_t ms)
{
    xqc_packet_out_t *po = xqc_packet_out_get(
                               path->parent_conn->conn_send_queue);

    CU_ASSERT_FATAL(po != NULL);
    po->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    po->po_pkt.pkt_pns  = XQC_PNS_APP_DATA;
    po->po_path_id      = path->path_id;
    po->po_frame_types  = XQC_FRAME_BIT_STREAM;
    po->po_used_size    = 100;
    xqc_test_pc_sent(path, po, pkt_num, ms);
}


/*
 * The PTO expires at t0 + ms: xqc_path_send_one_or_two_ack_elicit_pkts
 * copies two packets and the copies leave at once, numbered from pkt_num.
 * Returns the next packet number.
 */
static xqc_packet_number_t
xqc_test_pc_pto(xqc_path_ctx_t *path, xqc_usec_t ms,
    xqc_packet_number_t pkt_num)
{
    xqc_send_queue_t *sq = path->parent_conn->conn_send_queue;
    xqc_list_head_t *pos, *next;
    xqc_packet_out_t *po;

    xqc_timer_loss_detection_timeout(XQC_TIMER_LOSS_DETECTION,
                                     xqc_test_pc_ms(ms), path->path_send_ctl);
    xqc_list_for_each_safe(pos, next, &sq->sndq_pto_probe_packets) {
        po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        CU_ASSERT_FATAL(po->po_origin != NULL);
        xqc_send_queue_remove_probe(pos);
        xqc_test_pc_sent(path, po, pkt_num++, ms);
    }

    return pkt_num;
}


/*
 * A blackout on STREAM data: packets 1 to n leave 1 ms apart, then each
 * PTO copies the first two of them again, as xqc_conn_send_probe_pkt takes
 * the originals out of flight. The ACK of the copies sent on the third PTO
 * makes the other copies and the originals copies of acknowledged data,
 * which xquic drops without marking them lost, but none of them was
 * acknowledged itself: all are lost (RFC 9002 7.6.2), from 0 to n - 1 + 60
 * ms, more than the duration. With only two packets, the originals carry
 * the period over it.
 */
void
xqc_test_send_ctl_pc_pto_copies(void)
{
    for (xqc_packet_number_t n = 4; n >= 2; n -= 2) {
        xqc_connection_t *conn = test_engine_connect();
        CU_ASSERT_FATAL(conn != NULL);
        xqc_path_ctx_t *path = conn->conn_initial_path;
        xqc_usec_t last = n - 1;
        xqc_packet_number_t pn;

        xqc_test_pc_setup(path);
        for (pn = 1; pn <= n; pn++) {
            xqc_test_pc_send_stream(path, pn, pn - 1);
        }
        pn = xqc_test_pc_pto(path, last + 20, n + 1);
        pn = xqc_test_pc_pto(path, last + 60, pn);
        pn = xqc_test_pc_pto(path, last + 140, pn);
        CU_ASSERT_EQUAL(path->path_send_ctl->ctl_pto_count, 3);

        xqc_pktno_range_t ack[] = {{.low = pn - 2, .high = pn - 1}};
        xqc_test_pc_ack(path, last + 142, ack, 1);
        CU_ASSERT(xqc_test_pc_declared(path));

        xqc_engine_destroy(conn->engine);
    }
}


/*
 * Abnormal path: a PTO copy is no loss of an original that is
 * acknowledged itself, late, which makes the PTO a spurious loss. Packet 1,
 * sent at 0, is copied by PTOs at 20, 62 and 145 ms, and acknowledged with
 * the last copy at 147 ms. The copies sent at 20 and 62 ms are lost: 42 ms
 * apart, less than the duration, and packet 1 must not stretch that to
 * 62 ms.
 */
void
xqc_test_send_ctl_pc_pto_spurious(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_path_ctx_t *path = conn->conn_initial_path;
    xqc_packet_number_t pn;

    xqc_test_pc_setup(path);
    xqc_test_pc_send_stream(path, 1, 0);
    pn = xqc_test_pc_pto(path, 20, 2);
    pn = xqc_test_pc_pto(path, 62, pn);
    pn = xqc_test_pc_pto(path, 145, pn);

    xqc_pktno_range_t ack[] = {{.low = pn - 1, .high = pn - 1},
                               {.low = 1, .high = 1}};
    xqc_test_pc_ack(path, 147, ack, 2);
    CU_ASSERT_EQUAL(path->path_send_ctl->ctl_spurious_loss_count, 1);
    CU_ASSERT(!xqc_test_pc_declared(path));
    CU_ASSERT_EQUAL(path->path_send_ctl->ctl_srtt, 10000);

    xqc_engine_destroy(conn->engine);
}


/*
 * RFC 9000 14.4: the loss of a PMTU probe is no sign of congestion, nor of
 * persistent congestion: with the probe of Test A's second packet, a
 * single packet counts.
 */
void
xqc_test_send_ctl_pc_lost_pmtud_probe(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;

    conn->remote_settings.max_ack_delay = 25;
    xqc_test_send_ctl_arm_pc_state(send_ctl, 10000, 2000, 8000, 2);
    CU_ASSERT_FATAL(xqc_test_send_ctl_seed_lost_packet(conn, 1, 2) != NULL);
    xqc_packet_out_t *po = xqc_test_send_ctl_seed_lost_packet(conn, 2,
                                                               200002);
    CU_ASSERT_FATAL(po != NULL);
    po->po_flag |= XQC_POF_PMTUD_PROBING;

    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue,
                             XQC_PNS_APP_DATA, 1000000);

    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, 10000);
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, 8000);
    CU_ASSERT(send_ctl->ctl_first_rtt_sample_time != 0);

    xqc_engine_destroy(conn->engine);
}


/* xqc_path_create has no public prototype, see xqc_test_path_hard_cap.c */
extern xqc_path_ctx_t *xqc_path_create(xqc_connection_t *conn,
    xqc_cid_t *scid, xqc_cid_t *dcid, uint64_t path_id);

/*
 * Multipath: each path has its own packet numbers and send control, so its
 * own persistent congestion. Paths 0 and 1 send the example's packets
 * alternately. The ACK on path 1 at 150 ms also acknowledges its packet 5:
 * no persistent congestion there, and nothing changes on path 0. The ACK
 * on path 0 then declares its packets 2 to 8 lost over 70 ms: persistent
 * congestion on path 0 only.
 */
void
xqc_test_send_ctl_pc_per_path(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_path_ctx_t *p0 = conn->conn_initial_path;
    xqc_cid_t cid;

    conn->enable_multipath = 1;
    conn->local_max_path_id = 1;
    CU_ASSERT_FATAL(xqc_generate_cid(conn->engine, NULL, &cid, 0) == XQC_OK);
    cid.path_id = 1;
    CU_ASSERT_FATAL(xqc_cid_set_add_path(&conn->scid_set, 1) == XQC_OK);
    CU_ASSERT_FATAL(xqc_cid_set_insert_cid(&conn->scid_set, &cid,
                                           XQC_CID_UNUSED, 2, 1) == XQC_OK);
    CU_ASSERT_FATAL(xqc_cid_set_add_path(&conn->dcid_set, 1) == XQC_OK);
    CU_ASSERT_FATAL(xqc_cid_set_insert_cid(&conn->dcid_set, &cid,
                                           XQC_CID_UNUSED, 2, 1) == XQC_OK);
    xqc_path_ctx_t *p1 = xqc_path_create(conn, NULL, NULL, 1);
    CU_ASSERT_FATAL(p1 != NULL);

    xqc_pktno_range_t ack_1[] = {{.low = 1, .high = 1}};
    xqc_pktno_range_t ack_9[] = {{.low = 9, .high = 9}};
    xqc_pktno_range_t ack_9_5[] = {{.low = 9, .high = 9},
                                   {.low = 5, .high = 5}};
    xqc_usec_t sent[] = {0, 10, 20, 30, 40, 50, 60, 80, 120};
    uint64_t lost = conn->detected_loss_cnt;

    xqc_test_pc_setup(p0);
    xqc_test_pc_setup(p1);
    for (xqc_packet_number_t pn = 1; pn <= 9; pn++) {
        xqc_test_pc_send(p0, pn, sent[pn - 1]);
        xqc_test_pc_send(p1, pn, sent[pn - 1] + 1);
        if (pn == 2) {
            xqc_test_pc_ack(p0, 12, ack_1, 1);
            xqc_test_pc_ack(p1, 12, ack_1, 1);
        }
    }

    xqc_test_pc_ack(p1, 150, ack_9_5, 2);
    CU_ASSERT_EQUAL(conn->detected_loss_cnt, lost + 6);
    CU_ASSERT(!xqc_test_pc_declared(p1));
    CU_ASSERT(!xqc_test_pc_declared(p0));
    CU_ASSERT_EQUAL(p0->path_send_ctl->ctl_largest_acked[XQC_PNS_APP_DATA],
                    1);

    xqc_test_pc_ack(p0, 150, ack_9, 1);
    CU_ASSERT_EQUAL(conn->detected_loss_cnt, lost + 13);
    CU_ASSERT(xqc_test_pc_declared(p0));
    CU_ASSERT(!xqc_test_pc_declared(p1));

    xqc_engine_destroy(conn->engine);
}


/*
 * Every ack-eliciting packet sent on a path restarts its PTO timer
 * (RFC 9002 Section 6.2.1), so a path that stops delivering while packets
 * keep being sent on it more often than once per PTO never gets a PTO, and
 * ctl_pto_count stays 0. The effective PTO count counts the expiries those
 * sends hid, from the last progress on the path to its last send.
 *
 * With srtt = 10 ms, rttvar = 1.25 ms and the peer's max_ack_delay = 25 ms,
 * the PTO is 10 + max(4 * 1.25, 2) + 25 = 40 ms.
 */
static xqc_usec_t
xqc_test_effective_pto_setup(xqc_connection_t *conn)
{
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;

    conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    conn->conn_settings.pto_backoff_factor = 2.0;
    conn->remote_settings.max_ack_delay = 25;
    send_ctl->ctl_srtt = 10000;
    send_ctl->ctl_rttvar = 1250;
    send_ctl->ctl_minrtt = 10000;
    send_ctl->ctl_latest_rtt = 10000;
    send_ctl->ctl_first_rtt_sample_time = 1;

    return xqc_send_ctl_calc_pto(send_ctl);
}


static xqc_packet_out_t *
xqc_test_effective_pto_send(xqc_connection_t *conn,
    xqc_packet_number_t pkt_num, xqc_usec_t sent_time)
{
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_path_ctx_t *path = conn->conn_initial_path;

    xqc_packet_out_t *po = xqc_packet_out_get(sq);
    if (po == NULL) {
        return NULL;
    }

    po->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    po->po_pkt.pkt_pns  = XQC_PNS_APP_DATA;
    po->po_pkt.pkt_num  = pkt_num;
    po->po_path_id      = path->path_id;
    po->po_sent_time    = sent_time;
    po->po_frame_types  = XQC_FRAME_BIT_PING;
    po->po_used_size    = 100;

    xqc_send_queue_insert_unacked(po,
        &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);
    xqc_send_ctl_increase_inflight(conn, po);
    path->path_pn_ctl->ctl_largest_sent[XQC_PNS_APP_DATA] = pkt_num;
    path->path_send_ctl->ctl_time_of_last_sent_ack_eliciting_packet[
        XQC_PNS_APP_DATA] = sent_time;

    return po;
}


/*
 * Happy path: a path keeps getting a packet every half PTO and none is
 * acknowledged. Over 3 PTOs of sends it hides two PTO expiries, which is the
 * minrtt/backup threshold (pto_cnt_thr = 2), so it falls to the LOW class
 * although ctl_pto_count is still 0. The first ACK that acknowledges a
 * packet sent on it restores it.
 */
void
xqc_test_effective_pto_count_silent_path(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_path_ctx_t *path = conn->conn_initial_path;
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_usec_t pto = xqc_test_effective_pto_setup(conn);
    CU_ASSERT_FATAL(pto == 40000);
    CU_ASSERT_FATAL(conn->conn_settings.scheduler_params.pto_cnt_thr == 2);
    path->app_path_status = XQC_APP_PATH_STATUS_AVAILABLE;

    /* Healthy and idle: not LOW. */
    CU_ASSERT(xqc_path_get_perf_class(path) != XQC_PATH_CLASS_AVAILABLE_LOW);

    xqc_usec_t now = xqc_monotonic_timestamp();
    xqc_usec_t first = now - 4 * pto;
    for (int i = 0; i < 7; i++) {
        CU_ASSERT_FATAL(xqc_test_effective_pto_send(conn, 10 + i,
                                                    first + i * pto / 2)
                        != NULL);
    }

    /* The last send came 3 PTOs after the first one: expiries at 1 and 3. */
    CU_ASSERT_EQUAL(send_ctl->ctl_pto_count, 0);
    CU_ASSERT_EQUAL(send_ctl->ctl_progress_time, first);
    CU_ASSERT_EQUAL(xqc_send_ctl_get_effective_pto_count(send_ctl), 2);
    CU_ASSERT_EQUAL(xqc_path_get_perf_class(path),
                    XQC_PATH_CLASS_AVAILABLE_LOW);

    /* The peer acknowledges the last packet sent on the path. */
    xqc_ack_info_t ack_info;
    memset(&ack_info, 0, sizeof(ack_info));
    ack_info.pns = XQC_PNS_APP_DATA;
    ack_info.path_id = path->path_id;
    ack_info.n_ranges = 1;
    ack_info.ranges[0].low = 16;
    ack_info.ranges[0].high = 16;
    ack_info.largest_acked = 16;

    now = xqc_monotonic_timestamp();
    CU_ASSERT_EQUAL(xqc_send_ctl_on_ack_received(send_ctl, path->path_pn_ctl,
                        conn->conn_send_queue, &ack_info, now, XQC_TRUE),
                    XQC_OK);
    CU_ASSERT_EQUAL(send_ctl->ctl_progress_time, now);
    CU_ASSERT_EQUAL(xqc_send_ctl_get_effective_pto_count(send_ctl), 0);
    CU_ASSERT(xqc_path_get_perf_class(path) != XQC_PATH_CLASS_AVAILABLE_LOW);

    xqc_engine_destroy(conn->engine);
}


/* The effective PTO count with the last ack-eliciting send at last_sent. */
static unsigned
xqc_test_effective_pto_at(xqc_send_ctl_t *send_ctl, xqc_usec_t last_sent)
{
    send_ctl->ctl_time_of_last_sent_ack_eliciting_packet[XQC_PNS_APP_DATA] =
        last_sent;
    return xqc_send_ctl_get_effective_pto_count(send_ctl);
}


/*
 * Boundaries and guards: the expiries follow the configured backoff, the
 * real ctl_pto_count still wins when it is larger, the count is capped,
 * and a path without bytes in flight, or a connection whose handshake is
 * not confirmed, only reports ctl_pto_count.
 */
void
xqc_test_effective_pto_count_bounds(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_usec_t pto = xqc_test_effective_pto_setup(conn);
    CU_ASSERT_FATAL(pto == 40000);

    xqc_usec_t since = 1000000;
    send_ctl->ctl_progress_time = since;
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_APP_DATA] = 100;

    /* Backoff 2: expiries 1, 3 and 7 PTOs after the last progress. */
    CU_ASSERT_EQUAL(xqc_test_effective_pto_at(send_ctl, since + pto - 1), 0);
    CU_ASSERT_EQUAL(xqc_test_effective_pto_at(send_ctl, since + pto), 1);
    CU_ASSERT_EQUAL(xqc_test_effective_pto_at(send_ctl, since + 3 * pto - 1),
                    1);
    CU_ASSERT_EQUAL(xqc_test_effective_pto_at(send_ctl, since + 3 * pto), 2);
    CU_ASSERT_EQUAL(xqc_test_effective_pto_at(send_ctl, since + 7 * pto), 3);
    CU_ASSERT_EQUAL(xqc_test_effective_pto_at(send_ctl, since + 100000 * pto),
                    XQC_EFFECTIVE_PTO_COUNT_MAX);

    /* Backoff 1.5: expiries 1, 2.5 and 4.75 PTOs after the last progress. */
    conn->conn_settings.pto_backoff_factor = 1.5;
    CU_ASSERT_EQUAL(
        xqc_test_effective_pto_at(send_ctl, since + 5 * pto / 2 - 1), 1);
    CU_ASSERT_EQUAL(xqc_test_effective_pto_at(send_ctl, since + 5 * pto / 2),
                    2);
    CU_ASSERT_EQUAL(xqc_test_effective_pto_at(send_ctl, since + 19 * pto / 4),
                    3);
    conn->conn_settings.pto_backoff_factor = 2.0;

    /* An ACK that acknowledged a packet sent on the path restarts it. */
    send_ctl->ctl_progress_time = since + 3 * pto;
    CU_ASSERT_EQUAL(xqc_test_effective_pto_at(send_ctl, since + 4 * pto - 1),
                    0);
    CU_ASSERT_EQUAL(xqc_test_effective_pto_at(send_ctl, since + 4 * pto), 1);

    /* The real count wins when it is larger. */
    send_ctl->ctl_pto_count = 5;
    CU_ASSERT_EQUAL(xqc_test_effective_pto_at(send_ctl, since + 4 * pto), 5);

    /* An idle path is not unresponsive. */
    send_ctl->ctl_pto_count = 1;
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_APP_DATA] = 0;
    CU_ASSERT_EQUAL(xqc_test_effective_pto_at(send_ctl, since + 100000 * pto),
                    1);

    /* Any PTO, even one at the top of the xqc_usec_t range, where the
     * last progress plus one PTO wraps: one millisecond after the last
     * progress, no expiry has been hidden. */
    xqc_usec_t srtt = send_ctl->ctl_srtt;
    send_ctl->ctl_pto_count = 0;
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_APP_DATA] = 100;
    send_ctl->ctl_srtt = XQC_MAX_UINT64_VALUE - (1 << 20) - pto + srtt + 1;
    CU_ASSERT_FATAL(xqc_send_ctl_calc_pto(send_ctl)
                    == XQC_MAX_UINT64_VALUE - (1 << 20) + 1);
    send_ctl->ctl_progress_time = 1 << 21;
    CU_ASSERT_EQUAL(xqc_test_effective_pto_at(send_ctl, (1 << 21) + 1000), 0);
    send_ctl->ctl_srtt = srtt;
    send_ctl->ctl_progress_time = since;

    /* Before the handshake is confirmed, only the PTO timer counts. */
    send_ctl->ctl_pto_count = 0;
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_APP_DATA] = 100;
    conn->conn_flag &= ~XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    CU_ASSERT_EQUAL(xqc_test_effective_pto_at(send_ctl, since + 100000 * pto),
                    0);

    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_APP_DATA] = 0;
    xqc_engine_destroy(conn->engine);
}


/*
 * PMTUD probes (RFC 9000 Section 14.4) that are larger than the path
 * carries are lost, and only an ACK of a later packet declares them lost,
 * so on an idle path they stay in flight. They arm no loss detection timer
 * (xqc_send_ctl_on_packet_sent), so unlike the sends above they hide no
 * PTO expiry. The packets go through xqc_send_ctl_on_packet_sent at the
 * time of a fake clock, which the loss detection timer reads too.
 */
#define XQC_TEST_PROBE_PTO_T0   10000000

static xqc_usec_t xqc_test_probe_pto_now;

static xqc_usec_t
xqc_test_probe_pto_clock(void)
{
    return xqc_test_probe_pto_now;
}


/* a packet sent on the path at t: a PMTUD probe, or a PING */
static void
xqc_test_probe_pto_send(xqc_connection_t *conn, xqc_packet_number_t pkt_num,
    xqc_usec_t t, xqc_bool_t probe)
{
    xqc_path_ctx_t *path = conn->conn_initial_path;
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_packet_out_t *po = xqc_packet_out_get(sq);

    CU_ASSERT_FATAL(po != NULL);
    po->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    po->po_pkt.pkt_pns  = XQC_PNS_APP_DATA;
    po->po_pkt.pkt_num  = pkt_num;
    po->po_path_id      = path->path_id;
    po->po_sent_time    = t;
    po->po_frame_types  = XQC_FRAME_BIT_PING;
    po->po_used_size    = 100;
    if (probe) {
        po->po_frame_types |= XQC_FRAME_BIT_PADDING;
        po->po_flag |= XQC_POF_PMTUD_PROBING;
        po->po_used_size = 1416;
    }

    xqc_test_probe_pto_now = t;
    xqc_send_ctl_on_packet_sent(path->path_send_ctl, path->path_pn_ctl, po, t);
    xqc_send_queue_insert_unacked(po,
        &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);
}


/*
 * Happy path: on an idle path the PMTUD search sends a probe a second, each
 * one too large for the path, and nothing else. The last of four goes out
 * 3 s, 75 PTOs, after the first, with all of them in flight and none
 * acknowledged, but no loss detection timer ran: the effective PTO count
 * stays ctl_pto_count, 0, and the path keeps its class.
 */
void
xqc_test_effective_pto_count_pmtud_probes_idle(void)
{
    xqc_timestamp_pt saved_clock = xqc_monotonic_timestamp;
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_path_ctx_t *path = conn->conn_initial_path;
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    CU_ASSERT_FATAL(xqc_test_effective_pto_setup(conn) == 40000);
    path->app_path_status = XQC_APP_PATH_STATUS_AVAILABLE;
    xqc_monotonic_timestamp = xqc_test_probe_pto_clock;

    for (int i = 0; i < 4; i++) {
        xqc_test_probe_pto_send(conn, 10 + i,
                                XQC_TEST_PROBE_PTO_T0 + i * 1000000, XQC_TRUE);
    }

    /* in flight, as RFC 9000 Section 14.4 has them consume the window */
    CU_ASSERT_EQUAL(send_ctl->ctl_bytes_ack_eliciting_inflight[
                        XQC_PNS_APP_DATA], 4 * 1416);
    CU_ASSERT_EQUAL(send_ctl->ctl_pto_count, 0);
    CU_ASSERT_EQUAL(xqc_send_ctl_get_effective_pto_count(send_ctl), 0);
    CU_ASSERT(xqc_path_get_perf_class(path) != XQC_PATH_CLASS_AVAILABLE_LOW);

    xqc_monotonic_timestamp = saved_clock;
    xqc_engine_destroy(conn->engine);
}


/*
 * Abnormal path: the path stops delivering while PMTUD probes sent long
 * before are still in flight. The packets sent after them run the loss
 * detection timer, and the expiries they hide count from the first of
 * them, as on a path without probes: none at once, two after 6.5 PTOs and
 * the third at 7, which demotes the path while ctl_pto_count is still 0.
 * The ACK of the packets restores it.
 */
void
xqc_test_effective_pto_count_silent_path_after_probes(void)
{
    xqc_timestamp_pt saved_clock = xqc_monotonic_timestamp;
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_path_ctx_t *path = conn->conn_initial_path;
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_usec_t pto = xqc_test_effective_pto_setup(conn);
    CU_ASSERT_FATAL(pto == 40000);
    xqc_monotonic_timestamp = xqc_test_probe_pto_clock;

    for (int i = 0; i < 3; i++) {
        xqc_test_probe_pto_send(conn, 10 + i,
                                XQC_TEST_PROBE_PTO_T0 + i * 1000000, XQC_TRUE);
    }

    xqc_usec_t first = XQC_TEST_PROBE_PTO_T0 + 2500000;
    xqc_test_probe_pto_send(conn, 13, first, XQC_FALSE);
    CU_ASSERT_EQUAL(xqc_send_ctl_get_effective_pto_count(send_ctl), 0);

    xqc_packet_number_t pn = 14;
    for (int i = 1; i <= 13; i++) {
        xqc_test_probe_pto_send(conn, pn++, first + i * pto / 2, XQC_FALSE);
    }
    CU_ASSERT_EQUAL(xqc_send_ctl_get_effective_pto_count(send_ctl), 2);

    xqc_test_probe_pto_send(conn, pn, first + 7 * pto, XQC_FALSE);
    CU_ASSERT_EQUAL(send_ctl->ctl_pto_count, 0);
    CU_ASSERT_EQUAL(xqc_send_ctl_get_effective_pto_count(send_ctl), 3);

    /* the peer acknowledges the packets, which leaves the probes lost */
    xqc_ack_info_t ack_info;
    memset(&ack_info, 0, sizeof(ack_info));
    ack_info.pns = XQC_PNS_APP_DATA;
    ack_info.path_id = path->path_id;
    ack_info.n_ranges = 1;
    ack_info.ranges[0].low = 13;
    ack_info.ranges[0].high = pn;
    ack_info.largest_acked = pn;

    xqc_test_probe_pto_now = first + 7 * pto + 1000;
    CU_ASSERT_EQUAL(xqc_send_ctl_on_ack_received(send_ctl, path->path_pn_ctl,
                        conn->conn_send_queue, &ack_info,
                        xqc_test_probe_pto_now, XQC_FALSE),
                    XQC_OK);
    CU_ASSERT_EQUAL(xqc_send_ctl_get_effective_pto_count(send_ctl), 0);

    xqc_monotonic_timestamp = saved_clock;
    xqc_engine_destroy(conn->engine);
}


/*
 * RFC 9001 Section 6.1: a subsequent key update needs an acknowledgment of a
 * packet sent with the current keys. An ACK of a skipped packet number, once
 * the optimistic ACK check no longer covers it, acknowledges no packet.
 */
void
xqc_test_send_ctl_key_phase_acked_by_sent_packet_only(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_path_ctx_t *path = conn->conn_initial_path;
    xqc_pn_ctl_t *pn_ctl = path->path_pn_ctl;
    xqc_ack_info_t ack_info;

    /* a key update takes effect at 100; 100 to 102 are skipped, 103 sent */
    pn_ctl->ctl_packet_number[XQC_PNS_APP_DATA] = 100;
    conn->key_update_ctx.key_update_cnt = 1;
    xqc_conn_record_key_phase_start(conn);
    CU_ASSERT_FATAL(xqc_test_send_ctl_seed_lost_packet(conn, 103, 1) != NULL);
    pn_ctl->ctl_largest_sent[XQC_PNS_APP_DATA] = 103;
    pn_ctl->ctl_packet_number[XQC_PNS_APP_DATA] = 104;
    pn_ctl->ctl_next_skip_chance = 0;

    memset(&ack_info, 0, sizeof(ack_info));
    ack_info.pns = XQC_PNS_APP_DATA;
    ack_info.path_id = path->path_id;
    ack_info.n_ranges = 1;
    ack_info.ranges[0].low = 102;
    ack_info.ranges[0].high = 102;
    CU_ASSERT(xqc_send_ctl_on_ack_received(path->path_send_ctl, pn_ctl,
                                           conn->conn_send_queue, &ack_info,
                                           1000, XQC_TRUE) == XQC_OK);
    CU_ASSERT(!conn->key_update_ctx.current_keys_acked);

    ack_info.ranges[0].low = 103;
    ack_info.ranges[0].high = 103;
    CU_ASSERT(xqc_send_ctl_on_ack_received(path->path_send_ctl, pn_ctl,
                                           conn->conn_send_queue, &ack_info,
                                           2000, XQC_TRUE) == XQC_OK);
    CU_ASSERT(conn->key_update_ctx.current_keys_acked);

    xqc_engine_destroy(conn->engine);
}


/*
 * Happy path: a quiet path whose last window held one PTO probe (counted as
 * lost when sent) beside one other packet, and whose current window holds one
 * packet, has no recent loss rate and keeps its class. Before the minimum it
 * read as 50% loss and fell to AVAILABLE_LOW.
 */
void
xqc_test_recent_loss_quiet_path_probe(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_path_ctx_t *path = conn->conn_initial_path;
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_test_effective_pto_setup(conn);
    path->app_path_status = XQC_APP_PATH_STATUS_AVAILABLE;

    send_ctl->ctl_recent_send_count[0] = 1;
    send_ctl->ctl_recent_lost_count[0] = 0;
    send_ctl->ctl_recent_send_count[1] = 2;
    send_ctl->ctl_recent_lost_count[1] = 1;

    CU_ASSERT_EQUAL(xqc_path_recent_loss_rate(path), 0);
    CU_ASSERT_EQUAL(xqc_conn_recent_loss_rate(conn), 0);
    CU_ASSERT(xqc_path_get_perf_class(path) != XQC_PATH_CLASS_AVAILABLE_LOW);

    xqc_engine_destroy(conn->engine);
}


/*
 * Boundary and abnormal path: one packet short of XQC_RECENT_LOSS_MIN_SENT
 * the window gives no rate; at the minimum, half of it lost reads as 50%
 * loss and ranks the path AVAILABLE_LOW, from either window.
 */
void
xqc_test_recent_loss_min_sent_boundary(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_path_ctx_t *path = conn->conn_initial_path;
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_test_effective_pto_setup(conn);
    path->app_path_status = XQC_APP_PATH_STATUS_AVAILABLE;
    CU_ASSERT_FATAL(conn->conn_settings.scheduler_params.loss_percent_thr_high
                    == 30);

    send_ctl->ctl_recent_send_count[0] = XQC_RECENT_LOSS_MIN_SENT - 1;
    send_ctl->ctl_recent_lost_count[0] = XQC_RECENT_LOSS_MIN_SENT - 1;
    CU_ASSERT_EQUAL(xqc_path_recent_loss_rate(path), 0);
    CU_ASSERT(xqc_path_get_perf_class(path) != XQC_PATH_CLASS_AVAILABLE_LOW);

    send_ctl->ctl_recent_send_count[0] = XQC_RECENT_LOSS_MIN_SENT;
    send_ctl->ctl_recent_lost_count[0] = XQC_RECENT_LOSS_MIN_SENT / 2;
    CU_ASSERT_DOUBLE_EQUAL(xqc_path_recent_loss_rate(path), 50.0, 0.001);
    CU_ASSERT_DOUBLE_EQUAL(xqc_conn_recent_loss_rate(conn), 50.0, 0.001);
    CU_ASSERT_EQUAL(xqc_path_get_perf_class(path),
                    XQC_PATH_CLASS_AVAILABLE_LOW);

    /* the previous window counts as well once the current one rotates */
    send_ctl->ctl_recent_send_count[1] = send_ctl->ctl_recent_send_count[0];
    send_ctl->ctl_recent_lost_count[1] = send_ctl->ctl_recent_lost_count[0];
    send_ctl->ctl_recent_send_count[0] = 0;
    send_ctl->ctl_recent_lost_count[0] = 0;
    CU_ASSERT_DOUBLE_EQUAL(xqc_path_recent_loss_rate(path), 50.0, 0.001);
    CU_ASSERT_EQUAL(xqc_path_get_perf_class(path),
                    XQC_PATH_CLASS_AVAILABLE_LOW);

    xqc_engine_destroy(conn->engine);
}



typedef struct xqc_test_send_ctl_log_s {
    char    line[XQC_MAX_LOG_LEN];
    int     lines;
    const char *match;
} xqc_test_send_ctl_log_t;


/* keep the lines that contain the match of the capture */
static void
xqc_test_send_ctl_log_write(xqc_log_level_t lvl, const void *buf,
    size_t size, void *user_data)
{
    xqc_test_send_ctl_log_t  *capture = user_data;
    char                      line[XQC_MAX_LOG_LEN];

    size = xqc_min(size, sizeof(line) - 1);
    memcpy(line, buf, size);
    line[size] = '\0';

    if (strstr(line, capture->match) != NULL) {
        memcpy(capture->line, line, size + 1);
        capture->lines++;
    }
}


/*
 * Loss detection logs a statistics line at most once per record interval;
 * its last fields are the detection time and the time of that record.
 */
void
xqc_test_send_ctl_lost_interval_log(void)
{
    xqc_connection_t         *conn = test_engine_connect();
    xqc_test_send_ctl_log_t   capture = {0};
    xqc_log_callbacks_t       callbacks = {0};
    xqc_log_callbacks_t      *log_callbacks;
    void                     *log_user_data;
    char                      expected[64];
    int                       lines;

    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_send_queue_t *sq = conn->conn_send_queue;
    CU_ASSERT_FATAL(send_ctl != NULL);
    conn->remote_settings.max_ack_delay = 25;

    capture.match = "|lost interval:";
    callbacks.xqc_log_write_err = xqc_test_send_ctl_log_write;
    log_callbacks = conn->log->log_callbacks;
    log_user_data = conn->log->user_data;
    conn->log->log_level = XQC_LOG_DEBUG;
    conn->log->log_callbacks = &callbacks;
    conn->log->user_data = &capture;

    /* an RTT sample, but no persistent congestion, which would clear it */
    xqc_test_send_ctl_arm_pc_state(send_ctl, 10000, 2000, 8000, 2);
    send_ctl->ctl_pto_count = 0;

    /* a congestion window that stays above 32 bits after the loss */
    CU_ASSERT_FATAL(send_ctl->ctl_cong_callback == &xqc_cubic_cb);
    ((xqc_cubic_t *) send_ctl->ctl_cong)->cwnd = 0x300000000ULL;

    CU_ASSERT_FATAL(xqc_test_send_ctl_seed_lost_packet(conn, 1, 1) != NULL);
    xqc_send_ctl_detect_lost(send_ctl, sq, XQC_PNS_APP_DATA, 1000000);
    CU_ASSERT(send_ctl->ctl_info.last_lost_time == 1000000);

    uint64_t cwnd = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(
        send_ctl->ctl_cong);
    CU_ASSERT(cwnd > 0xffffffffULL);
    snprintf(expected, sizeof(expected), "|cwnd:%llu|bw:0|",
             (unsigned long long) cwnd);
#if !defined(XQC_DISABLE_LOG) && !defined(XQC_ONLY_ERROR_LOG)
    CU_ASSERT(capture.lines == 1);
    CU_ASSERT_PTR_NOT_NULL(strstr(capture.line, expected));
    CU_ASSERT_PTR_NOT_NULL(strstr(capture.line,
                                  "|now:1000000|last_lost_time:1000000|"));
#else
    /* the statistics line is compiled out */
    CU_ASSERT(capture.lines == 0);
#endif

    /* a loss within the record interval is not recorded, and adds no line */
    lines = capture.lines;
    CU_ASSERT_FATAL(xqc_test_send_ctl_seed_lost_packet(conn, 2, 2) != NULL);
    xqc_send_ctl_detect_lost(send_ctl, sq, XQC_PNS_APP_DATA, 1000001);
    CU_ASSERT(xqc_list_empty(&sq->sndq_unacked_packets[XQC_PNS_APP_DATA]));
    CU_ASSERT(send_ctl->ctl_info.last_lost_time == 1000000);
    CU_ASSERT(capture.lines == lines);

    conn->log->log_callbacks = log_callbacks;
    conn->log->user_data = log_user_data;
    xqc_engine_destroy(conn->engine);
}


#define XQC_TEST_SEND_CTL_PKT_SIZE 1200

/*
 * A packet of XQC_TEST_SEND_CTL_PKT_SIZE bytes counted by congestion
 * control, on the initial path.
 */
static void
xqc_test_send_ctl_sized_packet(xqc_connection_t *conn, xqc_packet_out_t *po,
                               xqc_packet_number_t pkt_num)
{
    po->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    po->po_pkt.pkt_pns = XQC_PNS_APP_DATA;
    po->po_pkt.pkt_num = pkt_num;
    po->po_path_id = conn->conn_initial_path->path_id;
    po->po_frame_types = XQC_FRAME_BIT_PING;
    po->po_used_size = XQC_TEST_SEND_CTL_PKT_SIZE;
}

/* Return a queued retransmission while its original is still unacked. */
static xqc_packet_out_t *
xqc_test_send_ctl_lost_copy(xqc_connection_t *conn)
{
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_packet_out_t *origin, *copy;

    origin = xqc_packet_out_get(sq);
    CU_ASSERT_FATAL(origin != NULL);
    xqc_test_send_ctl_sized_packet(conn, origin, 1);
    origin->po_sent_time = 1;
    xqc_send_queue_insert_unacked(
        origin, &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);

    xqc_send_queue_copy_to_lost(origin, sq, XQC_TRUE);
    CU_ASSERT_FATAL(!xqc_list_empty(&sq->sndq_lost_packets));
    copy
        = xqc_list_entry(sq->sndq_lost_packets.next, xqc_packet_out_t, po_list);
    CU_ASSERT_FATAL(copy->po_origin == origin);
    CU_ASSERT_FATAL(origin->po_origin_ref_cnt == 1);

    return copy;
}

/*
 * Data still to send, and a congestion window with room left for exactly
 * one packet of it. Returns the packet.
 */
static xqc_packet_out_t *
xqc_test_send_ctl_one_packet_room(xqc_connection_t *conn)
{
    xqc_send_ctl_t   *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_packet_out_t *fresh;
    uint64_t          cwnd;

    fresh = xqc_write_new_packet(conn, XQC_PTYPE_SHORT_HEADER);
    CU_ASSERT_FATAL(fresh != NULL);
    xqc_test_send_ctl_sized_packet(conn, fresh, 2);

    cwnd = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(
        send_ctl->ctl_cong);
    CU_ASSERT_FATAL(cwnd > XQC_TEST_SEND_CTL_PKT_SIZE);
    send_ctl->ctl_bytes_in_flight = cwnd - XQC_TEST_SEND_CTL_PKT_SIZE;
    return fresh;
}

/* fresh is the only packet scheduled on the path, the copy is gone */
static void
xqc_test_send_ctl_check_fresh_scheduled(xqc_connection_t *conn,
                                        xqc_packet_out_t *fresh)
{
    xqc_path_ctx_t   *path = conn->conn_initial_path;
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_list_head_t  *normal = &path->path_schedule_buf[XQC_SEND_TYPE_NORMAL];

    CU_ASSERT(xqc_list_empty(&path->path_schedule_buf[XQC_SEND_TYPE_RETRANS]));
    CU_ASSERT(xqc_list_empty(&sq->sndq_lost_packets));
    CU_ASSERT(xqc_list_empty(&sq->sndq_send_packets));
    CU_ASSERT(!xqc_list_empty(normal)
              && xqc_list_entry(normal->next, xqc_packet_out_t, po_list)
                     == fresh);
    CU_ASSERT(path->path_schedule_bytes == XQC_TEST_SEND_CTL_PKT_SIZE);
    CU_ASSERT(xqc_list_empty(&sq->sndq_unacked_packets[XQC_PNS_APP_DATA]));
}

/*
 * A copy queued for retransmission whose original was acknowledged since
 * is not scheduled: the send loops drop it unsent, so counting it against
 * the congestion window would keep the data still to send from going out.
 * With room for one packet, the data is scheduled and the copy dropped;
 * before, the copy took the room, the round sent nothing, and with
 * nothing in flight no timer started another round.
 */
void
xqc_test_send_ctl_obsolete_lost_copy_not_scheduled(void)
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_packet_out_t *fresh;

    CU_ASSERT_FATAL(conn != NULL);
    xqc_test_send_ctl_lost_copy(conn)->po_origin->po_acked = 1;
    fresh = xqc_test_send_ctl_one_packet_room(conn);

    xqc_conn_schedule_packets_to_paths(conn);

    xqc_test_send_ctl_check_fresh_scheduled(conn, fresh);
    xqc_engine_destroy(conn->engine);
}

/*
 * The same with the copy scheduled already, in a round that could not
 * send it, when the acknowledgment comes: the next round drops it before
 * scheduling the data still to send.
 */
void
xqc_test_send_ctl_obsolete_scheduled_copy_dropped(void)
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_path_ctx_t   *path;
    xqc_packet_out_t *copy, *fresh;

    CU_ASSERT_FATAL(conn != NULL);
    path = conn->conn_initial_path;
    copy = xqc_test_send_ctl_lost_copy(conn);
    fresh = xqc_test_send_ctl_one_packet_room(conn);

    /* The live copy occupies the last slot until its original is ACKed. */
    xqc_conn_schedule_packets_to_paths(conn);
    CU_ASSERT_FATAL(path->path_schedule_copies == 1);
    CU_ASSERT_FATAL(path->path_schedule_buf[XQC_SEND_TYPE_RETRANS].next
                    == &copy->po_list);
    CU_ASSERT(path->path_schedule_bytes == XQC_TEST_SEND_CTL_PKT_SIZE);
    CU_ASSERT(!xqc_list_empty(&conn->conn_send_queue->sndq_send_packets));

    copy->po_origin->po_acked = 1;
    xqc_conn_schedule_packets_to_paths(conn);

    CU_ASSERT(path->path_schedule_copies == 0);
    xqc_test_send_ctl_check_fresh_scheduled(conn, fresh);

    /* A further round with only the unsent fresh packet keeps its slot. */
    xqc_conn_schedule_packets_to_paths(conn);
    xqc_test_send_ctl_check_fresh_scheduled(conn, fresh);
    xqc_engine_destroy(conn->engine);
}

/* the stale copies of the frozen path test, and their first packet number */
#define XQC_TEST_SEND_CTL_STALE_COPIES 2
#define XQC_TEST_SEND_CTL_STALE_PN ((xqc_packet_number_t)1 << 40)

/*
 * A client connected to a server in memory, with a second active path:
 * its packets are encrypted and sent. No packet of the tests leaves on
 * path 1, which is validated without the server.
 */
static xqc_test_pair_t *
xqc_test_send_ctl_two_path_pair(void)
{
    xqc_conn_settings_t settings;
    xqc_test_pair_t    *pair;
    xqc_connection_t   *conn;
    xqc_path_ctx_t     *path;

    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.enable_multipath = 1;
    settings.multipath_version = XQC_MULTIPATH_10;
    settings.init_max_path_id = 1;

    pair = xqc_test_pair_connect(&settings);
    CU_ASSERT_PTR_NOT_NULL_FATAL(pair);
    conn = pair->client.conn;
    CU_ASSERT_FATAL(conn->enable_multipath == XQC_CONN_MP_ENABLED);

    path = xqc_conn_create_path_inner(conn, NULL, NULL,
                                      XQC_APP_PATH_STATUS_AVAILABLE, 1);
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    xqc_path_validate(path);
    CU_ASSERT_FATAL(path->path_state == XQC_PATH_STATE_ACTIVE);
    CU_ASSERT_FATAL(conn->active_path_count == 2);
    return pair;
}

/* a packet of new data, a PING then padding up to its size */
static xqc_packet_out_t *
xqc_test_send_ctl_fresh_packet(xqc_connection_t *conn)
{
    xqc_packet_out_t *po;
    ssize_t           ret;

    po = xqc_write_new_packet(conn, XQC_PTYPE_SHORT_HEADER);
    CU_ASSERT_FATAL(po != NULL);
    ret = xqc_gen_ping_frame(po);
    CU_ASSERT_FATAL(ret > 0);
    po->po_used_size += ret;
    CU_ASSERT_FATAL(po->po_used_size + xqc_get_po_remained_size(po)
                    >= XQC_TEST_SEND_CTL_PKT_SIZE);
    memset(po->po_buf + po->po_used_size, 0,
           XQC_TEST_SEND_CTL_PKT_SIZE - po->po_used_size);
    po->po_used_size = XQC_TEST_SEND_CTL_PKT_SIZE;
    po->po_frame_types |= XQC_FRAME_BIT_PADDING;
    return po;
}

/* the bytes that the ack-eliciting packets of a queue count in flight */
static uint64_t
xqc_test_send_ctl_queued_bytes(xqc_list_head_t *head)
{
    xqc_list_head_t  *pos;
    xqc_packet_out_t *po;
    uint64_t          bytes = 0;

    xqc_list_for_each(pos, head)
    {
        po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if (XQC_IS_ACK_ELICITING(po->po_frame_types)) {
            bytes += po->po_used_size;
        }
    }
    return bytes;
}

/*
 * Freezing a path returns its unsent copies, such as those reinjection
 * scheduled on it, to the normal send queue. Once their originals are
 * acknowledged, they hold nothing left to deliver and reserve no window
 * on the active path: with room for the packets queued before the normal
 * ones and for one packet more, the round sends the fresh packet there.
 * Before, the copies took that room, the round sent nothing new, and with
 * nothing in flight nothing started another round.
 */
void
xqc_test_send_ctl_frozen_path_obsolete_copies_dropped(void)
{
    xqc_test_pair_t  *pair = xqc_test_send_ctl_two_path_pair();
    xqc_connection_t *conn = pair->client.conn;
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_path_ctx_t   *active = conn->conn_initial_path;
    xqc_path_ctx_t   *frozen = xqc_conn_find_path_by_path_id(conn, 1);
    xqc_send_ctl_t   *send_ctl = active->path_send_ctl;
    xqc_packet_out_t *origin[XQC_TEST_SEND_CTL_STALE_COPIES];
    xqc_packet_out_t *fresh;
    uint64_t          cwnd, room;
    size_t            i;

    /* packets sent on the active path, reinjected on the other one */
    for (i = 0; i < XQC_TEST_SEND_CTL_STALE_COPIES; i++) {
        origin[i] = xqc_packet_out_get(sq);
        CU_ASSERT_FATAL(origin[i] != NULL);
        xqc_test_send_ctl_sized_packet(conn, origin[i],
                                       XQC_TEST_SEND_CTL_STALE_PN + i);
        origin[i]->po_sent_time = 1;
        xqc_send_queue_insert_unacked(
            origin[i], &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);
        CU_ASSERT_FATAL(xqc_conn_try_reinject_packet(conn, origin[i])
                        == XQC_OK);
    }
    xqc_list_splice_tail_init(&frozen->path_reinj_tmp_buf,
                              &frozen->path_schedule_buf[XQC_SEND_TYPE_NORMAL]);
    CU_ASSERT_FATAL(frozen->path_schedule_bytes
                    == XQC_TEST_SEND_CTL_STALE_COPIES
                           * XQC_TEST_SEND_CTL_PKT_SIZE);
    CU_ASSERT(frozen->path_schedule_copies == XQC_TEST_SEND_CTL_STALE_COPIES);

    /* the freeze, then the acknowledgment of the originals */
    CU_ASSERT_FATAL(xqc_set_application_path_status(
                        frozen, XQC_APP_PATH_STATUS_FROZEN, XQC_TRUE)
                    == XQC_OK);
    CU_ASSERT_FATAL(
        xqc_list_empty(&frozen->path_schedule_buf[XQC_SEND_TYPE_NORMAL]));
    CU_ASSERT(frozen->path_schedule_copies == 0);
    for (i = 0; i < XQC_TEST_SEND_CTL_STALE_COPIES; i++) {
        origin[i]->po_acked = 1;
    }

    fresh = xqc_test_send_ctl_fresh_packet(conn);
    room = xqc_test_send_ctl_queued_bytes(&sq->sndq_pto_probe_packets)
           + xqc_test_send_ctl_queued_bytes(&sq->sndq_lost_packets)
           + xqc_test_send_ctl_queued_bytes(&sq->sndq_send_packets_high_pri)
           + XQC_TEST_SEND_CTL_PKT_SIZE + XQC_TEST_SEND_CTL_PKT_SIZE / 2;
    cwnd = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(
        send_ctl->ctl_cong);
    CU_ASSERT_FATAL(send_ctl->ctl_bytes_in_flight + room <= cwnd);
    send_ctl->ctl_bytes_in_flight = cwnd - room;
    pair->client.out_cnt = 0;

    /* a round, as the engine schedules and sends after its timers */
    xqc_conn_schedule_packets_to_paths(conn);
    xqc_conn_send_packets(conn);

    CU_ASSERT(fresh->po_flag & XQC_POF_IN_FLIGHT);
    CU_ASSERT(fresh->po_path_id == active->path_id);
    CU_ASSERT(pair->client.out_cnt > 0);
    CU_ASSERT(frozen->path_schedule_bytes == 0);

    xqc_test_pair_destroy(pair);
}

/*
 * The lossy transfer: each burst that the client writes is lost whole with
 * the probability below (per mille), as test_client drops a whole sendmmsg
 * batch with -x 20 and -d, and each datagram of the server on its own.
 * Every datagram that gets through takes the one-way delay (microseconds).
 * Each seed gives a run of the losses.
 */
#define XQC_TEST_SEND_CTL_LOSSY_DATA (256 * 1024)
#define XQC_TEST_SEND_CTL_LOSSY_PERMILLE 300
#define XQC_TEST_SEND_CTL_LOSSY_DELAY 500
#define XQC_TEST_SEND_CTL_LOSSY_SEEDS 64
#define XQC_TEST_SEND_CTL_LOSSY_STEPS 64
/* the window cap: a burst fits in what the pair keeps between deliveries */
#define XQC_TEST_SEND_CTL_LOSSY_MAX_BURST                                      \
    ((XQC_TEST_PAIR_MAX_DGRAMS / 2) * XQC_CONN_MAX_UDP_PAYLOAD_SIZE)
/* a wakeup further away than this ends a run: the PTO backed off */
#define XQC_TEST_SEND_CTL_LOSSY_MAX_WAIT (30 * 1000000)

/* the server of the lossy-transfer test reads and drops the stream data */
static int
xqc_test_send_ctl_drain_stream(xqc_stream_t *stream, void *user_data)
{
    unsigned char buf[4096];
    uint8_t       fin = 0;

    while (xqc_stream_recv(stream, buf, sizeof(buf), &fin) > 0) {
    }
    return 0;
}

/* whether the next datagram or burst is lost, from a xorshift state */
static xqc_bool_t
xqc_test_send_ctl_lossy_drop(uint64_t *state)
{
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    return *state % 1000 < XQC_TEST_SEND_CTL_LOSSY_PERMILLE;
}

/*
 * Packets to send, none in flight, and no timer that would start another
 * round: nothing will ever send them.
 */
static xqc_bool_t
xqc_test_send_ctl_send_stalled(xqc_connection_t *conn)
{
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_send_ctl_t   *send_ctl = conn->conn_initial_path->path_send_ctl;

    return (!xqc_list_empty(&sq->sndq_send_packets)
            || !xqc_list_empty(&sq->sndq_lost_packets))
           && send_ctl->ctl_bytes_in_flight == 0
           && !xqc_timer_is_set(&send_ctl->path_timer_manager,
                                XQC_TIMER_LOSS_DETECTION);
}

/*
 * One run of the lossy transfer, from its seed: whether a round left the
 * client stalled.
 */
static xqc_bool_t
xqc_test_send_ctl_lossy_transfer_stalls(uint64_t seed)
{
    static unsigned char data[XQC_TEST_SEND_CTL_LOSSY_DATA];
    xqc_conn_settings_t  settings;
    xqc_test_pair_t     *pair;
    xqc_connection_t    *conn;
    xqc_stream_t        *stream;
    xqc_bool_t           stalled = XQC_FALSE;
    uint64_t             state;
    size_t               i, kept;
    int                  step;

    /* a nonzero xorshift state, spread out from the seed */
    state = seed * 2654435761u + 88172645463325252ull;
    xqc_test_clock_start();
    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.cong_ctrl_callback = xqc_cubic_cb;
    settings.so_sndbuf = XQC_TEST_SEND_CTL_LOSSY_MAX_BURST;
    pair = xqc_test_pair_connect(&settings);
    CU_ASSERT_PTR_NOT_NULL_FATAL(pair);
    conn = pair->client.conn;
    pair->server.conn->app_proto_cbs.stream_cbs.stream_read_notify
        = xqc_test_send_ctl_drain_stream;
    stream = xqc_stream_create(pair->client.engine, &conn->scid_set.user_scid,
                               NULL, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    CU_ASSERT_FATAL(xqc_stream_send(stream, data, sizeof(data), 1)
                    == (ssize_t)sizeof(data));
    xqc_engine_main_logic(pair->client.engine);

    for (step = 0; step < XQC_TEST_SEND_CTL_LOSSY_STEPS && !stalled; step++) {
        if (pair->client.out_cnt > 0) {
            if (xqc_test_send_ctl_lossy_drop(&state)) {
                pair->client.out_cnt = 0;

            } else {
                xqc_test_clock_advance(XQC_TEST_SEND_CTL_LOSSY_DELAY);
                xqc_test_pair_deliver(&pair->client, &pair->server);
            }
        }

        if (pair->server.out_cnt > 0) {
            kept = 0;
            for (i = 0; i < pair->server.out_cnt; i++) {
                if (!xqc_test_send_ctl_lossy_drop(&state)) {
                    pair->server.out[kept++] = pair->server.out[i];
                }
            }
            pair->server.out_cnt = kept;
            xqc_test_clock_advance(XQC_TEST_SEND_CTL_LOSSY_DELAY);
            xqc_test_pair_deliver(&pair->server, &pair->client);
        }

        CU_ASSERT_FATAL(pair->client.conn != NULL && pair->server.conn != NULL);
        stalled = xqc_test_send_ctl_send_stalled(conn);

        /* nothing on the way: the next timer, a PTO or a delayed ACK */
        if (!stalled && pair->client.out_cnt == 0 && pair->server.out_cnt == 0)
        {
            if (pair->client.wake_after == 0
                || pair->client.wake_after > XQC_TEST_SEND_CTL_LOSSY_MAX_WAIT)
            {
                break;
            }
            xqc_test_clock_advance(pair->client.wake_after);
            xqc_engine_main_logic(pair->client.engine);
            xqc_engine_main_logic(pair->server.engine);
        }
    }

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
    return stalled;
}

/*
 * A transfer whose bursts and acknowledgments get lost never ends up with
 * data to send, nothing in flight and no timer armed. When the bursts of
 * data are lost and the PTO probes acknowledged, the copies queued for
 * retransmission of the packets that the probes got acknowledged hold
 * nothing left to send. Were they to take the congestion window, at its
 * minimum after the losses, the round would drop them unsent, send nothing
 * else and arm no timer, and the connection would wait for its idle
 * timeout.
 */
void
xqc_test_send_ctl_lost_batches_no_stall(void)
{
    uint64_t seed;

    for (seed = 0; seed < XQC_TEST_SEND_CTL_LOSSY_SEEDS; seed++) {
        CU_ASSERT(!xqc_test_send_ctl_lossy_transfer_stalls(seed));
    }
}

/*
 * The PTO line logs the RTT estimates and the PTO duration, all 64-bit
 * values, and the peer's max_ack_delay after them, each in full.
 */
void
xqc_test_send_ctl_pto_log(void)
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_test_send_ctl_log_t capture = {.match = "|pto_duration:"};
    xqc_log_callbacks_t callbacks = {0};
    xqc_log_callbacks_t *log_callbacks;
    void *log_user_data;
    xqc_pkt_num_space_t pns;
    char expected[128];

    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);

    callbacks.xqc_log_write_err = xqc_test_send_ctl_log_write;
    log_callbacks = conn->log->log_callbacks;
    log_user_data = conn->log->user_data;
    conn->log->log_level = XQC_LOG_DEBUG;
    conn->log->log_callbacks = &callbacks;
    conn->log->user_data = &capture;

    /* RTT estimates above 32 bits, no backoff */
    send_ctl->ctl_srtt = 0x100000001ULL;
    send_ctl->ctl_rttvar = 0x100000002ULL;
    send_ctl->ctl_first_rtt_sample_time = 1;
    send_ctl->ctl_pto_count = 0;
    conn->remote_settings.max_ack_delay = 25;

    xqc_send_ctl_get_pto_time_and_space(send_ctl, 0, &pns);

    /* the PTO duration is srtt + 4 * rttvar */
    snprintf(expected, sizeof(expected),
             "|srtt:%llu|rtt_var:%llu|pto_duration:%llu|",
             (unsigned long long)send_ctl->ctl_srtt,
             (unsigned long long)send_ctl->ctl_rttvar,
             (unsigned long long)(send_ctl->ctl_srtt
                                  + 4 * send_ctl->ctl_rttvar));
#if !defined(XQC_DISABLE_LOG) && !defined(XQC_ONLY_ERROR_LOG)
    CU_ASSERT(capture.lines == 1);
    CU_ASSERT_PTR_NOT_NULL(strstr(capture.line, expected));
    CU_ASSERT_PTR_NOT_NULL(
        strstr(capture.line, "|pto_cnt:0|max_ack_delay:25|"));
#else
    /* the PTO line is compiled out */
    CU_ASSERT(capture.lines == 0);
#endif

    conn->log->log_callbacks = log_callbacks;
    conn->log->user_data = log_user_data;
    xqc_engine_destroy(conn->engine);
}


/*
 * RFC 9000 14.4: the loss of a PMTU probe "SHOULD NOT trigger a congestion
 * control reaction" (also RFC 8899 3, item 7). Both tests arm the
 * persistent-congestion state; xqc_test_send_ctl_pc_lost_pmtud_probe
 * checks that a lost probe does not count toward persistent congestion.
 */
static void
xqc_test_send_ctl_lost_packet_cc(xqc_bool_t pmtud_probe)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_send_queue_t *sq = conn->conn_send_queue;
    CU_ASSERT_FATAL(send_ctl != NULL);
    CU_ASSERT_FATAL(send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd != NULL);
    conn->remote_settings.max_ack_delay = 25;

    xqc_test_send_ctl_arm_pc_state(send_ctl, 10000, 2000, 8000, 1);

    xqc_packet_out_t *po = xqc_test_send_ctl_seed_lost_packet(conn, 1, 1);
    CU_ASSERT_FATAL(po != NULL);
    if (pmtud_probe) {
        po->po_flag |= XQC_POF_PMTUD_PROBING;
    }

    uint64_t cwnd_before = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(
        send_ctl->ctl_cong);
    uint64_t lost_before = send_ctl->ctl_lost_pkts_number;
    uint64_t detected_before = conn->detected_loss_cnt;

    xqc_send_ctl_detect_lost(send_ctl, sq, XQC_PNS_APP_DATA, 1000000);

    uint64_t cwnd_after = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(
        send_ctl->ctl_cong);

    /* Either way the packet leaves the unacked list. */
    CU_ASSERT(xqc_list_empty(&sq->sndq_unacked_packets[XQC_PNS_APP_DATA]));

    if (pmtud_probe) {
        CU_ASSERT_EQUAL(cwnd_after, cwnd_before);
        CU_ASSERT_EQUAL(send_ctl->sampler.loss, 0);
        CU_ASSERT_EQUAL(send_ctl->ctl_lost_pkts_number, lost_before);
        CU_ASSERT_EQUAL(conn->detected_loss_cnt, detected_before);
        CU_ASSERT_EQUAL(send_ctl->ctl_srtt, 10000);
        CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, 8000);

    } else {
        CU_ASSERT(cwnd_after < cwnd_before);
        CU_ASSERT_EQUAL(send_ctl->sampler.loss, 1);
        CU_ASSERT_EQUAL(send_ctl->ctl_lost_pkts_number, lost_before + 1);
        CU_ASSERT_EQUAL(conn->detected_loss_cnt, detected_before + 1);
    }

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_send_ctl_lost_pmtud_probe_no_cc_reaction(void)
{
    xqc_test_send_ctl_lost_packet_cc(XQC_TRUE);
}


void
xqc_test_send_ctl_lost_packet_cc_reaction(void)
{
    xqc_test_send_ctl_lost_packet_cc(XQC_FALSE);
}


static xqc_bool_t
xqc_test_send_ctl_is_unacked(xqc_connection_t *conn, xqc_packet_out_t *po)
{
    xqc_list_head_t *head, *pos;

    head = &conn->conn_send_queue->sndq_unacked_packets[XQC_PNS_APP_DATA];
    xqc_list_for_each(pos, head) {
        if (xqc_list_entry(pos, xqc_packet_out_t, po_list) == po) {
            return XQC_TRUE;
        }
    }

    return XQC_FALSE;
}

/* A copy of a lost packet, sent again and still in flight. */
static xqc_packet_out_t *
xqc_test_send_ctl_sent_copy(xqc_connection_t *conn, xqc_packet_out_t *origin)
{
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_packet_out_t *copy = xqc_packet_out_get(sq);
    if (copy == NULL) {
        return NULL;
    }

    xqc_packet_out_copy(copy, origin);
    copy->po_flag |= XQC_POF_IN_FLIGHT;
    xqc_send_queue_insert_unacked(copy,
                                  &sq->sndq_unacked_packets[XQC_PNS_APP_DATA],
                                  sq);
    return copy;
}

/*
 * Loss detection walks the unacked packets of every path, and first asks
 * xqc_send_ctl_indirectly_ack_or_drop_po() whether a packet is done with:
 * a copy whose original was acknowledged, and a datagram that was dropped,
 * or whose original was, leave the unacked list. An acknowledged original
 * that a copy still refers to is done with too, and leaves with the copy.
 */
void
xqc_test_send_ctl_indirect_ack_or_drop_releases(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_packet_out_t *origin = xqc_test_send_ctl_seed_lost_packet(conn, 1, 1);
    CU_ASSERT_FATAL(origin != NULL);
    origin->po_flag &= ~XQC_POF_IN_FLIGHT;
    xqc_packet_out_t *copy = xqc_test_send_ctl_sent_copy(conn, origin);
    CU_ASSERT_FATAL(copy != NULL);
    origin->po_acked = 1;

    CU_ASSERT(xqc_send_ctl_indirectly_ack_or_drop_po(conn, origin));
    CU_ASSERT(xqc_test_send_ctl_is_unacked(conn, origin));
    CU_ASSERT(xqc_send_ctl_indirectly_ack_or_drop_po(conn, copy));
    CU_ASSERT(!xqc_test_send_ctl_is_unacked(conn, copy));
    CU_ASSERT(!xqc_test_send_ctl_is_unacked(conn, origin));

    xqc_packet_out_t *dgram = xqc_test_send_ctl_seed_lost_packet(conn, 3, 1);
    CU_ASSERT_FATAL(dgram != NULL);
    dgram->po_frame_types = XQC_FRAME_BIT_DATAGRAM;
    dgram->po_flag |= XQC_POF_DROPPED_DGRAM;
    CU_ASSERT(xqc_send_ctl_indirectly_ack_or_drop_po(conn, dgram));
    CU_ASSERT(!xqc_test_send_ctl_is_unacked(conn, dgram));

    origin = xqc_test_send_ctl_seed_lost_packet(conn, 4, 1);
    CU_ASSERT_FATAL(origin != NULL);
    origin->po_frame_types = XQC_FRAME_BIT_DATAGRAM;
    origin->po_flag &= ~XQC_POF_IN_FLIGHT;
    copy = xqc_test_send_ctl_sent_copy(conn, origin);
    CU_ASSERT_FATAL(copy != NULL);
    origin->po_flag |= XQC_POF_DROPPED_DGRAM;
    CU_ASSERT(xqc_send_ctl_indirectly_ack_or_drop_po(conn, copy));
    CU_ASSERT(!xqc_test_send_ctl_is_unacked(conn, copy));
    CU_ASSERT(!xqc_test_send_ctl_is_unacked(conn, origin));

    xqc_engine_destroy(conn->engine);
}

/*
 * A packet that still waits for its acknowledgment stays, and so does one
 * acknowledged through a copy on a path the connection does not have.
 */
void
xqc_test_send_ctl_indirect_ack_or_drop_keeps(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_packet_out_t *po = xqc_test_send_ctl_seed_lost_packet(conn, 1, 1);
    CU_ASSERT_FATAL(po != NULL);
    CU_ASSERT(!xqc_send_ctl_indirectly_ack_or_drop_po(conn, po));
    CU_ASSERT(xqc_test_send_ctl_is_unacked(conn, po));
    CU_ASSERT(po->po_flag & XQC_POF_IN_FLIGHT);

    xqc_packet_out_t *dgram = xqc_test_send_ctl_seed_lost_packet(conn, 2, 1);
    CU_ASSERT_FATAL(dgram != NULL);
    dgram->po_frame_types = XQC_FRAME_BIT_DATAGRAM;
    CU_ASSERT(!xqc_send_ctl_indirectly_ack_or_drop_po(conn, dgram));
    CU_ASSERT(xqc_test_send_ctl_is_unacked(conn, dgram));
    CU_ASSERT(dgram->po_flag & XQC_POF_IN_FLIGHT);

    xqc_packet_out_t *origin = xqc_test_send_ctl_seed_lost_packet(conn, 3, 1);
    CU_ASSERT_FATAL(origin != NULL);
    origin->po_flag &= ~XQC_POF_IN_FLIGHT;
    xqc_packet_out_t *copy = xqc_test_send_ctl_sent_copy(conn, origin);
    CU_ASSERT_FATAL(copy != NULL);
    copy->po_path_id = 7;
    origin->po_acked = 1;
    CU_ASSERT(xqc_conn_find_path_by_path_id(conn, 7) == NULL);
    CU_ASSERT(!xqc_send_ctl_indirectly_ack_or_drop_po(conn, copy));
    CU_ASSERT(xqc_test_send_ctl_is_unacked(conn, copy));
    CU_ASSERT(xqc_test_send_ctl_is_unacked(conn, origin));

    xqc_engine_destroy(conn->engine);
}

/*
 * RFC 9002 Section 6.2.1: each PTO expiry doubles the PTO period. xquic caps
 * the backoff at 2^16, and pto_count keeps growing while no acknowledgment
 * arrives, so the period stays at the cap however many PTOs expire.
 */
static xqc_usec_t
xqc_test_pto_deadline(xqc_send_ctl_t *send_ctl, unsigned pto_count)
{
    xqc_pkt_num_space_t pns = XQC_PNS_N;

    send_ctl->ctl_pto_count = pto_count;
    xqc_usec_t t = xqc_send_ctl_get_pto_time_and_space(send_ctl, 0, &pns);
    CU_ASSERT_EQUAL(pns, XQC_PNS_APP_DATA);
    return t;
}

static xqc_connection_t *
xqc_test_pto_backoff_conn(xqc_usec_t last_sent)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;

    /* PTO period without backoff: 30 + max(4 * 5, 1) + 25 = 75 ms */
    conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    conn->remote_settings.max_ack_delay = 25;
    conn->conn_settings.pto_backoff_factor = 2.0;
    send_ctl->ctl_srtt = 30000;
    send_ctl->ctl_rttvar = 5000;
    send_ctl->ctl_first_rtt_sample_time = 1;
    send_ctl->ctl_bytes_in_flight = 1200;
    /*
     * the connect left the ClientHello in flight in the Initial space, and
     * its PTO would come first under a clock before last_sent: isolate the
     * Application Data branch
     */
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_INIT] = 0;
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_HSK] = 0;
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_APP_DATA] = 1200;
    send_ctl->ctl_time_of_last_sent_ack_eliciting_packet[XQC_PNS_APP_DATA]
        = last_sent;
    return conn;
}

static void
xqc_test_pto_backoff_conn_destroy(xqc_connection_t *conn)
{
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;

    send_ctl->ctl_bytes_in_flight = 0;
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_APP_DATA] = 0;
    send_ctl->ctl_pto_count = 0;
    xqc_engine_destroy(conn->engine);
}

void
xqc_test_pto_backoff_doubles(void)
{
    xqc_usec_t        last_sent = 1000000000;
    xqc_connection_t *conn = xqc_test_pto_backoff_conn(last_sent);
    xqc_send_ctl_t   *send_ctl = conn->conn_initial_path->path_send_ctl;

    CU_ASSERT_EQUAL(xqc_test_pto_deadline(send_ctl, 0), last_sent + 75000);
    CU_ASSERT_EQUAL(xqc_test_pto_deadline(send_ctl, 1), last_sent + 2 * 75000);
    CU_ASSERT_EQUAL(xqc_test_pto_deadline(send_ctl, 16),
                    last_sent + 65536 * 75000ULL);

    xqc_test_pto_backoff_conn_destroy(conn);
}

void
xqc_test_pto_backoff_capped_after_30_ptos(void)
{
    xqc_usec_t        last_sent = 1000000000;
    xqc_connection_t *conn = xqc_test_pto_backoff_conn(last_sent);
    xqc_send_ctl_t   *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_usec_t        capped = last_sent + 65536 * 75000ULL;
    unsigned          counts[] = {17, 30, 31, 32, 33, 64, 1000, 0xffffffff};

    for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
        CU_ASSERT_EQUAL(xqc_test_pto_deadline(send_ctl, counts[i]), capped);
    }

    xqc_test_pto_backoff_conn_destroy(conn);
}

/*
 * RFC 9002 Appendix A.9: OnLossDetectionTimeout ends with
 * SetLossDetectionTimer(), which keeps a timer armed while ack-eliciting
 * packets are in flight, also when their PTO deadline has already passed.
 * The caller runs on the virtual clock (xqc_test_clock.h).
 */
static void
xqc_test_send_ctl_ld_timer_case(xqc_usec_t sent_ago, unsigned expected_pto)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_send_ctl_t   *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_timer_t      *timer
        = &send_ctl->path_timer_manager.timer[XQC_TIMER_LOSS_DETECTION];

    /* PTO period: 20 + max(4 * 10, 1) + 25 = 85 ms */
    conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    conn->remote_settings.max_ack_delay = 25;
    send_ctl->ctl_srtt = 20000;
    send_ctl->ctl_rttvar = 10000;
    send_ctl->ctl_first_rtt_sample_time = 1;

    xqc_packet_out_t *po = xqc_packet_out_get(sq);
    CU_ASSERT_FATAL(po != NULL);
    po->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    po->po_pkt.pkt_pns = XQC_PNS_APP_DATA;
    po->po_pkt.pkt_num = 1;
    po->po_path_id = send_ctl->ctl_path->path_id;
    po->po_frame_types = XQC_FRAME_BIT_PING;
    po->po_used_size = 100;
    po->po_sent_time = xqc_test_clock_now() - sent_ago;
    po->po_flag = XQC_POF_IN_FLIGHT;
    send_ctl->ctl_bytes_in_flight = 100;
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_APP_DATA] = 100;
    send_ctl->ctl_time_of_last_sent_ack_eliciting_packet[XQC_PNS_APP_DATA]
        = po->po_sent_time;
    xqc_send_queue_insert_unacked(
        po, &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);

    xqc_send_ctl_set_loss_detection_timer(send_ctl);
    CU_ASSERT_FATAL(timer->timer_is_set);

    /* the PTO fires at its deadline and re-arms the timer */
    xqc_test_clock_set(xqc_max(timer->expire_time, xqc_test_clock_now()));
    xqc_timer_expire(&send_ctl->path_timer_manager, xqc_test_clock_now());
    CU_ASSERT_EQUAL(send_ctl->ctl_pto_count, expected_pto);
    CU_ASSERT(timer->timer_is_set);
    CU_ASSERT(timer->expire_time > xqc_test_clock_now());

    xqc_engine_destroy(conn->engine);
}

/* a PTO deadline ahead of now: the timer is re-armed at the doubled period */
void
xqc_test_send_ctl_pto_rearm(void)
{
    xqc_test_clock_start();
    xqc_test_send_ctl_ld_timer_case(0, 1);
    xqc_test_clock_stop();
}

/* the packet left 10 s ago: the re-armed deadline has passed too */
void
xqc_test_send_ctl_pto_rearm_past_deadline(void)
{
    xqc_test_clock_start();
    xqc_test_send_ctl_ld_timer_case(10000000, 1);
    xqc_test_clock_stop();
}

/*
 * A copy that xqc_send_queue_maybe_remove_unacked() already put back in the
 * free list is left alone by a second call, as a redundant-scheduler replica
 * released twice is: it is not counted as freed twice, and its original
 * gets one reference back, not two.
 */
void
xqc_test_send_queue_remove_freed_packet_again(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);
    xqc_send_queue_t *sq = conn->conn_send_queue;

    xqc_packet_out_t *origin = xqc_test_send_ctl_seed_lost_packet(conn, 1, 1);
    CU_ASSERT_FATAL(origin != NULL);
    origin->po_flag &= ~XQC_POF_IN_FLIGHT;
    xqc_packet_out_t *copy1 = xqc_test_send_ctl_sent_copy(conn, origin);
    xqc_packet_out_t *copy2 = xqc_test_send_ctl_sent_copy(conn, origin);
    CU_ASSERT_FATAL(copy1 != NULL && copy2 != NULL);
    CU_ASSERT_FATAL(origin->po_origin_ref_cnt == 2);

    xqc_send_queue_maybe_remove_unacked(copy1, sq, NULL);
    CU_ASSERT(!xqc_test_send_ctl_is_unacked(conn, copy1));
    CU_ASSERT_EQUAL(origin->po_origin_ref_cnt, 1);
    uint64_t used = sq->sndq_packets_used;
    uint64_t freed = sq->sndq_packets_free;

    xqc_send_queue_maybe_remove_unacked(copy1, sq, NULL);
    CU_ASSERT_EQUAL(sq->sndq_packets_used, used);
    CU_ASSERT_EQUAL(sq->sndq_packets_free, freed);
    CU_ASSERT_EQUAL(origin->po_origin_ref_cnt, 1);
    CU_ASSERT(xqc_test_send_ctl_is_unacked(conn, origin));
    CU_ASSERT(xqc_test_send_ctl_is_unacked(conn, copy2));

    xqc_engine_destroy(conn->engine);
}
