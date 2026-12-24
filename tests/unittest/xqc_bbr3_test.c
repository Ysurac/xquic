/* Copyright (c) 2026, mp0rta */
#include <CUnit/CUnit.h>
#include "xquic/xquic.h"
#ifdef XQC_ENABLE_BBR3
#include "src/congestion_control/xqc_bbr3.h"
#include "xqc_common_test.h"
#include "src/transport/xqc_engine.h"

void xqc_test_bbr3(void);
void xqc_test_bbr3_delay(void);
void xqc_test_bbr3_rapid(void);
void xqc_test_bbr3_loss(void);

static void
tick(xqc_bbr3_t *b, xqc_sample_t *s)
{
    s->now += 10000;
    s->prior_delivered = s->total_acked;
    s->total_acked += s->acked;
    s->po_sent_time = s->now - 10000;
    xqc_bbr3_cb.xqc_cong_ctl_on_ack_multiple_pkts(b, s);
}

void xqc_test_bbr3_options(void);

void
xqc_test_bbr3_options(void)
{
    xqc_bbr3_t b;
    xqc_cc_params_t cfg = {.cc_optimization_flags =
        XQC_BBR3_FLAG_DELAY_EXIT | XQC_BBR3_FLAG_HYSTART |
        XQC_BBR3_FLAG_FEEDBACK | XQC_BBR3_FLAG_PTO_SEED | XQC_BBR3_FLAG_RANGES};
    xqc_send_ctl_t ctl = {.ctl_cong = &b, .ctl_bytes_in_flight = 12000};
    xqc_sample_t s = {.acked = 1200, .interval = 10000, .delivered = 12000,
                      .rtt = 250000};
    xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&b, &s, cfg);
    tick(&b, &s);
    CU_ASSERT_FALSE(b.hystart);
    s.rtt = s.interval = 300000;
    xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&b, &s, cfg);
    tick(&b, &s);
    CU_ASSERT_TRUE(b.hystart);
    CU_ASSERT_EQUAL(b.cwnd, 36000);
    CU_ASSERT_EQUAL(b.pacing, 240000);
    s.prior_inflight = b.cwnd;
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.cwnd, 37200);
    s.prior_inflight = 0;
    for (int i = 0; i < 5; i++) {
        tick(&b, &s);
    }
    CU_ASSERT_EQUAL(b.hystart_ref, 300000);
    CU_ASSERT_FALSE(xqc_bbr3_hold(&ctl, s.now + 51000, 25000));
    s.rtt = 400000;
    for (int i = 0; i < 8; i++) {
        tick(&b, &s);
    }
    CU_ASSERT_EQUAL(b.excess, 2);
    s.rtt = 340000;
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.excess, 0);
    s.rtt = 375001;
    for (int i = 0; i < 12; i++) {
        tick(&b, &s);
    }
    CU_ASSERT_TRUE(b.hystart);
    tick(&b, &s);
    CU_ASSERT_FALSE(b.hystart);
    CU_ASSERT_TRUE(b.full);

    s.rtt = s.interval = 10000;
    xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&b, &s, cfg);
    for (int i = 0; i < 5; i++) {
        tick(&b, &s);
    }
    CU_ASSERT_EQUAL(b.mode, B3_CRUISE);
    CU_ASSERT_FALSE(xqc_bbr3_hold(&ctl, s.now + 49999, 25000));
    CU_ASSERT_TRUE(xqc_bbr3_hold(&ctl, s.now + 50000, 25000));
    s.now += 50000;
    tick(&b, &s);
    CU_ASSERT_FALSE(b.gap);
    xqc_bbr3_pto(&ctl, s.now + 1);
    CU_ASSERT_EQUAL(b.pto_seed, 12000);
    xqc_bbr3_pto(&ctl, s.now + 2);
    CU_ASSERT_EQUAL(b.pto_stamp, s.now + 1);
    CU_ASSERT_FALSE(xqc_bbr3_hold(&ctl, s.now + 60000, 25000));
    tick(&b, &s);
    CU_ASSERT_FALSE(b.resuming);
    tick(&b, &s);
    CU_ASSERT_TRUE(b.resuming);
    CU_ASSERT_EQUAL(b.cwnd, 12000);
    tick(&b, &s);
    CU_ASSERT(b.cwnd > 12000);
    CU_ASSERT_EQUAL(b.gain, 125);
    CU_ASSERT_EQUAL(b.pto_stamp, 0);
    xqc_bbr3_pto(&ctl, s.now);
    xqc_bbr3_cb.xqc_cong_ctl_reset_cwnd(&b);
    CU_ASSERT_EQUAL(b.pto_stamp, 0);
    CU_ASSERT_EQUAL(b.options, cfg.cc_optimization_flags);

    s.rtt = 300000;
    xqc_packet_out_t false_loss = {.po_used_size = 1200};
    xqc_bbr3_loss(&ctl, &false_loss, s.now);
    tick(&b, &s);
    CU_ASSERT_TRUE(b.full);
    xqc_bbr3_acked(&ctl, &false_loss);
    CU_ASSERT_FALSE(b.full);
    CU_ASSERT_EQUAL(b.hystart_lost, 0);
    s.rtt = 10000;

    for (int sparse = 0; sparse < 2; sparse++) {
        xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&b, &s, cfg);
        xqc_packet_out_t lost[6] = {0};
        for (int i = 0; i < 6; i++) {
            lost[i].po_used_size = 500 + i;
            lost[i].po_tx_in_flight = 20000;
            lost[i].po_pkt.pkt_num = 1 + i * (sparse + 1);
            xqc_bbr3_loss(&ctl, &lost[i], s.now);
        }
        CU_ASSERT_EQUAL(b.lost, 3015);
        CU_ASSERT_EQUAL(b.loss_events, sparse ? 6 : 1);
        tick(&b, &s);
        CU_ASSERT_EQUAL(b.full, sparse);
    }
}

void
xqc_test_bbr3_rapid(void)
{
    for (int i = 0; i < 3; i++) {
        xqc_bbr3_t rapid;
        xqc_cc_params_t params = {.cc_optimization_flags = i ? XQC_BBR3_FLAG_RAPID : 0};
        xqc_sample_t ack = {.acked = 1200, .delivered = 120000, .interval = 10000,
                            .rtt = i == 2 ? 300000 : 10000};
        xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&rapid, &ack, params);
        for (int j = 0; j < 4; j++) {
            tick(&rapid, &ack);
        }
        CU_ASSERT_EQUAL(rapid.mode, B3_CRUISE);
        if (!i) {
            CU_ASSERT(rapid.wait >= 2000000 && rapid.wait < 3000000);
            continue;
        }
        CU_ASSERT(rapid.wait >= ack.rtt && rapid.wait <= ack.rtt + (i == 2 ? 300000 : 250000));
        ack.now += rapid.wait;
        tick(&rapid, &ack);
        CU_ASSERT_EQUAL(rapid.mode, B3_REFILL);
        tick(&rapid, &ack);
        CU_ASSERT_EQUAL(rapid.mode, B3_UP);
        for (int j = 0; j < 30 && rapid.wait < 2000000; j++) {
            ack.now += rapid.mode == B3_CRUISE ? rapid.wait : 0;
            tick(&rapid, &ack);
        }
        CU_ASSERT_EQUAL(rapid.rapid_stale, 4);
        CU_ASSERT(rapid.wait >= 2000000 && rapid.wait < 3000000);
        /* Growth at exactly 16/15 restores rapid probing for the next DOWN. */
        ack.delivered = 128000;
        for (int j = 0; j < 12 && rapid.wait >= 2000000; j++) {
            ack.now += rapid.mode == B3_CRUISE ? rapid.wait : 0;
            tick(&rapid, &ack);
        }
        CU_ASSERT_EQUAL(rapid.rapid_bw, 12800000);
        CU_ASSERT(rapid.wait >= ack.rtt && rapid.wait <= ack.rtt + (i == 2 ? 300000 : 250000));
        xqc_bbr3_cb.xqc_cong_ctl_reset_cwnd(&rapid);
        CU_ASSERT(!rapid.rapid_stale && !rapid.rapid_bw && rapid.options == XQC_BBR3_FLAG_RAPID);
    }
}

void
xqc_test_bbr3_delay(void)
{
    xqc_bbr3_t b;
    xqc_cc_params_t delay = {.cc_optimization_flags = XQC_BBR3_FLAG_DELAY_EXIT};
    for (int test = 0; test < 4; test++) {
        xqc_sample_t s = {.acked = 1200, .delivered = 12000, .interval = 10000,
                          .rtt = test == 1 ? 128 : 10000, .bytes_inflight = 50000,
                          .is_app_limited = 1};
        xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&b, &s, test ? delay : (xqc_cc_params_t){0});
        tick(&b, &s);
        s.rtt = test == 2 ? 12628 : 12629;
        for (int i = 0; i < 13; i++) {
            tick(&b, &s);
        }
        CU_ASSERT_EQUAL(b.mode, B3_STARTUP);
        CU_ASSERT_EQUAL(b.excess, test == 3 ? 7 : 0);
        tick(&b, &s);
        CU_ASSERT_EQUAL(b.mode, test == 3 ? B3_DRAIN : B3_STARTUP);
    }
    xqc_bbr3_cb.xqc_cong_ctl_reset_cwnd(&b);
    CU_ASSERT(b.delay_exit && b.delay_up && !b.sampled_at && !b.excess);
    const uint32_t flags[] = {XQC_BBR3_FLAG_DELAY_EXIT,
        XQC_BBR3_FLAG_DELAY_STARTUP, XQC_BBR3_FLAG_DELAY_UP, 0};
    for (unsigned i = 0; i < 4; i++) {
        delay.cc_optimization_flags = flags[i];
        xqc_sample_t rising = {.acked = 1200, .delivered = 12000, .interval = 10000,
                               .rtt = 10000, .bytes_inflight = 50000, .is_app_limited = 1};
        xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&b, &rising, delay);
        tick(&b, &rising);
        rising.rtt = 14000;
        for (int j = 0; j < 14; j++) {
            tick(&b, &rising);
        }
        CU_ASSERT_EQUAL(b.mode, i < 2 ? B3_DRAIN : B3_STARTUP);
        xqc_sample_t s = {.acked = 1200, .delivered = 12000, .interval = 10000,
                          .rtt = 10000};
        xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&b, &s, delay);
        for (int i = 0; i < 5; i++) {
            tick(&b, &s);
        }
        s.now += 3000000;
        tick(&b, &s);
        s.is_app_limited = 1;
        tick(&b, &s);
        CU_ASSERT_EQUAL(b.mode, B3_UP);
        s.rtt = 14000;
        for (int i = 0; i < 6; i++) {
            tick(&b, &s);
            CU_ASSERT_EQUAL(b.mode, B3_UP);
        }
        tick(&b, &s);
        CU_ASSERT_EQUAL(b.mode, i == 0 || i == 2 ? B3_DOWN : B3_UP);
    }
}

void
xqc_test_bbr3(void)
{
    xqc_bbr3_t b;
    xqc_sample_t s = {.acked = 1200,
                      .delivered = 12000,
                      .interval = 10000,
                      .rtt = 10000,
                      .bytes_inflight = 50000};
    xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&b, &s, (xqc_cc_params_t){0});
    CU_ASSERT_EQUAL(b.pacing, 33240000);
    CU_ASSERT_EQUAL(b.cwnd, 12000);
    for (int i = 0; i < 4; i++) {
        tick(&b, &s);
        CU_ASSERT_EQUAL(b.round, i + 1);
        CU_ASSERT_EQUAL(b.max_bw, 1200000);
        CU_ASSERT_EQUAL(b.mode, i == 3 ? B3_DRAIN : B3_STARTUP);
    }
    CU_ASSERT_EQUAL(b.gain, 50);
    for (int i = 0; i < 4; i++) {
        tick(&b, &s);
    }
    CU_ASSERT_EQUAL(b.mode, B3_DOWN);
    s.bytes_inflight = 0;
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.mode, B3_CRUISE);
    s.now += 3000000;
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.mode, B3_REFILL);
    s.is_app_limited = 1;
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.mode, B3_UP);
    for (int i = 0; i < 5; i++) {
        tick(&b, &s);
    }
    CU_ASSERT_EQUAL(b.mode, B3_UP);
    s.is_app_limited = 0;
    for (int i = 0; i < 3; i++) {
        tick(&b, &s);
    }
    CU_ASSERT_EQUAL(b.mode, B3_DOWN);
    s.now += 10000001;
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.mode, B3_RTT);
    CU_ASSERT_EQUAL(b.cwnd, 6000);
    s.now += 200000;
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.mode, B3_CRUISE);
}

void
xqc_test_bbr3_loss(void)
{
    xqc_bbr3_t b;
    xqc_send_ctl_t ctl = {.ctl_cong = &b};
    xqc_sample_t s = {.acked = 1200,
                      .delivered = 1200,
                      .interval = 10000,
                      .bytes_inflight = 50000,
                      .tx_in_flight = 20000,
                      .is_app_limited = 1};
    xqc_packet_out_t p[6] = {0};
    xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&b, &s, (xqc_cc_params_t){0});
    for (int i = 0; i < 6; i++) {
        p[i].po_used_size = 500 + i;
        p[i].po_tx_in_flight = 20000;
        xqc_bbr3_loss(&ctl, &p[i], 100);
    }
    CU_ASSERT_EQUAL(b.lost, 3015);
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.mode, B3_DRAIN);
    for (int i = 0; i < 5; i++) {
        xqc_bbr3_acked(&ctl, &p[i]);
    }
    CU_ASSERT_TRUE(b.full);
    xqc_bbr3_acked(&ctl, &p[5]);
    CU_ASSERT_FALSE(b.full);
    CU_ASSERT_EQUAL(b.mode, B3_STARTUP);
    /* A lost PTO copy counts once but cannot justify undo. */
    xqc_packet_out_t copy = {.po_origin = &p[0], .po_used_size = 777,
                             .po_path_flag = XQC_PATH_SPECIFIED_BY_PTO};
    xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&b, &s, (xqc_cc_params_t){0});
    xqc_bbr3_loss(&ctl, &copy, s.now);
    xqc_bbr3_loss(&ctl, &copy, s.now);
    CU_ASSERT_EQUAL(b.lost, 777);
    CU_ASSERT_EQUAL(b.outstanding, 0);
    xqc_bbr3_loss(&ctl, &p[0], s.now);
    xqc_bbr3_acked(&ctl, &p[0]);
    xqc_bbr3_acked(&ctl, &copy);
    CU_ASSERT_EQUAL(b.recovery, s.now);
    CU_ASSERT_EQUAL(b.loss_events, 2);

    /* A normal plateau must survive undo of one unrelated loss. */
    xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&b, &s, (xqc_cc_params_t){0});
    s.is_app_limited = 0;
    for (int i = 0; i < 3; i++) {
        tick(&b, &s);
    }
    xqc_bbr3_loss(&ctl, &p[0], s.now);
    tick(&b, &s);
    CU_ASSERT_TRUE(b.full);
    xqc_bbr3_acked(&ctl, &p[0]);
    CU_ASSERT_TRUE(b.full);
    xqc_bbr3_cb.xqc_cong_ctl_reset_cwnd(&b);
    CU_ASSERT_EQUAL(b.cwnd, 2400);
}

void xqc_test_bbr3_mp(void);
void
xqc_test_bbr3_mp(void)
{
    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);
    xqc_conn_settings_t settings = {.proto_version = XQC_VERSION_V1,
                                    .cong_ctrl_callback = xqc_bbr3_cb};
    xqc_conn_ssl_config_t ssl = {0};
    const xqc_cid_t *cid = xqc_connect(engine, &settings, NULL, 0, "", 0, &ssl,
                                       NULL, 0, "transport", NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(cid);
    xqc_connection_t *conn = xqc_engine_conns_hash_find(engine, cid, 's');
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_EQUAL((uintptr_t)conn % _Alignof(xqc_connection_t), 0);
    xqc_path_ctx_t *path = conn->conn_initial_path;
    xqc_path_ctx_t other = {.parent_conn = conn, .path_id = 1};
    other.path_send_ctl = xqc_send_ctl_create(&other);
    CU_ASSERT_PTR_NOT_NULL_FATAL(other.path_send_ctl);
    xqc_send_ctl_t *ctl = path->path_send_ctl;
    xqc_bbr3_t *b = ctl->ctl_cong, *peer = other.path_send_ctl->ctl_cong;
    CU_ASSERT_PTR_NOT_EQUAL_FATAL(b, peer);
    CU_ASSERT_EQUAL(xqc_pacing_rate_calc(&ctl->ctl_pacing), 33240000);
    xqc_packet_out_t data = {.po_used_size = 100, .po_frame_types = XQC_FRAME_BIT_STREAM};
    b->options = XQC_BBR3_FLAG_FEEDBACK;
    b->mode = B3_CRUISE;
    b->flight_start = b->last_feedback = 1;
    ctl->ctl_bytes_in_flight = 1200;
    CU_ASSERT_FALSE(xqc_send_ctl_can_send(ctl, &data, 0));
    data.po_flag = XQC_POF_TLP;
    CU_ASSERT_TRUE(xqc_send_ctl_can_send(ctl, &data, 0));
    data.po_flag = 0;
    data.po_frame_types |= XQC_FRAME_BIT_ACK_MP;
    CU_ASSERT_TRUE(xqc_send_ctl_can_send(ctl, &data, 0));
    ctl->ctl_bytes_in_flight = 0;
    xqc_bbr3_cb.xqc_cong_ctl_init_bbr(b, &ctl->sampler, (xqc_cc_params_t){0});
    xqc_send_queue_t *q = conn->conn_send_queue;
    xqc_pn_ctl_t *pn = path->path_pn_ctl;
    xqc_packet_out_t *p = xqc_packet_out_get(q);
    CU_ASSERT_PTR_NOT_NULL_FATAL(p);
    p->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    p->po_pkt.pkt_pns = XQC_PNS_APP_DATA;
    p->po_pkt.pkt_num = 103;
    p->po_path_id = path->path_id;
    uint32_t before = ctl->ctl_bytes_in_flight;
    uint64_t sent = ctl->ctl_delivered_time + 110000;
    p->po_sent_time = sent;
    p->po_frame_types = XQC_FRAME_BIT_PING;
    p->po_used_size = 931;
    b->options = XQC_BBR3_FLAG_FEEDBACK;
    ctl->ctl_app_limited = 0;
    b->last_feedback = sent - 100000;
    b->mode = B3_CRUISE;
    xqc_send_ctl_on_packet_sent(ctl, pn, p, sent);
    CU_ASSERT_FALSE(xqc_bbr3_hold(ctl, sent + 49999, 25000));
    CU_ASSERT_TRUE(xqc_bbr3_hold(ctl, sent + 50000, 25000));
    xqc_bbr3_cb.xqc_cong_ctl_init_bbr(b, &ctl->sampler, (xqc_cc_params_t){0});
    xqc_send_queue_insert_unacked(p, &q->sndq_unacked_packets[XQC_PNS_APP_DATA],
                                  q);
    pn->ctl_largest_sent[XQC_PNS_APP_DATA] = 103;
    pn->ctl_packet_number[XQC_PNS_APP_DATA] = 104;
    pn->ctl_next_skip_chance = 0;
    xqc_ack_info_t a = {
        .pns = XQC_PNS_APP_DATA, .path_id = path->path_id, .n_ranges = 1};
    a.ranges[0].low = a.ranges[0].high = 103;
    CU_ASSERT_EQUAL(ctl->ctl_bytes_in_flight, before + 931);
    for (int i = 0; i < 2; i++) {
        CU_ASSERT_EQUAL(xqc_send_ctl_on_ack_received(
                            ctl, pn, q, &a, sent + 10000 + i, XQC_FALSE),
                        XQC_OK);
        CU_ASSERT_EQUAL(b->round, 1);
        if (!i) {
            CU_ASSERT_TRUE_FATAL(ctl->sampler.interval >= 10000);
            CU_ASSERT_EQUAL(b->max_bw, 931000000ULL / ctl->sampler.interval);
        }
        CU_ASSERT_EQUAL(b->min_rtt, 0);
        CU_ASSERT_EQUAL(ctl->ctl_delivered, 931);
        CU_ASSERT_EQUAL(ctl->ctl_bytes_in_flight, before);
        CU_ASSERT_EQUAL(peer->round, 0);
        CU_ASSERT_EQUAL(other.path_send_ctl->ctl_delivered, 0);
    }
    /* Draft-07 §4.1.2.3. Equal send times in a batch require packet ID
     * tie-breaking. Replay both ACK orders and a duplicate. */
    for (int reverse = 0; reverse < 2; reverse++) {
        xqc_send_ctl_t *c = other.path_send_ctl;
        xqc_packet_out_t burst[2] = {0};
        c->ctl_prior_delivered = c->ctl_delivered;
        xqc_init_sample_before_ack(&c->sampler);
        for (int j = 0; j < 2; j++) {
            burst[j].po_pkt.pkt_num = 20 + j;
            burst[j].po_sent_time = sent;
            burst[j].po_used_size = 500 + j;
            xqc_sample_on_sent(&burst[j], c, sent);
            c->ctl_bytes_in_flight += burst[j].po_used_size;
        }
        for (int j = 0; j < 3; j++) {
            xqc_update_sample(&c->sampler, &burst[(j % 2) ^ reverse], c,
                              sent + 10000);
        }
        c->ctl_bytes_in_flight = 0;
        CU_ASSERT_EQUAL(xqc_generate_sample(&c->sampler, c, sent + 10000),
                        XQC_RATE_SAMPLE_VALID);
        CU_ASSERT_EQUAL(c->sampler.tx_in_flight, 1001);
        CU_ASSERT_EQUAL(c->sampler.acked, 1001);
        CU_ASSERT_EQUAL(c->sampler.delivery_rate, 100100);
        sent += 20000;
    }
    xqc_send_ctl_destroy(other.path_send_ctl);
    xqc_engine_destroy(engine);
}

void xqc_test_bbr3_trace(void);
void
xqc_test_bbr3_trace(void)
{
    xqc_bbr3_t b;
    xqc_sample_t s = {.acked = 12000,
                      .delivered = 12000,
                      .interval = 10000,
                      .rtt = 10000,
                      .bytes_inflight = 36000,
                      .tx_in_flight = 36000};
    xqc_send_ctl_t ctl = {.ctl_cong = &b};
    xqc_packet_out_t p = {.po_used_size = 987, .po_tx_in_flight = 24000};
    xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&b, &s, (xqc_cc_params_t){0});
    for (int i = 0; i < 7; i++) {
        if (i == 5) {
            ctl.ctl_delivered = s.total_acked;
            xqc_bbr3_loss(&ctl, &p, s.now);
        }
        if (i == 6) {
            xqc_bbr3_acked(&ctl, &p);
        }
        s.is_app_limited = i == 1;
        tick(&b, &s);
        printf("\nB3TRACE %u %u %u %u %u %u %u %u %u %u %u %u %u\n", b.mode,
               (unsigned)b.round, s.is_app_limited, b.max_bw, b.bw_short,
               (unsigned)b.min_rtt, b.extra, b.longterm, b.inflight_short,
               b.gain, b.cwnd_gain, b.pacing, b.cwnd);
    }
}

void xqc_test_bbr3_events(void);
void
xqc_test_bbr3_events(void)
{
    xqc_bbr3_t b;
    xqc_sample_t s = {.acked = 1200,
                      .delivered = 1200,
                      .interval = 10000,
                      .rtt = 10000,
                      .is_app_limited = 1};
    xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&b, &s, (xqc_cc_params_t){0});
    tick(&b, &s);
    s.now += 10000001;
    xqc_bbr3_cb.xqc_cong_ctl_restart_from_idle(&b, s.total_acked);
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.mode, B3_STARTUP);
    s.now += 10000001;
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.mode, B3_RTT);
    s.now += 200000;
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.mode, B3_STARTUP);
    s.is_app_limited = 0;
    s.delivered = 12000;
    for (int i = 0; i < 4; i++) {
        tick(&b, &s);
    }
    CU_ASSERT_EQUAL(b.mode, B3_CRUISE);
    s.now += 3000000;
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.mode, B3_REFILL);
    s.is_app_limited = 1;
    s.delivered = 1200;
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.max_bw, 1200000);
    CU_ASSERT_EQUAL(b.mode, B3_UP);
    /* Draft-07 §2.16.1. Cross-path ACKs do not renew a local sample. */
    xqc_bbr3_t cross = b;
    xqc_sample_t remote = s;
    remote.now += 10000001;
    remote.rtt = 0;
    tick(&cross, &remote);
    CU_ASSERT_EQUAL(cross.mode, B3_RTT);
    remote.now += 200000;
    tick(&cross, &remote);
    CU_ASSERT_EQUAL(cross.mode, B3_CRUISE);
    CU_ASSERT_EQUAL(cross.stamp, b.stamp);
    tick(&cross, &remote);
    CU_ASSERT_NOT_EQUAL(cross.mode, B3_RTT);
    remote.rtt = 20000;
    tick(&cross, &remote);
    CU_ASSERT_EQUAL(cross.stamp, remote.now);
    CU_ASSERT_EQUAL(cross.min_rtt, remote.rtt);

    /* A delayed loss after one ProbeRTT round no longer belongs to UP. */
    xqc_bbr3_t interrupted = b;
    xqc_sample_t delayed = s;
    delayed.now += 10000001;
    tick(&interrupted, &delayed);
    CU_ASSERT_EQUAL(interrupted.mode, B3_RTT);
    tick(&interrupted, &delayed);
    CU_ASSERT_FALSE(interrupted.check_loss);

    xqc_send_ctl_t ctl = {.ctl_cong = &b, .ctl_delivered = s.total_acked};
    xqc_packet_out_t p = {.po_used_size = 1000, .po_tx_in_flight = 10800};
    xqc_bbr3_loss(&ctl, &p, s.now);
    CU_ASSERT_EQUAL(b.longterm, 10000);
    CU_ASSERT_EQUAL(b.mode, B3_DOWN);
    xqc_bbr3_acked(&ctl, &p);
    CU_ASSERT_EQUAL(b.mode, B3_REFILL);
    CU_ASSERT_EQUAL(b.longterm, UINT32_MAX);
    tick(&b, &s);
    p.po_is_app_limited = 1;
    p.po_bbr3_lost_bytes = b.lost;
    xqc_bbr3_loss(&ctl, &p, s.now);
    CU_ASSERT_EQUAL(b.mode, B3_DOWN);
    CU_ASSERT_EQUAL(b.longterm, UINT32_MAX);

    /* A.14 Sub-packet BDP. Pacing must stay positive. */
    xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&b, &s, (xqc_cc_params_t){0});
    s.is_app_limited = 0;
    s.acked = s.delivered = 100;
    s.interval = 10000;
    s.rtt = 1000;
    for (int i = 0; i < 4; i++) {
        tick(&b, &s);
    }
    CU_ASSERT_TRUE(b.full);
    CU_ASSERT_EQUAL(b.cwnd, 4800);
    CU_ASSERT_EQUAL(b.pacing, b.gain * 99);

    /* A.9 Hold the flight above headroom until the wall-clock timeout. */
    xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&b, &s, (xqc_cc_params_t){0});
    s.rtt = 10000;
    s.acked = s.delivered = 12000;
    s.bytes_inflight = 36000;
    for (int i = 0; i < 8; i++) {
        tick(&b, &s);
    }
    CU_ASSERT_EQUAL(b.mode, B3_DOWN);
    s.now += 3000000;
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.mode, B3_REFILL);
    s.bytes_inflight = 0;
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.mode, B3_UP);
    s.acked = s.delivered = 1200;
    for (int i = 0; i < 3; i++) {
        tick(&b, &s);
    }
    CU_ASSERT_EQUAL(b.mode, B3_DOWN);
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.max_bw, 1200000);
    s.now += 3000000;
    tick(&b, &s);
    tick(&b, &s);
    for (int i = 0; i < 5; i++) {
        tick(&b, &s);
    }
    CU_ASSERT_EQUAL(b.max_bw, 120000);
    s.delivered = 12000;
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.max_bw, 1200000);

    /* Stateful packet trains. Replay a failure with the same seed and prefix.
     */
    uint32_t seed = 0xb307;
    xqc_bbr3_cb.xqc_cong_ctl_init_bbr(&b, &s, (xqc_cc_params_t){0});
    unsigned steps = getenv("BBR3_LONG") ? 1000000 : 4096;
    for (unsigned i = 0; i < steps; i++) {
        seed = 1664525U * seed + 1013904223U;
        uint32_t size = 64 + seed % 1137;
        s.acked = s.delivered = size;
        s.interval = s.rtt = 1000 + seed % 500000;
        s.is_app_limited = (seed >> 16) & 1;
        s.tx_in_flight = size;
        b.prior_lost = b.lost;
        if (seed % 17 == 0) {
            xqc_packet_out_t loss = {.po_used_size = size,
                                     .po_tx_in_flight = size,
                                     .po_bbr3_lost_bytes = b.lost,
                                     .po_sent_time = s.now};
            ctl.ctl_delivered = s.total_acked;
            xqc_bbr3_loss(&ctl, &loss, s.now + 1);
            uint64_t total = b.lost;
            xqc_bbr3_loss(&ctl, &loss, s.now + 1);
            CU_ASSERT_EQUAL_FATAL(total, b.lost);
            if (seed & 1) {
                xqc_bbr3_acked(&ctl, &loss);
            }
        }
        s.now += s.interval;
        tick(&b, &s);
        if (b.cwnd < 4800 || !b.pacing || b.mode > B3_RTT || b.round != i + 1) {
            fprintf(stderr, "seed=0xb307 event=%u\n", i);
            CU_FAIL_FATAL("BBR3 progress or bounds");
        }
    }
    s.interval = 1;
    s.delivered = s.acked = UINT32_MAX;
    tick(&b, &s);
    CU_ASSERT_EQUAL(b.max_bw, UINT32_MAX);
}
#endif
