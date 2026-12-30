/* Copyright (c) 2026, mp0rta */
#ifndef XQC_BBR3_H
#define XQC_BBR3_H

#include "src/transport/xqc_send_ctl.h"

typedef enum {
    B3_STARTUP,
    B3_DRAIN,
    B3_DOWN,
    B3_CRUISE,
    B3_REFILL,
    B3_UP,
    B3_RTT
} xqc_bbr3_mode_t;

/* Bytes, bytes/sec, microseconds. Gains in hundredths. */
typedef struct {
    xqc_bbr3_mode_t mode, undo;
    uint32_t mss, initial, cwnd, pacing, gain, cwnd_gain, quantum;
    uint32_t bw, max_bw, cycle_bw, prev_bw, bw_short, inflight_short;
    uint32_t longterm, latest_bw, latest_inflight, full_bw, plateau;
    uint32_t extra, history[10], rtt_cap, saved_cwnd;
    uint32_t saved_bw, saved_short, saved_long, loss_events;
    uint32_t slope, step, wait, probe_rounds;
    uint64_t round, next_round, drain_round, loss_round, cycle_start;
    uint64_t min_rtt, stamp, done, epoch_start, epoch_bytes, up_acked;
    xqc_packet_number_t last_acked_packet_id;
    uint64_t last_send, recovery, lost, prior_lost, outstanding, loss_epoch;
    uint64_t rtt_window[7], sampled_at, up_start;
    uint32_t options, pto_seed, rapid_bw;
    uint8_t rapid_stale;
    uint64_t flight_start, last_feedback, pto_stamp, range_end, loss_snapshot;
    uint64_t hystart_lost, hystart_sent, hystart_ref;
    uint8_t range_space, hystart, resuming, gap;
    uint8_t delay_exit, delay_up, cursor, excess;
    uint8_t full, round_start, idle, stopping, check_loss, risky;
    uint8_t undo_blocked, awaiting_rtt;
    uint8_t precaution, rtt_round, loss_pending, collapsed, limited;
} xqc_bbr3_t;

static inline int
xqc_bbr3_active(xqc_send_ctl_t *ctl)
{
    return ctl->ctl_cong_callback &&
           ctl->ctl_cong_callback->xqc_cong_ctl_init_bbr ==
               xqc_bbr3_cb.xqc_cong_ctl_init_bbr;
}

void xqc_bbr3_pto(xqc_send_ctl_t *ctl, uint64_t now);
int xqc_bbr3_hold(xqc_send_ctl_t *ctl, uint64_t now, uint64_t max_ack_us);
void xqc_bbr3_loss(xqc_send_ctl_t *ctl, xqc_packet_out_t *po, uint64_t now);
void xqc_bbr3_acked(xqc_send_ctl_t *ctl, xqc_packet_out_t *po);

#endif
