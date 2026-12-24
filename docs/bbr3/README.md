# Experimental BBRv3

Enable `-DXQC_ENABLE_BBR3=ON` at build time. The default congestion
controller stays unchanged. Applications can select `xqc_bbr3_cb` in
`xqc_conn_settings_t.cong_ctrl_callback` and leave
`cc_params.cc_optimization_flags` at zero for the base algorithm.

Each path maintains its own bandwidth, RTT and inflight estimates.
The implementation targets [draft-ietf-ccwg-bbr-07, sections 5.2–5.6](https://datatracker.ietf.org/doc/html/draft-ietf-ccwg-bbr-07#section-5.2)
with [QUIC loss detection and recovery](https://www.rfc-editor.org/rfc/rfc9002.html#section-6).
Cross-path ACKs can update delivery estimates without updating the local RTT.

## Test endpoints

Use the same preset on both senders for a symmetric experiment.
For example, pass `-C -c bbr3` to both `test_client` and `test_server`.
`-C` enables pacing separately.

| -c argument | Mask | Enabled features |
|---|---:|---|
|bbr3|0|Standard BBR3|
|bbr3-startup|2000|Delay exit in STARTUP|
|bbr3-up|4000|Delay exit in ProbeBW UP|
|bbr3-delay|0100|Both delay exits|
|bbr3-rapid|8000|Rapid ProbeBW|
|bbr3-delay-rapid|8100|Both delay exits and Rapid ProbeBW|
|bbr3-hystart|0300|Both delay exits and long-RTT HyStart|
|bbr3-feedback|0500|Both delay exits and ACK gap handling|
|bbr3-resume|0900|Both delay exits and bandwidth reuse after PTO|
|bbr3-ranges|1100|Both delay exits and loss range accounting|
|bbr3-all|1f00|Both delay exits, HyStart, feedback, resume and ranges|

## Known limitations

- Draft conformance and full sanitizer validation remain incomplete.
- The controller has no ECN feedback or coupled fairness across paths.
  Rate estimates are limited to 32-bit bytes per second.
- WLB path recovery can exceed the expected deadline in case 1311.
- Under jitter and loss, `bbr3-delay-rapid` can time out on a single path.
