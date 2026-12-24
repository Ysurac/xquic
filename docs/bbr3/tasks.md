- [x] baseline and draft mapping
- [ ] deterministic tests and controller
- [ ] differential, stateful, sanitizer, multipath
- [ ] comparison, independent review and retest
- [x] Isolate optional RTT exits in dev/bbr3. Compare with flags clear on
  MinRTT with identical echo, per-path state, 128 us floor and trace evidence
  for both transitions. Keep all other picoquic changes out of the experiment.
- [x] Validate MinRTT over two independent shaped veth pairs. Keep strict
  dual-direction checks and report completed transfers separately, including
  zero STREAM share. Six orders for three CCs. No product changes.
- [x] Isolate long-RTT HyStart, feedback
  suppression, PTO seeding and loss-range counting with independent flags.
  Test boundaries and resets then compare each and their combination with
  delay-only on MinRTT. Preserve baseline and probe progress.
- [x] Run the 16 reference environments on MinRTT in xquic with
  five controllers and five balanced blocks. Retain failures and separate
  echo completion from use of both paths. No tunnel or CC changes.
- [x] Isolate STARTUP vs UP delay exits without changing legacy flags.
  Compare BBR2+, standard and three delay variants on single and dual
  jitter links with per-path rate, bounds and ProbeBW traces.
- [x] Add opt-in Rapid ProbeBW, verify timer and reversion, and compare
  with the previous arms and pinned picoquic under identical jitter shaping.
- [x] Use only the existing -c presets on both test endpoints and check
  all eleven masks while preserving the independent library flags.
