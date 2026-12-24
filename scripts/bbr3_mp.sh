#!/bin/bash
# Run as namespace root, with only loopback. Reuse the fork's assertions.
set -eo pipefail
[[ $EUID == 0 && $(ip -o link | wc -l) == 1 ]] || exit 2
ip link set lo up
cc=${2:-bbr3}
strategy=${3:-wlb}
case "$strategy" in
    minrtt)
        cases=(datagrams_leave_silently_failed_path datagrams_resume_after_all_paths_failed_silently
               minrtt_skips_dead_path minrtt_keeps_only_path_through_outage)
        ;;
    wlb) cases=(wlb_takes_path_back_after_silent_outage wlb_sends_no_datagram_on_dead_path) ;;
    *) exit 2 ;;
esac
failed=0
XQC_BUILD_DIR=$(realpath "${1:?build directory}")
export XQC_BUILD_DIR
# The native cases split each command string into words.
export CASE_TEST_CLIENT_BIN="./client -c $cc"
export CASE_TEST_SERVER_BIN="./server -c $cc"
# shellcheck source=case_test/lib/common.sh
source case_test/lib/common.sh
# The normal runner uses sudo for SO_BINDTODEVICE. Already root here.
# shellcheck disable=SC2329
case_test_sudo() { "$@"; }
# shellcheck source=/dev/null
source <(sed -n '/^wlb_recv_runs()/,/^}/p; /^case_fork_core_MP_.*()/,/^}/p' case_test/fork/core.sh)
for name in "${cases[@]}"; do
    set +e
    (
        set -e
        CASE_TEST_WORK_DIR=$(mktemp -d "$XQC_BUILD_DIR/$strategy.XXXXXX")
        echo "$CASE_TEST_WORK_DIR"
        case_test_enter_work_dir
        ln -s "$XQC_BUILD_DIR/tests/test_client" client
        ln -s "$XQC_BUILD_DIR/tests/test_server" server
        set +e
        "case_fork_core_MP_$name" > result
        cat result
        set -e
        grep -Fq '[       OK ]' result
        if [[ $strategy == minrtt ]]; then
            for file in clog slog; do
                grep -Fq '|xqc_minrtt_scheduler_get_path|best path:' "$file"
                if grep -Fq '|xqc_wlb_scheduler_get_path|' "$file"; then exit 1; fi
            done
        fi
        if [[ $cc == bbr3 ]]; then
            grep -Fq '|bbr3|' clog
            grep -Fq '|bbr3|' slog
        fi
    )
    status=$?
    if [[ $status != 0 ]]; then failed=1; fi
    set -e
done
exit "$failed"
