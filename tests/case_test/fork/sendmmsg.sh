#!/bin/bash
#
# fork.sendmmsg endpoint case-test group: fork cases that need the sendmmsg
# build (XQC_SUPPORT_SENDMMSG_BUILD), so the selector skips them without it.
# Each case starts its own server, so any of them can run alone.


ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
source "${ROOT_DIR}/tests/case_test/lib/common.sh"

case_test_group "fork.sendmmsg"

case_fork_sendmmsg_datagram_backlog_refill_sent_batched()
{
# DATAGRAM backlog refills with sendmmsg on (case ID 1204): case 1203's
# refusals, and the sends after each dgram_write_notify go through
# write_mmsg like the rest, so the client makes no single-packet write
case_test_start_server ${SERVER_BIN} -l d -Q 65535 -e -U 1 -x 1204 > svr_stdlog
rm -rf tp_localhost test_session xqc_token
clear_log
echo -e "datagram backlog refill sent batched ...\c"
${CLIENT_BIN} -l d -T 1 -s 1048576 -U 1 -Q 65535 -x 1204 > stdlog
refused=`grep -c "retry_datagram_send_later" stdlog`
writes=`grep -o "single_writes:[0-9]*|mmsg_writes:[0-9]*" stdlog`
mmsg=`echo "$writes" | sed -n 's/.*mmsg_writes:\([0-9]*\)/\1/p'`
dgram_res=`grep -o "recv_dgram_bytes:[0-9]*|sent_dgram_bytes:[0-9]*|lost_dgram_bytes:[0-9]*" stdlog`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ "$refused" -gt 0 ] \
    && [ "${writes%%|*}" == "single_writes:0" ] && [ "${mmsg:-0}" -gt 0 ] \
    && [ "$dgram_res" == "recv_dgram_bytes:1048576|sent_dgram_bytes:1048576|lost_dgram_bytes:0" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "datagram_backlog_refill_sent_batched" "pass"
else
    echo ">>>>>>>> pass:0 (refused:${refused} ${writes} ${dgram_res} errlog:${errlog:+y})"
    case_print_result "datagram_backlog_refill_sent_batched" "fail"
fi
}

case_fork_sendmmsg_datagram_backlog_refill_mmsg_disabled()
{
# DATAGRAM backlog refills with sendmmsg disabled for the connection
# (case ID 1205): the engine has write_mmsg, but disable_send_mmsg keeps
# every send, the refills' too, on write_socket, and all of 1 MB is echoed
case_test_start_server ${SERVER_BIN} -l d -Q 65535 -e -U 1 -x 1205 > svr_stdlog
rm -rf tp_localhost test_session xqc_token
clear_log
echo -e "datagram backlog refill with mmsg disabled ...\c"
${CLIENT_BIN} -l d -T 1 -s 1048576 -U 1 -Q 65535 -x 1205 > stdlog
refused=`grep -c "retry_datagram_send_later" stdlog`
writes=`grep -o "single_writes:[0-9]*|mmsg_writes:[0-9]*" stdlog`
single=`echo "$writes" | sed -n 's/single_writes:\([0-9]*\)|.*/\1/p'`
dgram_res=`grep -o "recv_dgram_bytes:[0-9]*|sent_dgram_bytes:[0-9]*|lost_dgram_bytes:[0-9]*" stdlog`
errlog=`grep_err_log`
if [ -z "$errlog" ] && [ "$refused" -gt 0 ] \
    && [ "${writes##*|}" == "mmsg_writes:0" ] && [ "${single:-0}" -gt 0 ] \
    && [ "$dgram_res" == "recv_dgram_bytes:1048576|sent_dgram_bytes:1048576|lost_dgram_bytes:0" ]; then
    echo ">>>>>>>> pass:1"
    case_print_result "datagram_backlog_refill_mmsg_disabled" "pass"
else
    echo ">>>>>>>> pass:0 (refused:${refused} ${writes} ${dgram_res} errlog:${errlog:+y})"
    case_print_result "datagram_backlog_refill_mmsg_disabled" "fail"
fi
}

case_test_case "datagram_backlog_refill_sent_batched" --id 1204 --mode self-reporting --run case_fork_sendmmsg_datagram_backlog_refill_sent_batched
case_test_case "datagram_backlog_refill_mmsg_disabled" --id 1205 --mode self-reporting --run case_fork_sendmmsg_datagram_backlog_refill_mmsg_disabled

if case_test_is_discovery; then
    case_test_run
    exit 0
fi

case_test_enter_work_dir
trap 'case_test_stop_server; case_test_cleanup_udp_port' EXIT

case_test_run
