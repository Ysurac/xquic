#!/usr/bin/env bash
# Run under unshare -Urn. Both network namespaces die with their processes.
set -euo pipefail
[[ $(ip -o link | wc -l) == 1 && $EUID == 0 ]] || exit 2
if [[ $# == 4 && $3 == --profile ]]; then
    while IFS='|' read -r name a b; do
        if [[ $name == "$4" ]]; then
            specs=("$a" "$b")
            break
        fi
    done < "$(dirname "$0")/bbr_matrix.txt"
    [[ -n ${specs[0]:-} ]] || exit 2
elif [[ $# != 6 ]]; then
    exit 2
fi
build=$1 out=$2
mkdir -p "$(dirname "$out")"
exec > >(tee "$out.setup") 2>&1
unshare -n sleep infinity &
peer=$!
trap 'kill "$peer" 2>/dev/null || true' EXIT
server() { nsenter -t "$peer" -n "$@"; }
for i in {1..100}; do
    [[ $(readlink /proc/self/ns/net) != "$(readlink /proc/$peer/ns/net)" ]] && break
    sleep .01
done
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/$peer/ns/net)" ]]
ip link set lo up
server ip link set lo up
server ip addr add 10.99.0.1/32 dev lo
setup_link() {
    local dev=$1 idx=$2
    shift 2
    local -a params
    if [[ -n ${specs[0]:-} ]]; then
        read -r -a params <<< "${specs[idx-1]}"
    else
        local mbps=$1 rtt=$2
        shift 2
        # Delay holds half a BDP. Allow another BDP of 1250-byte packets.
        local limit=$(((3 * mbps * rtt + 19) / 20))
        params=(delay "$((rtt*500))us" rate "${mbps}mbit" limit "$limit")
    fi
    "$@" ip link set "$dev" mtu 1500 up
    "$@" ethtool -K "$dev" tso off gso off gro off
    "$@" ethtool -k "$dev"
    "$@" tc qdisc add dev "$dev" root netem "${params[@]}"
    "$@" tc -s qdisc show dev "$dev"
}
for i in 1 2; do
    ip link add "c$i" type veth peer name "s$i"
    ip link set "s$i" netns "$peer"
    ip addr add "10.$i.0.1/24" dev "c$i"
    server ip addr add "10.$i.0.2/24" dev "s$i"
    link_args=()
    if [[ -z ${specs[0]:-} ]]; then
        link_args=("$3" "$4")
        shift 2
    fi
    setup_link "c$i" "$i" "${link_args[@]}"
    setup_link "s$i" "$i" "${link_args[@]}" server
    ip route add 10.99.0.1/32 via "10.$i.0.2" dev "c$i" metric "$i"
    sysctl -qw "net.ipv4.conf.c$i.rp_filter=2"
    ping -I "c$i" -c 3 -i 0.1 -W 2 10.99.0.1
done
ip route
server ip route
if [[ ${PICOQUIC:-0} == 1 ]]; then
    XQC_PEER_PID=$peer MP=${MP:-1} python3 -B scripts/bbr_pico.py "$build" "$out"
    exit
fi
read -r -a variants <<< "${CC_LIST:-bbr2+ bbr3 bbr3-delay}"
XQC_PEER_PID=$peer MP=${MP:-1} python3 scripts/bbr_compare.py "$build" "$out" "${variants[@]}"
