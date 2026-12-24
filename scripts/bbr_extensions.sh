#!/usr/bin/env bash
# Fresh user and network namespaces for each profile. Run as an ordinary user.
set -euo pipefail
build=${1:?build directory}
out=${2:?fresh output root}
mkdir "$out"
run_profile() {
    local name=$1 size=$2 mp=$3 variants=$4
    shift 4
    CC_COVERAGE=1 GCOV_PREFIX="$PWD/$out/$name-cov" REPEATS="${REPEATS:-6}" \
        SIZE="$size" MP="$mp" CC_LIST="$variants" unshare -Urn \
        bash scripts/bbr_netns.sh "$build" "$out/$name" "$@"
    python3 -B scripts/bbr_extensions_report.py "$out/$name"
}
long='bbr3-delay bbr3-hystart bbr3-all'
ranges='bbr3-delay bbr3-ranges bbr3-all'
run_profile sat 5000000 0 "$long" 20 300 10 80
run_profile far 3000000 0 "$long" 10 600 10 80
run_profile mixed 18000000 1 "$long" 15 30 40 300
run_profile burst 8000000 0 "$ranges" 50 10 10 80
run_profile multi 24000000 1 "$ranges" 100 10 30 60
ACK_GAP=0.08 run_profile brief 6500000 0 'bbr3-delay bbr3-feedback bbr3-all' 20 100 10 80
ACK_GAP=0.45 REPEATS=8 run_profile gap 8000000 0 \
    'bbr3-delay bbr3-feedback bbr3-resume bbr3-all' 20 100 10 80
