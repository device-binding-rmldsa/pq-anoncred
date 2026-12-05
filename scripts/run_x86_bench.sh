#!/usr/bin/env bash
# Runs src/protocol_bench.py for 8 and 32 attributes on x86-64 and writes one log per
# size to $OUT (default results/; our reference logs are in docs/x86-results/)
#
#   scripts/run_x86_bench.sh [iterations] [core]
#
# iterations defaults to 100; the benchmark is pinned to core (default 2) with taskset.
set -euo pipefail

cd "$(dirname "$0")/.."
N=${1:-100}
CORE=${2:-2}
LAZER_DIR=${LAZER_DIR:-../lazer}
PYTHON=${PYTHON:-$( [ -x .venv/bin/python ] && echo .venv/bin/python || echo python3 )}
OUT=${OUT:-results}
mkdir -p "$OUT"

state() {
    echo "# $(date '+%Y-%m-%d %H:%M:%S') load: $(cut -d' ' -f1-3 /proc/loadavg)" \
         " MHz: $(awk '/^cpu MHz/ {printf "%.0f ", $4}' /proc/cpuinfo)" \
         " AC: $(cat /sys/class/power_supply/AC*/online 2>/dev/null | head -1)"
}

for attrs in 8 32; do
    f="$OUT/bench_t1_attr${attrs}.txt"
    echo "attrs=$attrs -> $f"
    {
        state
        echo "# config=t1 core=$CORE n=$N attrs=$attrs" \
             "governor=$(cat /sys/devices/system/cpu/cpu$CORE/cpufreq/scaling_governor 2>/dev/null)" \
             "no_turbo=$(cat /sys/devices/system/cpu/intel_pstate/no_turbo 2>/dev/null)"
        echo "# $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')"
        git log -1 --format='%h %s'
        git -C "$LAZER_DIR" log -1 --format='%h %s'
        PYTHONPATH=src taskset -c "$CORE" "$PYTHON" src/protocol_bench.py -n "$N" --attrs "$attrs" 2>&1
        state
    } > "$f"
done
