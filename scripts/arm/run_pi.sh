#!/bin/sh
# Timings on a Raspberry Pi 4 for the trees built by build.sh (default: unopt and opt):
#  1. protocol_bench.py for 8 and 32 attributes (ATTRS), each tree pinned to core 3, n=100;
#     the whole set twice (runs A and B);
#  2. with deterministic OS randomness (detrand.so, seed 11; same work in every run),
#     32 attributes, n=15, each tree twice.
# Strictly sequential. Before each run it waits until the SoC is below 55 C; during each
# run a sampler logs, every second: Unix time, SoC temperature (m°C), core-3 clock (kHz).
#   usage: run_pi.sh OUTDIR [TREE...]
# Status: OUTDIR/status.log; done marker: OUTDIR/done
W=${W:-$HOME/work/v4}
L=${1:?usage: run_pi.sh OUTDIR [TREE...]}
shift
TREES=${*:-unopt opt}
export TMPDIR=$W/tmp
. "${VENV:-$HOME/work/venv}/bin/activate" || exit 1
mkdir "$L" || exit 1
# detrand.so; in Termux, memfd_create needs the Android API 30 headers
case "$PREFIX" in *com.termux*) DRFLAGS=--target=aarch64-unknown-linux-android30 ;; esac
[ -f "$W/detrand.so" ] || cc $DRFLAGS -O2 -shared -fPIC -o "$W/detrand.so" "$(dirname "$0")/detrand.c" -ldl || exit 1
st()   { echo "$(date '+%F %T') $*" >> "$L/status.log"; }
temp() { cat /sys/class/thermal/thermal_zone0/temp; }
cool() { while [ "$(temp)" -ge 55000 ]; do sleep 10; done; }
hdr()  { echo "# $(date '+%F %T') load: $(cut -d' ' -f1-3 /proc/loadavg)  temp: $(($(temp)/1000)) C"; }

bench() {  # bench NAME TREE N ATTRS [SEED]
  out=$L/$1.txt
  cool
  ( while :; do echo "$(date +%s) $(temp) $(cat /sys/devices/system/cpu/cpu3/cpufreq/scaling_cur_freq)"; sleep 1; done ) \
    > "$L/sampler_$1.txt" &
  S=$!
  ( hdr; echo "# tree=$2 n=$3 attrs=$4 pin=core3 detrand_seed=${5:--}"
    cd "$W/$2/device-binding"
    git log --oneline -1; git -C "$W/$2/lazer" log --oneline -1
    PRE=; [ -n "$5" ] && PRE=$W/detrand.so
    LD_PRELOAD=$PRE DETRAND_SEED=$5 PYTHONPATH=src:$W/$2/lazer/python LD_LIBRARY_PATH=$W/$2/lazer \
      taskset -c 3 python3 src/protocol_bench.py -n "$3" --warmup 1 --attrs "$4"
    echo "# exit $?"; hdr ) > "$out" 2>&1
  kill $S
  st "$1: $(grep 'User precompute' "$out" | tr -s ' ') | $(grep 'online proof prove' "$out" | tr -s ' ')"
}

st "start; trees: $TREES"
for run in A B; do
  for a in ${ATTRS:-8 32}; do
    for t in $TREES; do bench "bench_${run}_${t}_attr$a" "$t" 100 "$a"; done
  done
done
for rep in 1 2; do
  for t in $TREES; do bench "det_${t}_$rep" "$t" 15 32 11; done
done
st done
echo DONE > "$L/done"
