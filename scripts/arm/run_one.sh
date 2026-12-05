#!/bin/sh
# One protocol_bench.py run on the phone (Termux), started by campaign_phone.sh on the host.
#   usage: run_one.sh OUT TREE N ATTRS PIN(-|cpulist) SEED(-|n)
# Writes OUT, then OUT.done.
W=${W:-$HOME/work/v4}
export TMPDIR=$W/tmp
. "${VENV:-$HOME/work/venv}/bin/activate"
OUT=$1; TREE=$2; N=$3; A=$4; PIN=$5; SEED=$6
rm -f "$OUT.done"
( echo "# $(date '+%F %T') tree=$TREE n=$N attrs=$A pin=$PIN detrand_seed=$SEED"
  cd "$W/$TREE/device-binding"
  git log --oneline -1; git -C "$W/$TREE/lazer" log --oneline -1
  TS=; [ "$PIN" != - ] && TS="taskset -c $PIN"
  PRE=; [ "$SEED" != - ] && PRE=$W/detrand.so
  LD_PRELOAD=$PRE DETRAND_SEED=$SEED PYTHONPATH=src:$W/$TREE/lazer/python \
    LD_LIBRARY_PATH=$W/$TREE/lazer $TS python3 src/protocol_bench.py -n "$N" --warmup 1 --attrs "$A"
  echo "# exit $?  $(date '+%F %T')"
) > "$OUT" 2>&1
touch "$OUT.done"
