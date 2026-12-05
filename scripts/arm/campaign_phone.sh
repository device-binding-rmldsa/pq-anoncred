#!/bin/sh
# Timings on an Android phone (Termux), driven from a host connected via adb: Termux cannot
# read the phone's temperature sensors, so the host does.
#  1. protocol_bench.py for 8 and 32 attributes (ATTRS), unopt and opt, pinned to one fast core
#     (PIN, default cpu7), n=100; the whole set twice (runs A and B);
#  2. with deterministic OS randomness (detrand.so, seed 11), 32 attributes, n=15, each tree
#     twice.
# Before each run it waits until the phone does not throttle: overall thermal status 0, the
# SKIN sensor's status 0, and the SoC (AP sensor) below COOL_AP C (default 38); with COOL_SKIN
# set, also the SKIN sensor below COOL_SKIN C. A sampler logs every 2 s:
# Unix time, AP and SKIN temperature (C), thermal status, clock of the PIN core (kHz).
#   usage: campaign_phone.sh PH OUTDIR
#   PH: a command that runs its argument as a shell command in Termux, e.g. a wrapper around
#       `adb forward tcp:8022 tcp:8022; ssh -p 8022 localhost`
# If Termux dies (Android's low-memory killer), it restarts Termux and its sshd via adb (needs
# the screen unlocked) and repeats that run, up to 3 attempts.
# Expects build.sh trees unopt and opt, and run_one.sh and detrand.so, in ~/work/v4 on the phone.
PH=${1:?usage: campaign_phone.sh PH OUTDIR}
L=${2:?usage: campaign_phone.sh PH OUTDIR}
PIN=${PIN:-7}
mkdir "$L" || exit 1
st() { echo "$(date '+%F %T') $*" >> "$L/status.log"; }
thermal() {  # prints: AP SKIN status
  adb shell dumpsys thermalservice | tr -d '\r' | awk '
    /^Thermal Status:/ { s = $3 }
    /Current temperatures from HAL/ { cur = 1 } /Current cooling devices/ { cur = 0 }
    cur && /mName=AP,/   { sub(/.*mValue=/, ""); sub(/,.*/, ""); ap = $0 }
    cur && /mName=SKIN,/ { k = $0; sub(/.*mValue=/, "", k); sub(/,.*/, "", k); skin = k
                           ks = $0; sub(/.*mStatus=/, "", ks); sub(/}.*/, "", ks); skst = ks }
    END { print ap, skin, s, skst }'
}
cool() {
  while :; do
    set -- $(thermal)
    [ -n "$1" ] && [ "$3" = 0 ] && [ "$4" = 0 ] && [ "${1%.*}" -lt "${COOL_AP:-38}" ] \
      && { [ -z "$COOL_SKIN" ] || [ "${2%.*}" -lt "$COOL_SKIN" ]; } && break
    sleep 15
  done
}
sampler() {
  while :; do
    echo "$(date +%s) $(thermal | cut -d' ' -f1-3) $(adb shell cat /sys/devices/system/cpu/cpu$PIN/cpufreq/scaling_cur_freq | tr -d '\r')"
    sleep 2
  done > "$1"
}
termux_up() {  # bring Termux to the foreground; (re)start its sshd if it is not reachable
  adb shell am start -n com.termux/.app.TermuxActivity >/dev/null 2>&1
  sleep 3
  $PH true 2>/dev/null && return 0
  adb shell input text sshd; adb shell input keyevent 66
  sleep 5
  $PH 'termux-wake-lock' 2>/dev/null
}
try() {  # try NAME TREE N ATTRS SEED: one attempt; returns 1 if Termux or the run died
  termux_up
  cool
  sampler "$L/sampler_$1.txt" & S=$!
  $PH "sh ~/work/v4/run_one.sh ~/work/v4/campaign/$1.txt $2 $3 $4 $PIN $5 </dev/null >/dev/null 2>&1 &"
  # poll for the .done marker; give up if Termux (or the run) is gone, e.g. killed by Android
  miss=0
  while :; do
    sleep 15
    res=$($PH "if [ -f ~/work/v4/campaign/$1.txt.done ]; then echo DONE; elif pgrep -f run_one.sh >/dev/null; then echo RUN; else echo GONE; fi" 2>/dev/null)
    case "$res" in
      DONE) kill $S; return 0 ;;
      RUN)  miss=0 ;;
      GONE) kill $S; st "retry $1: the run is gone (no .done marker)"; return 1 ;;
      *)    miss=$((miss + 1))
            [ $miss -ge 8 ] && { kill $S; st "retry $1: Termux unreachable for 2 min"; return 1; } ;;
    esac
  done
}
run() {  # run NAME TREE N ATTRS SEED: up to 3 attempts
  for k in 1 2 3; do
    try "$@" && break
    [ $k = 3 ] && { st "FAIL $1: 3 attempts"; exit 1; }
    termux_up
  done
  $PH "cat ~/work/v4/campaign/$1.txt" > "$L/$1.txt"
  st "$1: $(grep 'User precompute' "$L/$1.txt" | tr -s ' ') | $(grep 'online proof prove' "$L/$1.txt" | tr -s ' ')"
}
$PH 'mkdir -p ~/work/v4/campaign && termux-wake-lock' || exit 1
st "start; cool gate: AP < ${COOL_AP:-38} C${COOL_SKIN:+, SKIN < $COOL_SKIN C}; battery: $(adb shell dumpsys battery | grep -E 'level|AC powered|USB powered' | tr -s ' \r\n' ' ')"
for r in A B; do
  for a in ${ATTRS:-8 32}; do
    for t in unopt opt; do run "bench_${r}_${t}_attr$a" $t 100 $a -; done
  done
done
for rep in 1 2; do
  for t in unopt opt; do run "det_${t}_$rep" $t 15 32 11; done
done
$PH 'termux-wake-unlock'
st done
echo DONE > "$L/done"
