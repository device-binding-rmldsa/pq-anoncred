#!/bin/sh
# Correctness checks of the trees built by build.sh: the tests in tests/ and the golden
# transcript, which must be byte-identical for every tree.
#   usage: check.sh TREE...      (output in $W/logs/check/; summary on stdout)
W=${W:-$HOME/work/v4}
export TMPDIR=$W/tmp
. "${VENV:-$HOME/work/venv}/bin/activate" || exit 1
L=$W/logs/check
mkdir -p "$L"
# detrand.so; in Termux, memfd_create needs the Android API 30 headers
case "$PREFIX" in *com.termux*) DRFLAGS=--target=aarch64-unknown-linux-android30 ;; esac
[ -f "$W/detrand.so" ] || cc $DRFLAGS -O2 -shared -fPIC -o "$W/detrand.so" "$(dirname "$0")/detrand.c" -ldl || exit 1
fail=0
ok()  { echo "OK   $*"; }
bad() { echo "FAIL $*"; fail=1; }
for t in "$@"; do
  cd "$W/$t/device-binding" || exit 1
  run() { PYTHONPATH=src:$W/$t/lazer/python LD_LIBRARY_PATH=$W/$t/lazer "$@"; }
  for a in 8 32; do
    if ANON_CRED_NUM_ATTR=$a run python3 tests/test_device_binding.py > "$L/${t}_test_device_binding_attr$a.log" 2>&1
    then ok "$t test_device_binding attrs=$a"; else bad "$t test_device_binding attrs=$a"; fi
  done
  for f in test_offline_params test_com_P_identity; do
    if run python3 tests/$f.py > "$L/${t}_$f.log" 2>&1; then ok "$t $f"; else bad "$t $f"; fi
  done
  if LD_PRELOAD=$W/detrand.so DETRAND_SEED=7 run python3 "$W/$t/device-binding/scripts/arm/golden.py" \
       > "$L/golden_$t.json" 2> "$L/golden_$t.log"
  then ok "$t golden"; else bad "$t golden"; fi
done
first=$1
for t in "$@"; do
  if cmp -s "$L/golden_$first.json" "$L/golden_$t.json"; then ok "golden $t IDENTICAL to $first"
  else bad "golden $t differs from $first"; fi
done
exit $fail
