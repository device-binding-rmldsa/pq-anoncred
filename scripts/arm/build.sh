#!/bin/sh
# Build lazer and device-binding for aarch64 (Raspberry Pi OS, or Termux on Android)
# into $W/TREE, from git bundles in $W/bundles: lazer.bundle, with the fork's branch aarch64,
# and device-binding.bundle.
#   usage: build.sh TREE LAZER_REV DB_REV
# W defaults to ~/work/v4; the Python venv to ~/work/venv (cffi, pycryptodome, setuptools).
W=${W:-$HOME/work/v4}
export TMPDIR=$W/tmp PIP_CACHE_DIR=$W/tmp/pip-cache XDG_CACHE_HOME=$W/tmp/cache
. "${VENV:-$HOME/work/venv}/bin/activate" || exit 1
MARCH="-march=native -mtune=native"
API=
case "$PREFIX" in *com.termux*)
  # Termux: Android API 28 headers (aligned_alloc, getentropy; its clang defaults to 24),
  # and CMake 4 needs a policy override for HEXL's bundled cpu_features
  API=--target=aarch64-unknown-linux-android28
  export CPPFLAGS="$API" CMAKE_POLICY_VERSION_MINIMUM=3.5
  MARCH="-march=native $API" ;;
esac
# without github.com access (the Pi), HEXL's CMake clones cpu_features from a local mirror
if [ -d "$W/mirror/cpu_features.git" ]; then
  export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.$W/mirror/cpu_features.git.insteadOf \
    GIT_CONFIG_VALUE_0=https://github.com/google/cpu_features.git
fi
T=$W/$1
mkdir "$T" || exit 1
cd "$T"
git clone -q -b aarch64 "$W/bundles/lazer.bundle" lazer && cd lazer && git checkout -q "$2" || exit 1
if [ -n "$API" ] && ! grep -q lazer_explicit_bzero src/lazer-in2.h; then
  # the port-only commit predates lazer's explicit_bzero for bionic
  printf '#include <string.h>\nstatic inline void explicit_bzero(void *p, size_t n)\n{ memset(p, 0, n); __asm__ __volatile__("" : : "r"(p) : "memory"); }\n' > "$T/bzero.h"
  export CPPFLAGS="$CPPFLAGS -include $T/bzero.h"
fi
echo "lazer $(git rev-parse --short HEAD)"
make -j4 MARCH="$MARCH" lib-shared || exit 1
(cd python && python3 lazer_cffi_build.py ..) || exit 1
cd "$T"
git clone -q "$W/bundles/device-binding.bundle" device-binding && cd device-binding \
  && git checkout -q "$3" || exit 1
touch src/anon_cred_params_*.h src/anon_cred_offline_params.h   # committed: never run sage
make LAZER_DIR="$T/lazer" || exit 1
echo "device-binding $(git rev-parse --short HEAD)"
