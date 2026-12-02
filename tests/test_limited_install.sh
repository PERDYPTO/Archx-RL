#!/bin/sh
# Hosted native experimental build, refusal, relocation and real ABI tests.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
arch=''
if [ "${RUNNER_OS:-}" = Windows ]; then arch='-A x64'; fi
# shellcheck disable=SC2086
if cmake -S . -B "$tmp/refused" $arch > "$tmp/refusal.log" 2>&1; then
  echo 'native build without explicit opt-in unexpectedly succeeded' >&2; exit 1
fi
grep -q ARCHX_LIMITED_NATIVE "$tmp/refusal.log"
# shellcheck disable=SC2086
cmake -S . -B "$tmp/build" $arch -DARCHX_LIMITED_NATIVE=ON -DCMAKE_BUILD_TYPE=Release
cmake --build "$tmp/build" --config Release --parallel 2
cmake --install "$tmp/build" --config Release --prefix "$tmp/initial"
mv "$tmp/initial" "$tmp/relocated"
# shellcheck disable=SC2086
cmake -S tests/limited_consumer -B "$tmp/consumer" $arch -DCMAKE_PREFIX_PATH="$tmp/relocated"
cmake --build "$tmp/consumer" --config Release --parallel 2
ctest --test-dir "$tmp/consumer" -C Release --output-on-failure
"$tmp/relocated/bin/archx-probe" check synthetic --capacity 1 --refill-per-sec 0 | python -c 'import json,sys; assert json.load(sys.stdin)["decision"] == "allow"'
# Exercise the same maintained CMake build through the portable wrapper.
ARCHX_BUILD_DIR="$tmp/wrapper" sh ./build.sh --release --limited-native
"$tmp/wrapper/archx-probe" check synthetic --capacity 1 --refill-per-sec 0 | python -c 'import json,sys; assert json.load(sys.stdin)["decision"] == "allow"'
echo 'Experimental native limited package and relocated consumers passed'
