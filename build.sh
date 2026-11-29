#!/bin/sh
# CMake wrapper preserving the traditional build/ outputs.
# Usage: ./build.sh [--release] [--limited-native]
# ARCHX_BUILD_DIR can select a different output directory; CC selects compiler.
set -eu
limited=OFF
for arg in "$@"; do
  case "$arg" in
    --release) ;;
    --limited-native) limited=ON ;;
    *) echo 'Usage: ./build.sh [--release] [--limited-native]' >&2; exit 2 ;;
  esac
done
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
out=${ARCHX_BUILD_DIR:-"$root/build"}
mkdir -p "$out"
out=$(CDPATH= cd -- "$out" && pwd)
# Use one maintained source list in CMake, not a second compiler command here.
# Explicit compiler lets CMake notice a changed CC in an existing build tree.
set -- -S "$root" -B "$out/cmake-wrapper" -DCMAKE_BUILD_TYPE=Release \
  "-DARCHX_LIMITED_NATIVE=$limited" \
  "-DCMAKE_ARCHIVE_OUTPUT_DIRECTORY=$out" "-DCMAKE_LIBRARY_OUTPUT_DIRECTORY=$out" \
  "-DCMAKE_RUNTIME_OUTPUT_DIRECTORY=$out" \
  "-DCMAKE_ARCHIVE_OUTPUT_DIRECTORY_RELEASE=$out" "-DCMAKE_LIBRARY_OUTPUT_DIRECTORY_RELEASE=$out" \
  "-DCMAKE_RUNTIME_OUTPUT_DIRECTORY_RELEASE=$out"
if [ -n "${CC:-}" ]; then set -- "$@" "-DCMAKE_C_COMPILER=$CC"; fi
cmake "$@"
cmake --build "$out/cmake-wrapper" --config Release --parallel 2
printf 'Build outputs: %s\n' "$out"
