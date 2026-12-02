#!/bin/sh
# Exercise both no-identifier adapters with the actual common ABI on Linux.
# Native platforms are tested separately; these are not native evidence.
set -eu
CC=${CC:-cc}
for os in WINDOWS MACOS; do
  name=$(printf '%s' "$os" | tr 'A-Z' 'a-z')
  "$CC" -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE \
    "-DAX_LIMITED_NATIVE_$os" "-DAX_TEST_OS_NAME=\"$name\"" \
    -Wall -Wextra -Wpedantic -Werror -Iinclude -Isrc tests/test_limited_native.c \
    src/archx.c src/json.c src/sha256.c src/signals.c src/store.c \
    src/platform_posix.c src/platform_linux.c src/signals_limited.c -lm -lpthread \
    -o "build/test_limited_$name"
  "build/test_limited_$name"
done
