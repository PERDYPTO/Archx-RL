/* Common adapter conformance; uses no real device signals or printed IDs. */
#include "platform.h"
#include <stdio.h>
#include <string.h>
#define CHECK(e) do { if (!(e)) { fprintf(stderr, "collection conformance failed line %d: %s\n", __LINE__, #e); return 1; } } while (0)
int main(void) {
  ax_signal_set set;
  CHECK(ax_platform_collect_selected(NULL, 0) == -1);
  CHECK(ax_platform_collect_signals(NULL) == -1);
  memset(&set, 0x5a, sizeof set);
  CHECK(ax_platform_collect_selected(&set, 0) == 0);
  CHECK(set.signal_count == 0 && set.os[0] && set.arch[0]);
#if defined(AX_TEST_LINUX)
  CHECK(ax_platform_profile_scope() == AX_PLATFORM_SCOPE_LINUX);
  CHECK(strcmp(set.os, "linux") == 0);
#elif defined(AX_TEST_WINDOWS)
  CHECK(ax_platform_profile_scope() == AX_PLATFORM_SCOPE_WINDOWS);
  CHECK(strcmp(set.os, "windows") == 0);
#elif defined(AX_TEST_MACOS)
  CHECK(ax_platform_profile_scope() == AX_PLATFORM_SCOPE_MACOS);
  CHECK(strcmp(set.os, "macos") == 0);
#else
#error expected test platform
#endif
  char first[65];
  memset(first, 'X', sizeof first);
  CHECK(ax_platform_fallback_id(NULL, sizeof first) == -1);
  CHECK(ax_platform_fallback_id(first, sizeof first - 1) == -1 && first[0] == 'X');
#if defined(AX_TEST_LINUX)
  /* Harness sets a fresh private temporary XDG directory per invocation. */
  char second[65];
  CHECK(ax_platform_fallback_id(first, sizeof first) == 0 && strlen(first) == 64);
  CHECK(ax_platform_fallback_id(second, sizeof second) == 0 && strcmp(first, second) == 0);
  for (size_t i = 0; i < 64; i++) CHECK((first[i] >= '0' && first[i] <= '9') || (first[i] >= 'a' && first[i] <= 'f'));
#else
  CHECK(ax_platform_collect_selected(&set, 7) == 0 && set.signal_count == 3);
  for (size_t i = 0; i < set.signal_count; i++)
    CHECK(!set.signals[i].readable && set.signals[i].status == AX_SIGNAL_UNSUPPORTED);
  CHECK(ax_platform_fallback_id(first, sizeof first) == -1 && first[0] == 'X');
#endif
  puts("collection adapter conformance passed");
  return 0;
}
