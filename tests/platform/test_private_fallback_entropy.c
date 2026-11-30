/* Synthetic entropy provider failure must never create or return an ID. */
#include "fallback_private.h"
#include <stddef.h>
#include <stdio.h>
#include <string.h>
int ax_platform_random(void *out, size_t len) { memset(out, 0xa5, len); return -1; }
#ifndef _WIN32
static int cleared_raw, cleared_hex, clear_failed;
void ax_private_test_after_clear(const void *buffer, size_t length) {
  const unsigned char *bytes = (const unsigned char *)buffer;
  for (size_t i = 0; i < length; ++i) if (bytes[i]) clear_failed = 1;
  if (length == 32) cleared_raw++;
  if (length == 65) cleared_hex++;
}
#endif
int main(void) {
  char output[65];
  memset(output, 'X', sizeof output);
  if (ax_private_fallback_id(output, sizeof output) != -1 || output[0] != 'X') return 1;
#ifndef _WIN32
  if (clear_failed || cleared_raw != 1 || cleared_hex != 1) return 2;
#endif
  puts("synthetic entropy failure refused");
  return 0;
}
