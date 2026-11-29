/* Synthetic entropy provider failure must never create or return an ID. */
#include "fallback_private.h"
#include <stddef.h>
#include <stdio.h>
#include <string.h>
int ax_platform_random(void *out, size_t len) { (void)out; (void)len; return -1; }
int main(void) {
  char output[65];
  memset(output, 'X', sizeof output);
  if (ax_private_fallback_id(output, sizeof output) != -1 || output[0] != 'X') return 1;
  puts("synthetic entropy failure refused");
  return 0;
}
