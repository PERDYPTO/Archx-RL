/* Internal fallback fixture: returns only synthetic temporary-store data. */
#include "fallback_private.h"
#include <stdio.h>
#include <string.h>
int main(void) {
  char value[65];
  memset(value, 'X', sizeof value);
  if (ax_private_fallback_id(NULL, sizeof value) != -1 ||
      ax_private_fallback_id(value, sizeof value - 1) != -1 || value[0] != 'X') return 2;
  if (ax_private_fallback_id(value, sizeof value) != 0) {
    if (value[0] != 'X') return 3;
    return 1;
  }
  if (strlen(value) != 64) return 4;
  return puts(value) < 0 ? 5 : 0;
}
