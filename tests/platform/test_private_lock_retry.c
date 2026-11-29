/* Fault-injection fixture: no real identifiers are printed. */
#include "fallback_private.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

static int attempts;
static int injected_errno;
static int failures;
int ax_private_test_open_lock(int dir, int flags, mode_t mode) {
  ++attempts;
  if (attempts <= failures) { errno = injected_errno; return -1; }
  return openat(dir, "lock", flags, mode);
}
int main(int argc, char **argv) {
  if (argc != 2) return 2;
  int expected, ok;
  if (!strcmp(argv[1], "transient-enoent")) {
    injected_errno = ENOENT; failures = 3; expected = 4; ok = 1;
  } else if (!strcmp(argv[1], "transient-eintr")) {
    injected_errno = EINTR; failures = 7; expected = 8; ok = 1;
  } else if (!strcmp(argv[1], "persistent-enoent")) {
    injected_errno = ENOENT; failures = 20; expected = 8; ok = 0;
  } else if (!strcmp(argv[1], "permission")) {
    injected_errno = EACCES; failures = 20; expected = 1; ok = 0;
  } else return 2;
  char output[65];
  memset(output, 'X', sizeof output);
  int rc = ax_private_fallback_id(output, sizeof output);
  if (attempts != expected || (rc == 0) != ok || (!ok && output[0] != 'X')) return 1;
  puts("synthetic lock retry check passed");
  return 0;
}
