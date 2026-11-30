/* Isolated per-user fallback experiment. Parent path and same UID are trusted. */
#include "fallback_private.h"
#include "platform.h"
#include "sha256.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/acl.h>
#include <sys/mount.h>
#endif

#ifdef AX_PRIVATE_TEST_DIAGNOSTICS
static int diagnostic_stage;
int ax_private_fallback_test_stage(void) { return diagnostic_stage; }
#define AX_STAGE(n) (diagnostic_stage = (n))
#define AX_DETAIL(n) (diagnostic_stage += (n))
#else
#define AX_STAGE(n) ((void)0)
#define AX_DETAIL(n) ((void)0)
#endif

#ifdef AX_PRIVATE_TEST_OPEN_LOCK
/* Linked only into the fault-injection fixture. */
extern int ax_private_test_open_lock(int dir, int flags, mode_t mode);
#define AX_OPEN_LOCK(dir, flags, mode) ax_private_test_open_lock((dir), (flags), (mode))
#else
#define AX_OPEN_LOCK(dir, flags, mode) openat((dir), "lock", (flags), (mode))
#endif

/* Best-effort clearing of this function's own transient copies. This does not
 * erase caller buffers, filesystem caches, compiler-generated copies or swap. */
static void clear_sensitive(void *buffer, size_t length) {
  volatile unsigned char *bytes = (volatile unsigned char *)buffer;
#ifdef AX_PRIVATE_TEST_CLEAR
  size_t original_length = length;
  extern void ax_private_test_after_clear(const void *, size_t);
#endif
  while (length--) *bytes++ = 0;
#ifdef AX_PRIVATE_TEST_CLEAR
  ax_private_test_after_clear(buffer, original_length);
#endif
}

static int no_extended_acl(int fd) {
#ifdef __APPLE__
  /* Only the researched local APFS case is eligible; fail closed if ACL
   * information cannot be obtained or a directory/file carries any ACL. */
  struct statfs fs;
  if (fstatfs(fd, &fs) != 0 || strcmp(fs.f_fstypename, "apfs") != 0) { AX_DETAIL(1); return 0; }
  errno = 0;
  acl_t acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED);
  if (acl) { acl_free(acl); AX_DETAIL(2); return 0; }
  if (errno != ENOENT) { AX_DETAIL(3); return 0; }
  filesec_t security = filesec_init();
  if (!security) { AX_DETAIL(4); return 0; }
  struct stat checked;
  int present = 1;
  int ok = fstatx_np(fd, &checked, security) == 0 &&
           filesec_query_property(security, FILESEC_ACL, &present) == 0 && !present;
  filesec_free(security);
  if (!ok) AX_DETAIL(5);
  return ok;
#else
  (void)fd;
  return 1;
#endif
}

int ax_private_fallback_id(char *out, size_t out_len) {
  AX_STAGE(10);
  if (!out || out_len < 65) return -1;
  const char *base = getenv("XDG_DATA_HOME");
  const char *child = "archx";
  if (!base || base[0] != '/') {
    base = getenv("HOME");
    child = ".archx";
  }
  AX_STAGE(20);
  if (!base || base[0] != '/') return -1;
  char path[1024];
  int n = snprintf(path, sizeof path, "%s/%s", base, child);
  if (n < 0 || (size_t)n >= sizeof path) return -1;
  AX_STAGE(30);
  if (mkdir(path, 0700) != 0 && errno != EEXIST) return -1;
  AX_STAGE(40);
  int dir = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (dir < 0) return -1;
  struct stat st;
  int fd = -1, lockfd = -1, result = -1, locked = 0;
  char hex[65];
  AX_STAGE(50);
  if (fstat(dir, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != getuid() ||
      (st.st_mode & 077) != 0) goto done;
  AX_STAGE(100);
  if (!no_extended_acl(dir)) goto done;
  AX_STAGE(610);
  /* APFS has returned ENOENT during concurrent O_CREAT opens in hosted
   * tests. Retry only ENOENT/EINTR, bounded; retain the same no-follow open
   * and all descriptor-based checks. A removed parent still fails closed. */
  for (int attempt = 0; attempt < 8; ++attempt) {
    lockfd = AX_OPEN_LOCK(dir, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lockfd >= 0 || (errno != ENOENT && errno != EINTR)) break;
  }
  if (lockfd < 0) {
    if (errno == EINTR) AX_STAGE(611);
    else if (errno == EACCES) AX_STAGE(612);
    else if (errno == ENOENT) AX_STAGE(613);
    else if (errno == ELOOP) AX_STAGE(614);
    else if (errno == EMFILE || errno == ENFILE) AX_STAGE(615);
    goto done;
  }
  AX_STAGE(620);
  if (fstat(lockfd, &st) != 0) goto done;
  AX_STAGE(630);
  if (!S_ISREG(st.st_mode)) goto done;
  AX_STAGE(640);
  if (st.st_uid != getuid()) goto done;
  AX_STAGE(650);
  if ((st.st_mode & 077) != 0) goto done;
  AX_STAGE(660);
  if (st.st_nlink != 1) goto done;
  AX_STAGE(200);
  if (!no_extended_acl(lockfd)) goto done;
  AX_STAGE(70);
  if (flock(lockfd, LOCK_EX) != 0) goto done;
  locked = 1;
  AX_STAGE(80);
  fd = openat(dir, "device_id", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0 && errno == ENOENT) {
    unsigned char raw[32];
    AX_STAGE(90);
    if (ax_platform_random(raw, sizeof raw) != 0) {
      clear_sensitive(raw, sizeof raw);
      goto done;
    }
    ax_hex_encode(raw, sizeof raw, hex);
    clear_sensitive(raw, sizeof raw);
    AX_STAGE(110);
    fd = openat(dir, "device_id", O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid() ||
        (st.st_mode & 077) != 0 || st.st_nlink != 1) goto done;
    AX_STAGE(300);
    if (!no_extended_acl(fd)) goto done;
    AX_STAGE(120);
    size_t offset = 0;
    while (offset < 64) {
      ssize_t written = write(fd, hex + offset, 64 - offset);
      if (written < 0 && errno == EINTR) continue;
      if (written <= 0) goto done;
      offset += (size_t)written;
    }
    AX_STAGE(130);
    if (fsync(fd) != 0) goto done;
    AX_STAGE(140);
    if (fsync(dir) != 0) goto done;
  } else {
    AX_STAGE(150);
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid() ||
        (st.st_mode & 077) != 0 || st.st_nlink != 1 || st.st_size != 64) goto done;
    AX_STAGE(400);
    if (!no_extended_acl(fd)) goto done;
    AX_STAGE(160);
    size_t offset = 0;
    while (offset < 64) {
      ssize_t count = read(fd, hex + offset, 64 - offset);
      if (count < 0 && errno == EINTR) continue;
      if (count <= 0) goto done;
      offset += (size_t)count;
    }
    hex[64] = '\0';
    for (size_t i = 0; i < 64; i++)
      if (!((hex[i] >= '0' && hex[i] <= '9') || (hex[i] >= 'a' && hex[i] <= 'f'))) goto done;
  }
  result = 0;
  AX_STAGE(0);
done:
  if (fd >= 0 && close(fd) != 0) { if (result == 0) AX_STAGE(170); result = -1; }
  if (locked && flock(lockfd, LOCK_UN) != 0) { if (result == 0) AX_STAGE(180); result = -1; }
  if (lockfd >= 0 && close(lockfd) != 0) { if (result == 0) AX_STAGE(190); result = -1; }
  if (close(dir) != 0) { if (result == 0) AX_STAGE(210); result = -1; }
  if (result == 0) memcpy(out, hex, sizeof hex);
  clear_sensitive(hex, sizeof hex);
  return result;
}
