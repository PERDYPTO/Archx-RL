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

int ax_private_fallback_id(char *out, size_t out_len) {
  if (!out || out_len < 65) return -1;
  const char *base = getenv("XDG_DATA_HOME");
  if (!base || base[0] != '/') return -1;
  char path[1024];
  int n = snprintf(path, sizeof path, "%s/archx", base);
  if (n < 0 || (size_t)n >= sizeof path) return -1;
  if (mkdir(path, 0700) != 0 && errno != EEXIST) return -1;
  int dir = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (dir < 0) return -1;
  struct stat st;
  int fd = -1, lockfd = -1, result = -1, locked = 0;
  char hex[65];
  if (fstat(dir, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != getuid() ||
      (st.st_mode & 077) != 0) goto done;
  lockfd = openat(dir, "lock", O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (lockfd < 0 || fstat(lockfd, &st) != 0 || !S_ISREG(st.st_mode) ||
      st.st_uid != getuid() || (st.st_mode & 077) != 0 || st.st_nlink != 1 ||
      flock(lockfd, LOCK_EX) != 0) goto done;
  locked = 1;
  fd = openat(dir, "device_id", O_RDWR | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0 && errno == ENOENT) {
    unsigned char raw[32];
    if (ax_platform_random(raw, sizeof raw) != 0) goto done;
    ax_hex_encode(raw, sizeof raw, hex);
    memset(raw, 0, sizeof raw);
    fd = openat(dir, "device_id", O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid() ||
        (st.st_mode & 077) != 0 || st.st_nlink != 1) goto done;
    size_t offset = 0;
    while (offset < 64) {
      ssize_t written = write(fd, hex + offset, 64 - offset);
      if (written < 0 && errno == EINTR) continue;
      if (written <= 0) goto done;
      offset += (size_t)written;
    }
    if (fsync(fd) != 0 || fsync(dir) != 0) goto done;
  } else {
    if (fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid() ||
        (st.st_mode & 077) != 0 || st.st_nlink != 1 || st.st_size != 64) goto done;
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
done:
  if (fd >= 0 && close(fd) != 0) result = -1;
  if (locked && flock(lockfd, LOCK_UN) != 0) result = -1;
  if (lockfd >= 0 && close(lockfd) != 0) result = -1;
  if (close(dir) != 0) result = -1;
  if (result == 0) memcpy(out, hex, sizeof hex);
  return result;
}
