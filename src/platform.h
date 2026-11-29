/* Internal portability contract for the common C core.
 * Collectors, fallback persistence and interval primitives are OS adapters;
 * an adapter may explicitly report unavailable rather than fabricate an ID.
 * Mutexes are exclusive, non-recursive and must not be destroyed while in use.
 * Time is an arbitrary-origin monotonic interval clock, in milliseconds. The
 * intended policy excludes system sleep; it is not a wall clock or durable ID.
 * Status-returning operations return 0 on success, -1 on failure, and never
 * fabricate time; constructors and scope have their declared return forms.
 */
#ifndef AX_PLATFORM_H
#define AX_PLATFORM_H
#include <stdint.h>
#include <stddef.h>
#include "signals.h"

/* Fixed platform scope separates profile digests, but is not a signature.
 * The collector supplies OS and architecture, and reports per-signal status.
 * Callers must not assume a particular adapter provides any device signal. */
typedef enum {
  AX_PLATFORM_SCOPE_LINUX = 1,
  AX_PLATFORM_SCOPE_SYNTHETIC = 2,
  AX_PLATFORM_SCOPE_WINDOWS = 3,
  AX_PLATFORM_SCOPE_MACOS = 4
} ax_platform_scope;
ax_platform_scope ax_platform_profile_scope(void);
/* Mask bits 0..2 select machine ID, product UUID and board serial. */
int ax_platform_collect_signals(ax_signal_set *out);
int ax_platform_collect_selected(ax_signal_set *out, unsigned mask);
/* Return a 64-byte lower-case hexadecimal ID and NUL, or -1 when storage is
 * unavailable or fails. A successful persistent implementation owns its
 * locking and privacy checks; failure leaves output unchanged but does not
 * guarantee a rollback of prior writes. No ID is fabricated on failure. */
int ax_platform_fallback_id(char *out, size_t out_len);

typedef struct ax_platform_mutex ax_platform_mutex;
ax_platform_mutex *ax_platform_mutex_new(void);
void ax_platform_mutex_free(ax_platform_mutex *mutex);
int ax_platform_mutex_lock(ax_platform_mutex *mutex);
int ax_platform_mutex_unlock(ax_platform_mutex *mutex);
int ax_platform_monotonic_ms(int64_t *out);
/* Request 1..256 bytes of OS randomness; zero bytes is a no-op. On failure
 * the output must be discarded, including any partially written bytes. */
int ax_platform_random(void *out, size_t len);
/* Normalize a numeric IPv4/IPv6 address without DNS, scope IDs or ports.
 * The output is untouched on failure; output size must include the NUL. */
#define AX_PLATFORM_IP_TEXT_MAX 46
int ax_platform_normalize_ip(const char *input, char *out, size_t out_len);
/* Copy a nonempty environment value of at most 128 bytes, including a NUL.
 * Return -1 for missing, oversized or invalid values; leave output unchanged.
 * Callers must not concurrently mutate the process environment. */
#define AX_PLATFORM_SECRET_ENV_MAX 129
int ax_platform_secret_env(const char *name, char *out, size_t out_len);
#endif
