/* Opt-in native build adapter without device signals. By default it has no
 * persistent ID; an additional research-only flag enables a private fallback.
 * This is not a Windows/macOS device collector or a production profile. */
#include "platform_signals.h"
#ifdef AX_RESEARCH_PRIVATE_FALLBACK
#include "fallback_private.h"
#endif
#include <string.h>

#if defined(AX_LIMITED_NATIVE_WINDOWS) && !defined(AX_LIMITED_NATIVE_MACOS)
#define AX_LIMITED_OS "windows"
#define AX_LIMITED_SCOPE AX_PLATFORM_SCOPE_WINDOWS
#elif defined(AX_LIMITED_NATIVE_MACOS) && !defined(AX_LIMITED_NATIVE_WINDOWS)
#define AX_LIMITED_OS "macos"
#define AX_LIMITED_SCOPE AX_PLATFORM_SCOPE_MACOS
#else
#error Exactly one limited native target must be selected
#endif

#if defined(_M_X64) || defined(__x86_64__)
#define AX_LIMITED_ARCH "x86_64"
#elif defined(_M_ARM64) || defined(__aarch64__) || defined(__arm64__)
#define AX_LIMITED_ARCH "arm64"
#else
#define AX_LIMITED_ARCH "unknown"
#endif

ax_platform_scope ax_platform_profile_scope(void) { return AX_LIMITED_SCOPE; }

int ax_platform_collect_selected(ax_signal_set *out, unsigned mask) {
  static const char *const names[] = {"machine_id", "product_uuid", "board_serial"};
  static const int weights[] = {60, 25, 15};
  if (!out) return -1;
  memset(out, 0, sizeof *out);
  memcpy(out->os, AX_LIMITED_OS, sizeof AX_LIMITED_OS);
  memcpy(out->arch, AX_LIMITED_ARCH, sizeof AX_LIMITED_ARCH);
  for (size_t i = 0; i < 3; i++) {
    if (!(mask & (1u << i))) continue;
    ax_signal *signal = &out->signals[out->signal_count++];
    memcpy(signal->name, names[i], strlen(names[i]) + 1);
    signal->weight = weights[i];
    signal->status = AX_SIGNAL_UNSUPPORTED;
  }
  return 0;
}
int ax_platform_collect_signals(ax_signal_set *out) {
  return ax_platform_collect_selected(out, 7u);
}
int ax_platform_fallback_id(char *out, size_t out_len) {
#ifdef AX_RESEARCH_PRIVATE_FALLBACK
  return ax_private_fallback_id(out, out_len);
#else
  (void)out; (void)out_len;
  return -1;
#endif
}
