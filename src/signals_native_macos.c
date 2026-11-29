/* Opt-in public-IOKit adapter; host must review platform privacy obligations.
 * UUID is sensitive, forgeable, and is neither authentication nor proof of identity. */
#include "signals_native_macos.h"
#include "macos_cf_uuid.h"
#ifdef AX_RESEARCH_PRIVATE_FALLBACK
#include "fallback_private.h"
#endif
#include <IOKit/IOKitLib.h>
#include <string.h>

static void add(ax_signal_set *out, const char *name, int weight, ax_signal_status status, const char *value) {
  ax_signal *s = &out->signals[out->signal_count++];
  memcpy(s->name, name, strlen(name) + 1);
  s->weight = weight;
  s->status = status;
  s->readable = status == AX_SIGNAL_AVAILABLE;
  if (s->readable) memcpy(s->value, value, strlen(value) + 1);
}
int ax_macos_map_signals(ax_signal_set *out, unsigned mask, ax_signal_status read_status, CFTypeRef uuid) {
  if (!out) return -1;
  memset(out, 0, sizeof *out);
  memcpy(out->os, "macos", sizeof "macos");
#if defined(__arm64__) || defined(__aarch64__)
  memcpy(out->arch, "arm64", sizeof "arm64");
#elif defined(__x86_64__)
  memcpy(out->arch, "x86_64", sizeof "x86_64");
#else
  memcpy(out->arch, "unknown", sizeof "unknown");
#endif
  if (mask & 1u) add(out, "machine_id", 60, AX_SIGNAL_UNSUPPORTED, NULL);
  if (mask & 2u) {
    char value[37] = {0};
    ax_signal_status status = read_status;
    if (status == AX_SIGNAL_AVAILABLE) {
      switch (ax_macos_cf_uuid(uuid, value)) {
        case AX_UUID_PRESENT: status = AX_SIGNAL_AVAILABLE; break;
        case AX_UUID_ABSENT: status = AX_SIGNAL_ABSENT; break;
        case AX_UUID_PLACEHOLDER: status = AX_SIGNAL_PLACEHOLDER; break;
        default: status = AX_SIGNAL_INVALID; break;
      }
    }
    add(out, "product_uuid", 25, status, value);
    memset(value, 0, sizeof value);
  }
  if (mask & 4u) add(out, "board_serial", 15, AX_SIGNAL_UNSUPPORTED, NULL);
  return 0;
}
ax_platform_scope ax_platform_profile_scope(void) { return AX_PLATFORM_SCOPE_MACOS; }
int ax_platform_collect_selected(ax_signal_set *out, unsigned mask) {
  if (!out) return -1;
  CFTypeRef value = NULL;
  ax_signal_status status = AX_SIGNAL_READ_ERROR;
  if (mask & 2u) {
    CFMutableDictionaryRef matching = IOServiceMatching("IOPlatformExpertDevice");
    if (matching) {
      io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, matching);
      if (service == IO_OBJECT_NULL) status = AX_SIGNAL_ABSENT;
      else {
        value = IORegistryEntryCreateCFProperty(service, CFSTR("IOPlatformUUID"), kCFAllocatorDefault, 0);
        status = value ? AX_SIGNAL_AVAILABLE : AX_SIGNAL_READ_ERROR;
        IOObjectRelease(service);
      }
    }
  }
  int rc = ax_macos_map_signals(out, mask, status, value);
  if (value) CFRelease(value);
  return rc;
}
int ax_platform_collect_signals(ax_signal_set *out) { return ax_platform_collect_selected(out, 7u); }
int ax_platform_fallback_id(char *out, size_t out_len) {
#ifdef AX_RESEARCH_PRIVATE_FALLBACK
  return ax_private_fallback_id(out, out_len);
#else
  (void)out; (void)out_len;
  return -1;
#endif
}
