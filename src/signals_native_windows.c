/* Opt-in native Windows firmware adapter; identifiers are not authentication.
 * No registry MachineGuid, elevation, raw logging or shell execution. */
#include "signals_native_windows.h"
#ifdef AX_RESEARCH_PRIVATE_FALLBACK
#include "fallback_private.h"
#endif
#include <windows.h>
#include <string.h>

static ax_signal_status firmware_status(ax_windows_firmware_status status) {
  switch (status) {
    case AX_WINDOWS_FIRMWARE_DENIED: return AX_SIGNAL_DENIED;
    case AX_WINDOWS_FIRMWARE_UNSUPPORTED: return AX_SIGNAL_UNSUPPORTED;
    default: return AX_SIGNAL_READ_ERROR;
  }
}
static ax_signal_status field_status(ax_smbios_status status) {
  switch (status) {
    case AX_SMBIOS_PRESENT: return AX_SIGNAL_AVAILABLE;
    case AX_SMBIOS_ABSENT: return AX_SIGNAL_ABSENT;
    case AX_SMBIOS_UNSUPPORTED: return AX_SIGNAL_UNSUPPORTED;
    case AX_SMBIOS_PLACEHOLDER: return AX_SIGNAL_PLACEHOLDER;
    default: return AX_SIGNAL_INVALID;
  }
}
static void add(ax_signal_set *set, const char *name, int weight,
                ax_signal_status status, const char *value, size_t capacity) {
  ax_signal *signal = &set->signals[set->signal_count++];
  size_t length = strlen(name);
  memcpy(signal->name, name, length + 1);
  signal->weight = weight;
  if (status == AX_SIGNAL_AVAILABLE) {
    const char *end = value ? (const char *)memchr(value, '\0', capacity) : NULL;
    if (!end || end == value || (size_t)(end - value) >= sizeof signal->value)
      status = AX_SIGNAL_INVALID;
    else memcpy(signal->value, value, (size_t)(end - value) + 1);
  }
  signal->status = status;
  signal->readable = status == AX_SIGNAL_AVAILABLE;
}
int ax_windows_map_signals(ax_signal_set *out, unsigned mask,
                           ax_windows_firmware_status status, const ax_smbios_result *firmware) {
  if (!out || (status == AX_WINDOWS_FIRMWARE_OK && !firmware)) return -1;
  memset(out, 0, sizeof *out);
  memcpy(out->os, "windows", sizeof "windows");
#if defined(_M_X64) || defined(__x86_64__)
  memcpy(out->arch, "x86_64", sizeof "x86_64");
#elif defined(_M_ARM64) || defined(__aarch64__)
  memcpy(out->arch, "arm64", sizeof "arm64");
#else
  memcpy(out->arch, "unknown", sizeof "unknown");
#endif
  if (mask & 1u) add(out, "machine_id", 60, AX_SIGNAL_UNSUPPORTED, NULL, 0);
  if (mask & 2u) add(out, "product_uuid", 25,
                      status == AX_WINDOWS_FIRMWARE_OK ? field_status(firmware->uuid_status) : firmware_status(status),
                      status == AX_WINDOWS_FIRMWARE_OK ? firmware->uuid : NULL,
                      status == AX_WINDOWS_FIRMWARE_OK ? sizeof firmware->uuid : 0);
  if (mask & 4u) add(out, "board_serial", 15,
                      status == AX_WINDOWS_FIRMWARE_OK ? field_status(firmware->board_serial_status) : firmware_status(status),
                      status == AX_WINDOWS_FIRMWARE_OK ? firmware->board_serial : NULL,
                      status == AX_WINDOWS_FIRMWARE_OK ? sizeof firmware->board_serial : 0);
  return 0;
}
ax_platform_scope ax_platform_profile_scope(void) { return AX_PLATFORM_SCOPE_WINDOWS; }
int ax_platform_collect_selected(ax_signal_set *out, unsigned mask) {
  if (!out) return -1;
  ax_smbios_result result;
  memset(&result, 0, sizeof result);
  ax_windows_firmware_status status = AX_WINDOWS_FIRMWARE_OK;
  if (mask & 6u) status = ax_windows_collect_firmware(&result);
  int rc = ax_windows_map_signals(out, mask, status, &result);
  SecureZeroMemory(&result, sizeof result);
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
