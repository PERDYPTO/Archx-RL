/* Synthetic mapping: no host values collected or logged. */
#include "signals_native_windows.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "native Windows mapper failed line %d\n", __LINE__); return 1; } } while (0)
int main(void) {
  ax_smbios_result fw;
  ax_signal_set out;
  memset(&fw, 0, sizeof fw);
  fw.uuid_status = AX_SMBIOS_PRESENT;
  memcpy(fw.uuid, "00112233-4455-6677-8899-aabbccddeeff", 37);
  fw.board_serial_status = AX_SMBIOS_PLACEHOLDER;
  CHECK(ax_windows_map_signals(NULL, 7, AX_WINDOWS_FIRMWARE_OK, &fw) == -1);
  CHECK(ax_windows_map_signals(&out, 7, AX_WINDOWS_FIRMWARE_OK, NULL) == -1);
  CHECK(ax_windows_map_signals(&out, 7, AX_WINDOWS_FIRMWARE_OK, &fw) == 0);
  CHECK(out.signal_count == 3 && out.signals[0].status == AX_SIGNAL_UNSUPPORTED);
  CHECK(out.signals[1].readable && strcmp(out.signals[1].value, fw.uuid) == 0);
  CHECK(!out.signals[2].readable && out.signals[2].status == AX_SIGNAL_PLACEHOLDER);
  CHECK(ax_windows_map_signals(&out, 6, AX_WINDOWS_FIRMWARE_DENIED, NULL) == 0);
  CHECK(out.signal_count == 2 && out.signals[0].status == AX_SIGNAL_DENIED && out.signals[1].status == AX_SIGNAL_DENIED);
  CHECK(ax_windows_map_signals(&out, 2, AX_WINDOWS_FIRMWARE_UNSUPPORTED, NULL) == 0);
  CHECK(out.signal_count == 1 && out.signals[0].status == AX_SIGNAL_UNSUPPORTED);
  fw.board_serial_status = AX_SMBIOS_AMBIGUOUS;
  CHECK(ax_windows_map_signals(&out, 4, AX_WINDOWS_FIRMWARE_OK, &fw) == 0 && out.signals[0].status == AX_SIGNAL_INVALID);
  memset(fw.uuid, 'x', sizeof fw.uuid);
  CHECK(ax_windows_map_signals(&out, 2, AX_WINDOWS_FIRMWARE_OK, &fw) == 0 && out.signals[0].status == AX_SIGNAL_INVALID);
  CHECK(ax_windows_map_signals(&out, 0, AX_WINDOWS_FIRMWARE_OK, &fw) == 0 && out.signal_count == 0);
  puts("synthetic Windows native signal mapper passed");
  return 0;
}
