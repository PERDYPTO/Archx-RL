/* Synthetic CF type and status mapping; no platform properties are read. */
#include "signals_native_macos.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "native macOS mapper failed line %d\n", __LINE__); return 1; } } while (0)
int main(void) {
  ax_signal_set out;
  CHECK(ax_macos_map_signals(NULL, 7, AX_SIGNAL_AVAILABLE, NULL) == -1);
  CHECK(ax_macos_map_signals(&out, 7, AX_SIGNAL_AVAILABLE, CFSTR("00112233-4455-6677-8899-AABBCCDDEEFF")) == 0);
  CHECK(out.signal_count == 3 && out.signals[0].status == AX_SIGNAL_UNSUPPORTED);
  CHECK(out.signals[1].readable && strcmp(out.signals[1].value, "00112233-4455-6677-8899-aabbccddeeff") == 0);
  CHECK(out.signals[2].status == AX_SIGNAL_UNSUPPORTED);
  CHECK(ax_macos_map_signals(&out, 2, AX_SIGNAL_AVAILABLE, kCFBooleanTrue) == 0 && out.signals[0].status == AX_SIGNAL_INVALID);
  CHECK(ax_macos_map_signals(&out, 2, AX_SIGNAL_AVAILABLE, CFSTR("00000000-0000-0000-0000-000000000000")) == 0 && out.signals[0].status == AX_SIGNAL_PLACEHOLDER);
  CHECK(ax_macos_map_signals(&out, 2, AX_SIGNAL_DENIED, NULL) == 0 && out.signals[0].status == AX_SIGNAL_DENIED);
  CHECK(ax_macos_map_signals(&out, 2, AX_SIGNAL_READ_ERROR, NULL) == 0 && out.signals[0].status == AX_SIGNAL_READ_ERROR);
  CHECK(ax_macos_map_signals(&out, 0, AX_SIGNAL_AVAILABLE, NULL) == 0 && out.signal_count == 0);
  puts("synthetic macOS native signal mapper passed");
  return 0;
}
