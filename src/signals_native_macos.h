/* Internal macOS collector mapping; CF objects are borrowed, not retained. */
#ifndef AX_SIGNALS_NATIVE_MACOS_H
#define AX_SIGNALS_NATIVE_MACOS_H
#include "platform.h"
#include <CoreFoundation/CoreFoundation.h>
int ax_macos_map_signals(ax_signal_set *out, unsigned mask, ax_signal_status read_status, CFTypeRef uuid);
#endif
