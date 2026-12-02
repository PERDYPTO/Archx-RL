/* Internal Windows collector mapping, separately testable with synthetic data. */
#ifndef AX_SIGNALS_NATIVE_WINDOWS_H
#define AX_SIGNALS_NATIVE_WINDOWS_H
#include "platform.h"
#include "signals_windows.h"
int ax_windows_map_signals(ax_signal_set *out, unsigned mask,
                           ax_windows_firmware_status status, const ax_smbios_result *firmware);
#endif
