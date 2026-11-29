/* Opt-in research fallback; trusted parent and current user required. */
#ifndef AX_FALLBACK_PRIVATE_H
#define AX_FALLBACK_PRIVATE_H
#include <stddef.h>
int ax_private_fallback_id(char *out, size_t out_len);
#if defined(AX_PRIVATE_TEST_DIAGNOSTICS) && !defined(_WIN32)
/* Synthetic fixture only: fixed failure categories, never paths or IDs. */
int ax_private_fallback_test_stage(void);
#endif
#endif
