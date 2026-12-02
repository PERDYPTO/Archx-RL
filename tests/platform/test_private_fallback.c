/* Internal fallback fixture: returns only synthetic temporary-store data. */
#include "fallback_private.h"
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
static int wiped_hex, wipe_failed;
void ax_private_test_after_clear(const void *buffer, size_t length) {
  const unsigned char *bytes = (const unsigned char *)buffer;
  for (size_t i = 0; i < length; ++i) if (bytes[i]) wipe_failed = 1;
  if (length == 65) wiped_hex++;
}
#endif
int main(int argc, char **argv) {
#ifdef _WIN32
  if (argc == 2 && strcmp(argv[1], "--require-standard-user") == 0) {
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID administrators = NULL;
    BOOL member = FALSE;
    if (!AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &administrators)) return 6;
    BOOL ok = CheckTokenMembership(NULL, administrators, &member);
    FreeSid(administrators);
    /* A UAC-filtered administrator may have the Administrators SID disabled.
     * Reject limited/full admin tokens as well as an enabled admin SID. */
    HANDLE token = NULL;
    TOKEN_ELEVATION_TYPE elevation;
    DWORD size = 0;
    if (!ok || member || !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return 6;
    ok = GetTokenInformation(token, TokenElevationType, &elevation, sizeof elevation, &size);
    CloseHandle(token);
    if (!ok || size != (DWORD)sizeof elevation || elevation != TokenElevationTypeDefault) return 6;
  }
#else
  (void)argc; (void)argv;
#endif
  char value[65];
  memset(value, 'X', sizeof value);
  if (ax_private_fallback_id(NULL, sizeof value) != -1 ||
      ax_private_fallback_id(value, sizeof value - 1) != -1 || value[0] != 'X') return 2;
  if (ax_private_fallback_id(value, sizeof value) != 0) {
#if defined(AX_PRIVATE_TEST_DIAGNOSTICS) && !defined(_WIN32)
    fprintf(stderr, "fallback-stage=%d\n", ax_private_fallback_test_stage());
#endif
    if (value[0] != 'X') return 3;
    return 1;
  }
  if (strlen(value) != 64) return 4;
#ifndef _WIN32
  if (wipe_failed || wiped_hex != 1) return 7;
#endif
  return puts(value) < 0 ? 5 : 0;
}
