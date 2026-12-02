/* Windows research fallback: protected per-user ACL and serialized creation.
 * The configured LOCALAPPDATA parent and same-user processes are trusted.
 * Not suitable for machine-wide, roaming, sandboxed or hostile-parent use. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <strsafe.h>
#include <stdlib.h>
#include <string.h>
#include "fallback_private.h"
#include "platform.h"
#include "sha256.h"

static int private_handle(HANDLE handle, PSID user, int directory) {
  BY_HANDLE_FILE_INFORMATION info;
  PSECURITY_DESCRIPTOR sd = NULL;
  PSID owner = NULL;
  PACL acl = NULL;
  SECURITY_DESCRIPTOR_CONTROL control;
  DWORD revision;
  int valid = 0;
  if (!GetFileInformationByHandle(handle, &info) ||
      (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
      (!!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != !!directory) ||
      (!directory && info.nNumberOfLinks != 1)) return 0;
  if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                      &owner, NULL, &acl, NULL, &sd) != ERROR_SUCCESS) return 0;
  if (!owner || !EqualSid(owner, user) || !acl || !IsValidAcl(acl) || acl->AceCount != 1 ||
      !GetSecurityDescriptorControl(sd, &control, &revision) || !(control & SE_DACL_PROTECTED)) goto done;
  void *item = NULL;
  if (!GetAce(acl, 0, &item) || !item) goto done;
  ACCESS_ALLOWED_ACE *ace = (ACCESS_ALLOWED_ACE *)item;
  if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags != 0 ||
      ace->Mask != FILE_ALL_ACCESS || ace->Header.AceSize < sizeof(ACCESS_ALLOWED_ACE) ||
      !IsValidSid(&ace->SidStart) || !EqualSid(&ace->SidStart, user)) goto done;
  valid = 1;
done:
  if (sd) LocalFree(sd);
  return valid;
}

int ax_private_fallback_id(char *out, size_t out_len) {
  HANDLE token = NULL, dir = INVALID_HANDLE_VALUE, lock = INVALID_HANDLE_VALUE, file = INVALID_HANDLE_VALUE;
  TOKEN_USER *user = NULL;
  LPWSTR sid_text = NULL;
  PSECURITY_DESCRIPTOR descriptor = NULL;
  wchar_t base[1024], dirname[1100], lockname[1150], filename[1150], sddl[1024];
  char hex[65];
  unsigned char random[32];
  DWORD required = 0, count = 0;
  OVERLAPPED overlap;
  int result = -1, locked = 0;
  memset(&overlap, 0, sizeof overlap);
  memset(random, 0, sizeof random);
  if (!out || out_len < sizeof hex) return -1;
  DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", base, (DWORD)(sizeof base / sizeof base[0]));
  if (length < 3 || length >= sizeof base / sizeof base[0] || base[1] != L':' ||
      (base[2] != L'\\' && base[2] != L'/')) goto done;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) goto done;
  GetTokenInformation(token, TokenUser, NULL, 0, &required);
  if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || !required) goto done;
  user = (TOKEN_USER *)malloc(required);
  if (!user || !GetTokenInformation(token, TokenUser, user, required, &required) ||
      !ConvertSidToStringSidW(user->User.Sid, &sid_text)) goto done;
  if (FAILED(StringCchPrintfW(sddl, sizeof sddl / sizeof sddl[0], L"O:%sD:P(A;;FA;;;%s)", sid_text, sid_text)) ||
      !ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, NULL)) goto done;
  SECURITY_ATTRIBUTES security = {sizeof security, descriptor, FALSE};
  if (FAILED(StringCchPrintfW(dirname, sizeof dirname / sizeof dirname[0], L"%s\\archx", base)) ||
      FAILED(StringCchPrintfW(lockname, sizeof lockname / sizeof lockname[0], L"%s\\lock", dirname)) ||
      FAILED(StringCchPrintfW(filename, sizeof filename / sizeof filename[0], L"%s\\device_id", dirname))) goto done;
  if (!CreateDirectoryW(dirname, &security) && GetLastError() != ERROR_ALREADY_EXISTS) goto done;
  dir = CreateFileW(dirname, READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (dir == INVALID_HANDLE_VALUE || !private_handle(dir, user->User.Sid, 1)) goto done;
  lock = CreateFileW(lockname, GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                     FILE_SHARE_READ | FILE_SHARE_WRITE, &security, OPEN_ALWAYS,
                     FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (lock == INVALID_HANDLE_VALUE || !private_handle(lock, user->User.Sid, 0)) goto done;
  if (!LockFileEx(lock, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &overlap)) goto done;
  locked = 1;
  file = CreateFileW(filename, GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                     FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                     FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (file == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND) {
    if (ax_platform_random(random, sizeof random) != 0) goto done;
    ax_hex_encode(random, sizeof random, hex);
    file = CreateFileW(filename, GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                       FILE_SHARE_READ | FILE_SHARE_WRITE, &security, CREATE_NEW,
                       FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE || !private_handle(file, user->User.Sid, 0) ||
        !WriteFile(file, hex, 64, &count, NULL) || count != 64 || !FlushFileBuffers(file)) goto done;
  } else {
    LARGE_INTEGER size;
    if (file == INVALID_HANDLE_VALUE || !private_handle(file, user->User.Sid, 0) ||
        !GetFileSizeEx(file, &size) || size.QuadPart != 64 ||
        !ReadFile(file, hex, 64, &count, NULL) || count != 64) goto done;
    hex[64] = '\0';
    for (size_t i = 0; i < 64; i++)
      if (!((hex[i] >= '0' && hex[i] <= '9') || (hex[i] >= 'a' && hex[i] <= 'f'))) goto done;
  }
  result = 0;
done:
  SecureZeroMemory(random, sizeof random);
  if (file != INVALID_HANDLE_VALUE && !CloseHandle(file)) result = -1;
  if (locked && !UnlockFileEx(lock, 0, 1, 0, &overlap)) result = -1;
  if (lock != INVALID_HANDLE_VALUE && !CloseHandle(lock)) result = -1;
  if (dir != INVALID_HANDLE_VALUE && !CloseHandle(dir)) result = -1;
  if (descriptor) LocalFree(descriptor);
  if (sid_text) LocalFree(sid_text);
  if (user) free(user);
  if (token && !CloseHandle(token)) result = -1;
  if (result == 0) memcpy(out, hex, sizeof hex);
  SecureZeroMemory(hex, sizeof hex);
  return result;
}
