/* Actual ABI against the explicit no-identifier native adapter.
 * All supplied data are synthetic; this test must not read device identifiers. */
#include "archx.h"
#include <stdio.h>
#include <string.h>

#ifndef AX_TEST_OS_NAME
#error AX_TEST_OS_NAME is required
#endif
#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "limited native failed line %d: %s\n", __LINE__, #expr); return 1; } } while (0)

int main(void) {
  const char config[] = "{\"app_id\":\"limited-test\",\"pepper\":\"synthetic\","
    "\"rate_limit\":{\"capacity\":1,\"refill_per_sec\":0},"
    "\"match\":{\"mode\":\"threshold\",\"min_matches\":1,\"signals\":{\"ip\":\"required\"}}}";
  ax_core *core = ax_core_new(config, strlen(config));
  CHECK(core != NULL && ax_abi_version() == 1);
  char *json = NULL, *profile = NULL;
  size_t len = 0, profile_len = 0;
  CHECK(ax_collect(core, &json, &len) == AX_OK && json && strlen(json) == len);
  CHECK(strstr(json, "\"platform\":\"" AX_TEST_OS_NAME "\""));
  CHECK(!strstr(json, "\"readable\":true"));
  ax_buffer_free(json); json = NULL;
  CHECK(ax_collect_capabilities(core, &json, &len) == AX_OK && json);
  CHECK(strstr(json, "\"platform\":\"" AX_TEST_OS_NAME "\""));
  CHECK(strstr(json, "\"status\":\"unsupported\""));
  CHECK(!strstr(json, "\"status\":\"available\""));
  ax_buffer_free(json); json = NULL;
  CHECK(ax_identify(core, &json, &len) == AX_ERR_INTERNAL && json == NULL);
  CHECK(*ax_last_error());
  CHECK(ax_profile_with_ip(core, "192.0.2.1", &profile, &profile_len) == AX_OK && profile);
  CHECK(ax_compare(core, profile, profile_len, profile, profile_len, &json, &len) == AX_OK && json);
  CHECK(strstr(json, "\"result\":\"match\""));
  ax_buffer_free(json); ax_buffer_free(profile);
  CHECK(ax_check(core, "synthetic", 1, NULL, NULL) == AX_ALLOW);
  CHECK(ax_check(core, "synthetic", 1, NULL, NULL) == AX_DENY_RATE_LIMIT && !*ax_last_error());
  CHECK(ax_reset(core, "synthetic") == AX_OK);
  CHECK(ax_check(core, "synthetic", 1, NULL, NULL) == AX_ALLOW);
  ax_core_free(core);
  /* Default device-based comparison cannot claim a match with no signals. */
  const char default_config[] = "{\"app_id\":\"limited-test\",\"pepper\":\"synthetic\"}";
  core = ax_core_new(default_config, strlen(default_config));
  CHECK(core != NULL);
  profile = NULL; json = NULL;
  CHECK(ax_profile(core, &profile, &profile_len) == AX_OK && profile);
  CHECK(ax_compare(core, profile, profile_len, profile, profile_len, &json, &len) == AX_OK && json);
  CHECK(strstr(json, "\"result\":\"inconclusive\""));
  ax_buffer_free(json); ax_buffer_free(profile); ax_core_free(core);
  puts("limited native ABI and no-identifier adapter passed");
  return 0;
}
