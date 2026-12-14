// Copyright (c) 2026.  NetFoundry Inc
//
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// A failed provider configuration (library/ext_oidc.c): ext_oidc_client_start() marks the configuration as in
// progress, and a start after the configuration request failed must request it again rather than wait for it.

#include "catch2_includes.hpp"

#include <uv.h>

#include "ext_oidc.h"

namespace {

int config_failures;

void on_token(ext_oidc_client_t *, enum ext_oidc_status status, const void *) {
    if (status == EXT_OIDC_CONFIG_FAILED) {
        config_failures++;
    }
}

// runs the loop until `failures` configuration failures were reported, or a few seconds passed
bool run_until_failures(uv_loop_t *loop, int failures) {
    uint64_t deadline = uv_now(loop) + 5000;
    while (config_failures < failures && uv_now(loop) < deadline) {
        uv_run(loop, UV_RUN_NOWAIT);
        uv_sleep(1);
        uv_update_time(loop);
    }
    return config_failures >= failures;
}

} // namespace

TEST_CASE("ext-oidc: start configures the provider again after the configuration failed", "[ext-oidc][config]") {
    uv_loop_t loop;
    REQUIRE(uv_loop_init(&loop) == 0);

    ziti_jwt_signer cfg{};
    cfg.id = (char *) "signer";
    cfg.name = (char *) "signer";
    cfg.client_id = (char *) "client";
    cfg.provider_url = (char *) "http://127.0.0.1:1"; // nothing listens there: the configuration request fails
    cfg.target_token = ziti_target_token_access_token;

    ext_oidc_client_t clt{};
    REQUIRE(ext_oidc_client_init(&loop, &clt, &cfg) == 0);

    config_failures = 0;
    REQUIRE(ext_oidc_client_start(&clt, on_token) == 0);
    CHECK(run_until_failures(&loop, 1));
    CHECK(clt.config == nullptr);

    // a login started after the failure requests the configuration again, and so fails again,
    // instead of deferring to a configuration that will never arrive
    REQUIRE(ext_oidc_client_start(&clt, on_token) == 0);
    CHECK(run_until_failures(&loop, 2));

    ext_oidc_client_close(&clt, [](ext_oidc_client_t *) {});
    uv_run(&loop, UV_RUN_DEFAULT);
    CHECK(uv_loop_close(&loop) == 0);
}
