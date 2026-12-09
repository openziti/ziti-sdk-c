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

// Cancelling an external (browser) login (library/ext_oidc.c): the accept job of the login is a libuv work request,
// and a cancel that gets to it before a pool thread picks it up still has the done callback run with UV_ECANCELED.
// The request must be freed by that callback and only by it.

#include "catch2_includes.hpp"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <thread>
#include <vector>

#include <json-c/json.h>
#include <uv.h>

#include "ext_oidc.h"

namespace {

// occupies one thread of the libuv pool until released
struct pool_blocker {
    uv_work_t work;
    std::atomic<bool> *release;
    std::atomic<int> *started;
};

void block_pool_thread(uv_work_t *w) {
    auto *b = (pool_blocker *) w->data;
    b->started->fetch_add(1);
    while (!b->release->load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}

void blocker_done(uv_work_t *, int) {}

size_t pool_size() {
    const char *env = getenv("UV_THREADPOOL_SIZE");
    int n = env ? atoi(env) : 4;
    return (size_t) (n < 1 ? 1 : n > 1024 ? 1024 : n);
}

} // namespace

TEST_CASE("ext-oidc: closing the client while the login has not started its accept job", "[ext-oidc][cancel]") {
    uv_loop_t loop;
    REQUIRE(uv_loop_init(&loop) == 0);

    std::atomic<bool> release{false};
    std::atomic<int> started{0};
    std::vector<pool_blocker> blockers(pool_size());

    ext_oidc_client_t clt{};

    // A failed REQUIRE below returns early. Pool threads and libuv must be done with what this function owns by then:
    // close the client (which cancels its queued job), release the pool threads, let the loop report every job done.
    struct cleanup {
        uv_loop_t &loop;
        std::atomic<bool> &release;
        ext_oidc_client_t &clt;
        bool client_ready = false;
        bool armed = true; // the test disarms it once it has drained and closed the loop itself

        ~cleanup() {
            if (!armed) return;
            if (client_ready) {
                ext_oidc_client_close(&clt, [](ext_oidc_client_t *) {});
            }
            release = true;
            uv_run(&loop, UV_RUN_DEFAULT);
            uv_loop_close(&loop);
        }
    } guard{loop, release, clt};

    // every thread of the pool is busy, so the accept job of the login stays queued
    for (auto &b: blockers) {
        b.release = &release;
        b.started = &started;
        b.work.data = &b;
        REQUIRE(uv_queue_work(&loop, &b.work, block_pool_thread, blocker_done) == 0);
    }
    while (started.load() < (int) blockers.size()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    ziti_jwt_signer cfg{};
    cfg.id = (char *) "signer";
    cfg.name = (char *) "signer";
    cfg.client_id = (char *) "client";
    cfg.provider_url = (char *) "http://127.0.0.1:1";
    cfg.target_token = ziti_target_token_access_token;

    REQUIRE(ext_oidc_client_init(&loop, &clt, &cfg) == 0);
    guard.client_ready = true;

    // the discovery document, so that start goes straight to the browser login
    json_object *config = json_object_new_object();
    json_object_object_add(config, "authorization_endpoint", json_object_new_string("http://127.0.0.1:1/authorize"));
    json_object_object_add(config, "token_endpoint", json_object_new_string("http://127.0.0.1:1/token"));
    clt.config = config;

    static int links;
    links = 0;
    ext_oidc_client_set_link_cb(&clt, [](ext_oidc_client_t *, const char *, void *) { links++; }, nullptr);

    REQUIRE(ext_oidc_client_start(&clt, [](ext_oidc_client_t *, enum ext_oidc_status, const void *) {}) == 0);
    REQUIRE(links == 1); // the browser would be sent to the IdP now
    REQUIRE(clt.request != nullptr);

    static bool closed;
    closed = false;
    REQUIRE(ext_oidc_client_close(&clt, [](ext_oidc_client_t *) { closed = true; }) == 0);

    // the pool threads are free again: the cancelled job is reported done, and its request must be freed once
    release = true;
    uv_run(&loop, UV_RUN_DEFAULT);

    CHECK(closed);
    CHECK(uv_loop_close(&loop) == 0);
    guard.armed = false;
}
