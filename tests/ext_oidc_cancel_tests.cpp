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
// The same held-back login shows where the login callback listens, before anything is accepted.

#include "catch2_includes.hpp"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <thread>
#include <vector>

#include <json-c/json.h>
#include <uv.h>

#if _WIN32
#include <ws2tcpip.h>
#define close_sock closesocket
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#define close_sock close
#endif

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

int links;
bool closed;

// A browser login on its own loop, started while every thread of the libuv pool is busy: its accept job stays queued
// until the test releases the pool.
struct held_login {
    uv_loop_t loop{};
    ext_oidc_client_t clt{};
    std::atomic<bool> release{false};
    std::atomic<int> started{0};
    std::vector<pool_blocker> blockers;
    bool loop_ready = false;
    bool client_ready = false;
    bool finished = false;

    // A failed REQUIRE returns early. Pool threads and libuv must be done with what the test owns by then:
    // close the client (which cancels its queued job), release the pool threads, let the loop report every job done.
    ~held_login() {
        if (finished || !loop_ready) return;
        if (client_ready) {
            ext_oidc_client_close(&clt, [](ext_oidc_client_t *) {});
        }
        release = true;
        uv_run(&loop, UV_RUN_DEFAULT);
        uv_loop_close(&loop);
    }

    void start() {
        links = 0;
        closed = false;
        REQUIRE(uv_loop_init(&loop) == 0);
        loop_ready = true;

        // every thread of the pool is busy, so the accept job of the login stays queued
        blockers.resize(pool_size());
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
        client_ready = true;

        // the discovery document, so that start goes straight to the browser login
        json_object *config = json_object_new_object();
        json_object_object_add(config, "authorization_endpoint", json_object_new_string("http://127.0.0.1:1/authorize"));
        json_object_object_add(config, "token_endpoint", json_object_new_string("http://127.0.0.1:1/token"));
        clt.config = config;

        ext_oidc_client_set_link_cb(&clt, [](ext_oidc_client_t *, const char *, void *) { links++; }, nullptr);
        REQUIRE(ext_oidc_client_start(&clt, [](ext_oidc_client_t *, enum ext_oidc_status, const void *) {}) == 0);
        REQUIRE(links == 1); // the browser would be sent to the IdP now
        REQUIRE(clt.request != nullptr);
    }

    void close() {
        REQUIRE(ext_oidc_client_close(&clt, [](ext_oidc_client_t *) { closed = true; }) == 0);
    }

    // the pool threads are free again: the cancelled job is reported done, and its request must be freed once
    void finish() {
        release = true;
        uv_run(&loop, UV_RUN_DEFAULT);
        finished = true;
        CHECK(uv_loop_close(&loop) == 0);
    }
};

// the port of the login callback url, http://localhost:20314/auth/callback
constexpr uint16_t callback_port = 20314;

// a connect is answered by the listen backlog: no accept is needed
bool connects(const sockaddr *addr, socklen_t len) {
    uv_os_sock_t s = socket(addr->sa_family, SOCK_STREAM, 0);
    if (s == (uv_os_sock_t) -1) return false;
    bool ok = connect(s, addr, len) == 0;
    close_sock(s);
    return ok;
}

bool has_ipv6_loopback() {
    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_addr = in6addr_loopback;
    uv_os_sock_t s = socket(AF_INET6, SOCK_STREAM, 0);
    if (s == (uv_os_sock_t) -1) return false;
    bool ok = bind(s, (const sockaddr *) &addr, sizeof(addr)) == 0;
    close_sock(s);
    return ok;
}

} // namespace

TEST_CASE("ext-oidc: closing the client while the login has not started its accept job", "[ext-oidc][cancel]") {
    held_login login;
    login.start();

    login.close();
    login.finish();

    CHECK(closed);
}

// The callback url names `localhost`, which a browser may take for either loopback address, whatever the host maps
// `localhost` to.
TEST_CASE("ext-oidc: the login callback listens on both loopback addresses", "[ext-oidc]") {
    held_login login;
    login.start();

    sockaddr_in v4{};
    v4.sin_family = AF_INET;
    v4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    v4.sin_port = htons(callback_port);
    CHECK(connects((const sockaddr *) &v4, sizeof(v4)));

    if (has_ipv6_loopback()) {
        sockaddr_in6 v6{};
        v6.sin6_family = AF_INET6;
        v6.sin6_addr = in6addr_loopback;
        v6.sin6_port = htons(callback_port);
        CHECK(connects((const sockaddr *) &v6, sizeof(v6)));
    } else {
        WARN("this host has no IPv6 loopback: only the IPv4 listener is checked");
    }

    login.close();
    login.finish();
}
