// Copyright (c) 2026. NetFoundry Inc.
// SPDX-License-Identifier: Apache-2.0

#include "catch2_includes.hpp"
#include "fake_controller.h"
#include "ext_oidc.h"
#include <json-c/json.h>

using namespace fake_controller;

namespace {
std::string form_value(const std::string &form, const std::string &key) {
    size_t start = 0;
    while (start < form.size()) {
        size_t end = form.find('&', start);
        if (end == std::string::npos) end = form.size();
        auto part = form.substr(start, end - start);
        if (part.starts_with(key + "=")) {
            std::string result;
            for (size_t i = key.size() + 1; i < part.size(); ++i) {
                if (part[i] == '%' && i + 2 < part.size()) {
                    result += static_cast<char>(std::strtol(part.substr(i + 1, 2).c_str(), nullptr, 16));
                    i += 2;
                } else result += part[i] == '+' ? ' ' : part[i];
            }
            return result;
        }
        start = end + 1;
    }
    return {};
}

struct CallbackFlow {
    FakeHttpServer provider{[](const std::string &, const std::string &) {
        return json_response("400 Bad Request", R"({"error":"invalid_grant"})");
    }};
    uv_loop_t loop{};
    ext_oidc_client_t client{};
    std::string url;
    bool failed = false;
    int browser = INVALID_SOCK;

    CallbackFlow() {
        REQUIRE(uv_loop_init(&loop) == 0);
        auto issuer = provider.url();
        ziti_jwt_signer cfg{};
        cfg.id = const_cast<char *>("test");
        cfg.name = const_cast<char *>("test");
        cfg.client_id = const_cast<char *>("public-client");
        cfg.provider_url = issuer.data();
        REQUIRE(ext_oidc_client_init(&loop, &client, &cfg) == 0);
        auto config = json_object_new_object();
        json_object_object_add(config, "authorization_endpoint", json_object_new_string((issuer + "/authorize").c_str()));
        json_object_object_add(config, "token_endpoint", json_object_new_string((issuer + "/token").c_str()));
        client.config = config;
        client.data = this;
        ext_oidc_client_set_link_cb(&client, [](ext_oidc_client_t *, const char *link, void *ctx) {
            static_cast<CallbackFlow *>(ctx)->url = link;
        }, this);
    }

    ~CallbackFlow() {
        if (browser != INVALID_SOCK) close_socket(browser);
        ext_oidc_client_close(&client, nullptr);
        uv_run(&loop, UV_RUN_DEFAULT);
        CHECK(uv_loop_close(&loop) == 0);
    }

    void start() {
        REQUIRE(ext_oidc_client_start(&client, [](ext_oidc_client_t *clt, ext_oidc_status status, const void *) {
            if (status == EXT_OIDC_TOKEN_FAILED) static_cast<CallbackFlow *>(clt->data)->failed = true;
        }) == 0);
    }

    int connect_to(int family) {
        int sock = static_cast<int>(::socket(family, SOCK_STREAM, 0));
        if (sock == INVALID_SOCK) return INVALID_SOCK;
        sockaddr_storage storage{};
        int len;
        if (family == AF_INET) {
            auto addr = reinterpret_cast<sockaddr_in *>(&storage);
            uv_ip4_addr("127.0.0.1", 20314, addr);
            len = sizeof(*addr);
        } else {
            auto addr = reinterpret_cast<sockaddr_in6 *>(&storage);
            uv_ip6_addr("::1", 20314, addr);
            len = sizeof(*addr);
        }
        if (::connect(sock, reinterpret_cast<sockaddr *>(&storage), len) != 0) {
            close_socket(sock);
            return INVALID_SOCK;
        }
        return sock;
    }

    void complete(int family) {
        browser = connect_to(family);
        REQUIRE(browser != INVALID_SOCK);
        auto query = url.substr(url.find('?') + 1);
        auto request = "GET /auth/callback?code=test-code&state=" + form_value(query, "state") +
                       " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        REQUIRE(send(browser, request.data(), static_cast<int>(request.size()), 0) == static_cast<int>(request.size()));
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!failed && std::chrono::steady_clock::now() < deadline) {
            uv_run(&loop, UV_RUN_NOWAIT);
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        REQUIRE(failed);
        REQUIRE(provider.count("/token") == 1);
        CHECK(form_value(provider.last_body("/token"), "redirect_uri") == form_value(query, "redirect_uri"));
        CHECK(form_value(provider.last_body("/token"), "code") == "test-code");
        CHECK_FALSE(form_value(provider.last_body("/token"), "code_verifier").empty());
    }
};
}

TEST_CASE("External callback uses the selected literal and matching listener", "[ext-oidc-loopback]") {
    CallbackFlow flow;
    int family = AF_INET6;
    std::string expected = "http://localhost:20314/auth/callback";
    SECTION("compatibility default") {}
    SECTION("IPv4 loopback") {
        flow.client.callback_address = ziti_ext_auth_callback_ipv4;
        family = AF_INET;
        expected = "http://127.0.0.1:20314/auth/callback";
    }
    SECTION("IPv6 loopback") {
        flow.client.callback_address = ziti_ext_auth_callback_ipv6;
        expected = "http://[::1]:20314/auth/callback";
    }
    flow.start();
    REQUIRE_FALSE(flow.url.empty());
    auto query = flow.url.substr(flow.url.find('?') + 1);
    CHECK(form_value(query, "redirect_uri") == expected);
    CHECK(form_value(query, "code_challenge_method") == "S256");
    CHECK_FALSE(form_value(query, "state").empty());
    // Reconfiguration is for subsequent flows; token exchange must retain the original URI.
    flow.client.callback_address = ziti_ext_auth_callback_ipv4;
    flow.complete(family);
}

TEST_CASE("Invalid callback selection does not launch a browser", "[ext-oidc-loopback]") {
    CallbackFlow flow;
    flow.client.callback_address = static_cast<ziti_ext_auth_callback_address>(99);
    flow.start();
    CHECK(flow.url.empty());
    CHECK(flow.failed);
    CHECK(flow.provider.count("/token") == 0);
}
