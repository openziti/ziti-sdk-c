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
    uv_os_sock_t browser = INVALID_SOCK;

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

    uv_os_sock_t connect_to(const char *host, int port) {
        sockaddr_storage storage{};
        int len;
        auto in4 = reinterpret_cast<sockaddr_in *>(&storage);
        auto in6 = reinterpret_cast<sockaddr_in6 *>(&storage);
        if (uv_ip4_addr(host, port, in4) == 0) {
            len = sizeof(*in4);
        } else {
            REQUIRE(uv_ip6_addr(host, port, in6) == 0);
            len = sizeof(*in6);
        }
        uv_os_sock_t sock = ::socket(storage.ss_family, SOCK_STREAM, 0);
        if (sock == INVALID_SOCK) return INVALID_SOCK;
        if (::connect(sock, reinterpret_cast<sockaddr *>(&storage), len) != 0) {
            close_socket(sock);
            return INVALID_SOCK;
        }
        return sock;
    }

    void complete(const char *host, int port, const std::string &path) {
        browser = connect_to(host, port);
        REQUIRE(browser != INVALID_SOCK);
        auto query = url.substr(url.find('?') + 1);
        auto request = "GET " + path + "?code=test-code&state=" + form_value(query, "state") +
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

TEST_CASE("External callback sends the configured URI and listens on its address", "[ext-oidc-loopback]") {
    CallbackFlow flow;
    const char *configured = nullptr;
    std::string uri = "http://localhost:20314/auth/callback";
    const char *host = "::1";
    int port = 20314;
    std::string path = "/auth/callback";
    SECTION("compatibility default") {}
    SECTION("IPv4 loopback with custom port and path") {
        configured = "http://127.0.0.1:20317/oidc/cb";
        host = "127.0.0.1";
        port = 20317;
        path = "/oidc/cb";
    }
    SECTION("IPv6 loopback") {
        configured = "http://[::1]:20318/auth/callback";
        port = 20318;
    }
    if (configured) {
        uri = configured;
        flow.client.redirect_uri = configured;
    }
    flow.start();
    REQUIRE_FALSE(flow.url.empty());
    auto query = flow.url.substr(flow.url.find('?') + 1);
    CHECK(form_value(query, "redirect_uri") == uri);
    CHECK(form_value(query, "code_challenge_method") == "S256");
    CHECK_FALSE(form_value(query, "state").empty());
    // Reconfiguration is for subsequent flows; token exchange must retain the original URI.
    flow.client.redirect_uri = "http://127.0.0.1:20319/other";
    flow.complete(host, port, path);
}

TEST_CASE("Redirect URI accepts only loopback http with explicit port and path", "[ext-oidc-loopback]") {
    sockaddr_storage addr{};
    socklen_t len = 0;

    for (auto uri : {"http://localhost:20314/auth/callback",
                     "http://127.0.0.1:8080/cb",
                     "http://127.255.0.9:1/x",
                     "http://[::1]:20314/auth/callback"}) {
        INFO(uri);
        CHECK(ext_oidc_redirect_addr(uri, &addr, &len) == 0);
    }

    REQUIRE(ext_oidc_redirect_addr("http://127.0.0.9:4321/cb", &addr, &len) == 0);
    REQUIRE(addr.ss_family == AF_INET);
    CHECK(len == sizeof(sockaddr_in));
    CHECK(ntohs(reinterpret_cast<sockaddr_in *>(&addr)->sin_port) == 4321);
    char ip[INET6_ADDRSTRLEN];
    uv_ip4_name(reinterpret_cast<sockaddr_in *>(&addr), ip, sizeof(ip));
    CHECK(std::string(ip) == "127.0.0.9");

    REQUIRE(ext_oidc_redirect_addr("http://localhost:20314/auth/callback", &addr, &len) == 0);
    CHECK(addr.ss_family == AF_INET6);

    CHECK(ext_oidc_redirect_addr(nullptr, &addr, &len) != 0);
    for (auto uri : {"https://127.0.0.1:20314/cb",
                     "http://example.com:20314/cb",
                     "http://10.0.0.1:20314/cb",
                     "http://128.0.0.1:20314/cb",
                     "http://127.1:20314/cb",
                     "http://[::2]:20314/cb",
                     "http://[::1%25lo]:20314/cb",
                     "http://[127.0.0.1]:20314/cb",
                     "http://::1:20314/cb",
                     "http://localhost/cb",
                     "http://localhost:0/cb",
                     "http://localhost:70000/cb",
                     "http://localhost:20314",
                     "http://user@localhost:20314/cb",
                     "http://localhost:20314/cb#frag",
                     "http://localhost:+20314/cb",
                     "http://localhost: 20314/cb",
                     "localhost:20314/cb"}) {
        INFO(uri);
        CHECK(ext_oidc_redirect_addr(uri, &addr, &len) != 0);
    }
}
