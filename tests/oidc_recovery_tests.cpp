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

// Reproduces the "restart fixes it" bug from
// https://openziti.discourse.group/t/zet-does-not-recover-after-prolonged-controller-network-outage-once-api-session-expires/5993
//
// oidc_client_refresh()/ext_oidc_client_refresh() are how ziti.c forces an
// OIDC token refresh (e.g. from ziti_re_auth() once connectivity looks like
// it may have returned). Before the fix, if a refresh request's underlying
// TCP connection died silently (no FIN/RST - the common shape of a real
// network partition, as opposed to the RST-on-connect a local dead listener
// produces), clt->refresh_req stayed permanently non-NULL: the request's
// resp_cb/oidc_refresh_cb would never fire on its own, so
// oidc_client_refresh's `if (clt->refresh_req)` guard returned UV_EALREADY
// forever, and refresh_time_cb's identical guard silently no-op'd forever -
// no matter how many times ziti.c called force_refresh afterward. Only a
// process restart (fresh clt->refresh_req = NULL) ever recovered.
//
// This test drives library/oidc.c's oidc_client_t directly (bypassing the
// full discovery/login/PKCE dance - oidc_client_refresh only needs
// clt->config's token_endpoint and clt->refresh_token to be set) against a
// local fake token endpoint that can "hang" a connection open without ever
// responding or closing it, then switch to actually serving a token
// response - modeling a silent network partition healing.

#include "catch2_includes.hpp"
#include <catch2/generators/catch_generators.hpp>

#include "ext_oidc.h"
#include "oidc.h"
#include <tlsuv/tlsuv.h>

#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#if _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
static constexpr int INVALID_SOCK = (int) INVALID_SOCKET;
#define CLOSESOCK closesocket
#define SHUT_SEND SD_SEND
#define SHUT_BOTH SD_BOTH
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
static constexpr int INVALID_SOCK = -1;
#define CLOSESOCK close
#define SHUT_BOTH SHUT_RDWR
#define SHUT_SEND SHUT_WR
#endif

namespace {

// Three dot-separated base64url(no padding) segments; zt_jwt_parse only
// requires the header/payload segments to be valid base64url JSON with the
// payload carrying a string "iss" (and, if present, an integer "exp") - the
// signature segment is never decoded or verified.
constexpr const char *FAKE_REFRESH_TOKEN =
    "eyJhbGciOiJub25lIn0.eyJpc3MiOiJ0ZXN0IiwiZXhwIjo0MDAwMDAwMDAwfQ.sig";
constexpr const char *FAKE_ACCESS_TOKEN_1 =
    "eyJhbGciOiJub25lIn0.eyJpc3MiOiJ0ZXN0IiwiZXhwIjo0MDAwMDAwMDAxfQ.sig";
constexpr const char *FAKE_ACCESS_TOKEN_2 =
    "eyJhbGciOiJub25lIn0.eyJpc3MiOiJ0ZXN0IiwiZXhwIjo0MDAwMDAwMDAyfQ.sig";

// A local token endpoint that can either "hang" an accepted connection -
// never read from it, never write to it, never close it, modeling a network
// partition that drops packets silently rather than resetting the
// connection - or serve a real 200 JSON token response. Runs entirely on
// background threads, independent of the test's uv_loop.
class FakeTokenEndpoint {
public:
    std::atomic<bool> hang{true};
    uint16_t port{};

    void setBody(const std::string &body) {
        std::lock_guard<std::mutex> lock(mu_);
        body_ = body;
    }

    // headers and body of the last request that got a response
    std::string lastRequest() {
        std::lock_guard<std::mutex> lock(mu_);
        return last_request_;
    }

    FakeTokenEndpoint() {
#if _WIN32
        WSADATA wsaData;
        WSAStartup(MAKEWORD(2, 2), &wsaData);
#endif
        listen_fd_ = (int) ::socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, (const char *) &one, sizeof(one));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        REQUIRE(::bind(listen_fd_, (sockaddr *) &addr, sizeof(addr)) == 0);

        socklen_t len = sizeof(addr);
        REQUIRE(getsockname(listen_fd_, (sockaddr *) &addr, &len) == 0);
        port = ntohs(addr.sin_port);

        listen(listen_fd_, 16);
        accept_thread_ = std::thread([this] { acceptLoop(); });
    }

    ~FakeTokenEndpoint() {
        stop_ = true;
        shutdown(listen_fd_, SHUT_BOTH);
        CLOSESOCK(listen_fd_);
        if (accept_thread_.joinable()) accept_thread_.join();

        // hung connections are never closed during the test (that's the
        // point - no FIN/RST ever arrives); clean them up now.
        std::lock_guard<std::mutex> lock(mu_);
        for (int fd: hungFds_) CLOSESOCK(fd);
#if _WIN32
        WSACleanup();
#endif
    }

private:
    void acceptLoop() {
        while (!stop_) {
            int client = (int) accept(listen_fd_, nullptr, nullptr);
            if (client == INVALID_SOCK) {
                if (stop_) return;
                continue;
            }
            if (hang.load()) {
                std::lock_guard<std::mutex> lock(mu_);
                hungFds_.push_back(client);
                continue;
            }
            std::thread([this, client] { serveAlive(client); }).detach();
        }
    }

    void serveAlive(int client) {
        // Read headers, then drain exactly Content-Length bytes of body -
        // the refresh POST always carries a form-encoded body. Leaving any
        // of it unread in the socket's receive buffer and then closing is
        // a well-known way to get an abortive close (RST) on Windows
        // instead of a graceful FIN, which can discard the response we
        // already handed to send() - POSIX stacks are far more forgiving
        // of this shortcut, which is why skipping this only broke Windows.
        char buf[4096];
        std::string received;
        size_t headerEnd;
        while ((headerEnd = received.find("\r\n\r\n")) == std::string::npos) {
            ssize_t n = recv(client, buf, sizeof(buf), 0);
            if (n <= 0) { CLOSESOCK(client); return; }
            received.append(buf, n);
        }

        size_t contentLength = 0;
        size_t clPos = received.find("Content-Length:");
        if (clPos != std::string::npos && clPos < headerEnd) {
            contentLength = (size_t) std::strtoul(received.c_str() + clPos + strlen("Content-Length:"), nullptr, 10);
        }
        size_t bodySoFar = received.size() - (headerEnd + 4);
        while (bodySoFar < contentLength) {
            ssize_t n = recv(client, buf, sizeof(buf), 0);
            if (n <= 0) { CLOSESOCK(client); return; }
            received.append(buf, n);
            bodySoFar += (size_t) n;
        }

        std::string body;
        {
            std::lock_guard<std::mutex> lock(mu_);
            body = body_;
            last_request_ = received;
        }
        std::string resp = "HTTP/1.1 200 OK\r\n"
                            "Content-Type: application/json\r\n"
                            "Content-Length: " + std::to_string(body.size()) + "\r\n"
                            "Connection: close\r\n\r\n" + body;
        send(client, resp.data(), resp.size(), 0);
        // Closing right after send() risks the OS discarding the just-sent
        // bytes with an abortive close instead of flushing them - shutdown()
        // the write side first so the client is guaranteed to see the
        // response before the FIN.
        shutdown(client, SHUT_SEND);
        CLOSESOCK(client);
    }

    int listen_fd_{};
    std::atomic<bool> stop_{false};
    std::thread accept_thread_;
    std::mutex mu_;
    std::vector<int> hungFds_;
    std::string last_request_;
    std::string body_ = std::string("{\"access_token\":\"") + FAKE_ACCESS_TOKEN_2 +
                        "\",\"refresh_token\":\"" + FAKE_REFRESH_TOKEN + "\"}";
};

struct RefreshResult {
    bool called = false;
    enum oidc_status status{};
    std::string token;
};

struct ExtResult {
    int calls = 0;
    enum ext_oidc_status status{};
    std::string token;
};

void ext_result_cb(ext_oidc_client_t *c, enum ext_oidc_status status, const void *data) {
    auto *r = (ExtResult *) c->data;
    r->calls++;
    r->status = status;
    if (status == EXT_OIDC_TOKEN_OK && data) r->token = (const char *) data;
}

void init_ext_client(uv_loop_t *loop, ext_oidc_client_t *clt, const std::string &provider_url, ExtResult *result) {
    ziti_jwt_signer signer{};
    signer.id = (char *) "test-signer";
    signer.name = (char *) "test-signer";
    signer.client_id = (char *) "test-client";
    signer.provider_url = (char *) provider_url.c_str();
    REQUIRE(ext_oidc_client_init(loop, clt, &signer) == 0);
    clt->data = result;
    clt->token_cb = ext_result_cb;
}

// the state of an external OIDC client after a login: the token endpoint is known and a refresh_token is in hand
void set_logged_in(ext_oidc_client_t *clt, const FakeTokenEndpoint &server) {
    std::string tokenUrl = "http://127.0.0.1:" + std::to_string(server.port) + "/token";
    json_object *cfg = json_object_new_object();
    json_object_object_add(cfg, "token_endpoint", json_object_new_string(tokenUrl.c_str()));
    clt->config = cfg;
    json_object *tokens = json_object_new_object();
    json_object_object_add(tokens, "access_token", json_object_new_string(FAKE_ACCESS_TOKEN_1));
    json_object_object_add(tokens, "refresh_token", json_object_new_string(FAKE_REFRESH_TOKEN));
    clt->tokens = tokens;
}

void run_until_calls(uv_loop_t *loop, const ExtResult &result, int calls) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (result.calls < calls && std::chrono::steady_clock::now() < deadline) {
        uv_run(loop, UV_RUN_NOWAIT);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
}

void close_ext_client(uv_loop_t *loop, ext_oidc_client_t *clt) {
    ext_oidc_client_close(clt, [](ext_oidc_client_t *) {});
    for (int i = 0; i < 10 && uv_run(loop, UV_RUN_ONCE) != 0; i++) {}
    uv_loop_delete(loop);
}

} // namespace

TEST_CASE("oidc-refresh-recovers-after-silent-connection-death", "[oidc]") {
    FakeTokenEndpoint server;

    uv_loop_t *loop = uv_loop_new();
    tls_context *tls = default_tls_context();

    oidc_client_t clt{};
    // Provider URL is never actually dialed by the refresh path - refresh
    // always retargets clt->http at clt->config's token_endpoint - so it
    // just needs to parse as a URL.
    REQUIRE(oidc_client_init(loop, &clt, "http://127.0.0.1:1/oidc", tls) == 0);

    RefreshResult result;
    clt.data = &result;
    clt.token_cb = [](oidc_client_t *c, enum oidc_status status, const void *data) {
        auto *r = (RefreshResult *) c->data;
        r->called = true;
        r->status = status;
        if (status == OIDC_TOKEN_OK && data) r->token = zt_credentials_token((const ziti_credential_t *) data);
    };

    // Skip discovery/login entirely: hand-populate exactly what
    // oidc_client_refresh/refresh_time_cb read - config's token_endpoint,
    // and a refresh_token that isn't expired.
    std::string tokenUrl = "http://127.0.0.1:" + std::to_string(server.port) + "/token";
    json_object *cfg = json_object_new_object();
    json_object_object_add(cfg, "token_endpoint", json_object_new_string(tokenUrl.c_str()));
    clt.config = cfg;
    REQUIRE(zt_jwt_parse(FAKE_REFRESH_TOKEN, &clt.refresh_token) == 0);
    REQUIRE(zt_jwt_parse(FAKE_ACCESS_TOKEN_1, &clt.current) == 0);

    // 1) First refresh attempt: the server accepts the connection and then
    // just sits on it - no response, no close. This is what a refresh
    // request looks like mid-network-partition.
    REQUIRE(oidc_client_refresh(&clt) == 0);
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (std::chrono::steady_clock::now() < deadline) {
        uv_run(loop, UV_RUN_NOWAIT);
    }
    CHECK_FALSE(result.called); // still hung - nothing has responded yet
    REQUIRE(clt.refresh_req != nullptr); // confirms the scenario: a request really is stuck in flight

    // 2) Network "heals": the endpoint starts responding, and something
    // upstream (in production, ziti.c's ziti_re_auth/force_refresh) asks
    // for another refresh - exactly what happens every services-refresh
    // interval after an outage. Before the fix, oidc_client_refresh saw
    // clt->refresh_req still set (from the still-hung first attempt) and
    // returned UV_EALREADY without ever issuing a new request, so `result`
    // would never be populated no matter how long the loop ran.
    server.hang = false;
    int rc = oidc_client_refresh(&clt);

    deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!result.called && std::chrono::steady_clock::now() < deadline) {
        uv_run(loop, UV_RUN_NOWAIT);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    CHECK(rc == 0);
    REQUIRE(result.called);
    CHECK(result.status == OIDC_TOKEN_OK);
    CHECK(result.token == FAKE_ACCESS_TOKEN_2);

    oidc_client_close(&clt, [](oidc_client_t *) {});
    for (int i = 0; i < 10 && uv_run(loop, UV_RUN_ONCE) != 0; i++) {}
    // uv_loop_close() only tears down the loop's internal resources - the
    // uv_loop_t itself was heap-allocated by uv_loop_new() and needs
    // uv_loop_delete() (close + free) or it leaks, which LeakSanitizer
    // catches even on an otherwise fully-passing run.
    uv_loop_delete(loop);
    tls->free_ctx(tls);
}

TEST_CASE("ext-oidc-refresh-keeps-the-refresh-token-that-the-response-omits", "[oidc]") {
    FakeTokenEndpoint server;
    server.hang = false;
    server.setBody(std::string("{\"access_token\":\"") + FAKE_ACCESS_TOKEN_2 + "\"}");

    uv_loop_t *loop = uv_loop_new();
    ext_oidc_client_t clt{};
    ExtResult result;
    init_ext_client(loop, &clt, "http://127.0.0.1:1/oidc", &result);
    set_logged_in(&clt, server);

    REQUIRE(ext_oidc_client_refresh(&clt) == 0);
    run_until_calls(loop, result, 1);

    REQUIRE(result.calls == 1);
    CHECK(result.status == EXT_OIDC_TOKEN_OK);
    CHECK(result.token == FAKE_ACCESS_TOKEN_2);
    json_object *refresh_token = json_object_object_get((json_object *) clt.tokens, "refresh_token");
    REQUIRE(refresh_token != nullptr);
    CHECK(std::string(json_object_get_string(refresh_token)) == FAKE_REFRESH_TOKEN);
    // the next refresh is scheduled
    CHECK(uv_is_active((uv_handle_t *) clt.timer));

    close_ext_client(loop, &clt);
}

// Re-authentication refreshes the external clients, also one that waits for the app to start its login: it has no
// callback yet to report to.
TEST_CASE("ext-oidc-refresh-of-a-client-that-was-not-started", "[oidc]") {
    uv_loop_t *loop = uv_loop_new();
    ext_oidc_client_t clt{};
    ExtResult result;
    init_ext_client(loop, &clt, "http://127.0.0.1:1/oidc", &result);
    clt.token_cb = nullptr;

    CHECK(ext_oidc_client_refresh(&clt) == UV_EINVAL);
    CHECK_FALSE(uv_is_active((uv_handle_t *) clt.timer));

    close_ext_client(loop, &clt);
}

// The external OIDC client is a public client (RFC 6749 section 2.1): it has no client secret and identifies itself
// with client_id in the form. A provider may reject a public client that sends client credentials in a header.
TEST_CASE("ext-oidc-refresh-request-identifies-the-client-in-the-form-only", "[oidc]") {
    FakeTokenEndpoint server;
    server.hang = false;

    uv_loop_t *loop = uv_loop_new();
    ext_oidc_client_t clt{};
    ExtResult result;
    init_ext_client(loop, &clt, "http://127.0.0.1:1/oidc", &result);
    set_logged_in(&clt, server);

    REQUIRE(ext_oidc_client_refresh(&clt) == 0);
    run_until_calls(loop, result, 1);
    REQUIRE(result.calls == 1);
    CHECK(result.status == EXT_OIDC_TOKEN_OK);

    std::string request = server.lastRequest();
    std::string lower = request;
    for (char &ch: lower) ch = (char) std::tolower((unsigned char) ch);
    CHECK(lower.find("authorization:") == std::string::npos);
    CHECK(request.find("client_id=test-client") != std::string::npos);
    CHECK(request.find("grant_type=refresh_token") != std::string::npos);

    close_ext_client(loop, &clt);
}

// A refresh answered with a success status but no tokens to read (the body is not JSON, or JSON that is not an object)
// got the client no token, and the provider did not reject the refresh token either: the refresh is tried again, as
// after a transport error. It used to drop the tokens and restart the login, which sends the user back to the provider
// to sign in; JSON that is not an object even took the place of the stored tokens and failed the authentication.
TEST_CASE("ext-oidc-refresh-retries-a-success-status-without-tokens", "[oidc]") {
    const std::string body = GENERATE(std::string("not json"), std::string("[]"), std::string(R"("ok")"));
    CAPTURE(body);
    FakeTokenEndpoint server;
    server.hang = false;
    server.setBody(body);

    uv_loop_t *loop = uv_loop_new();
    ext_oidc_client_t clt{};
    ExtResult result;
    init_ext_client(loop, &clt, "http://127.0.0.1:1/oidc", &result);
    set_logged_in(&clt, server);

    REQUIRE(ext_oidc_client_refresh(&clt) == 0);
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (clt.refresh_failures == 0 && result.calls == 0 && std::chrono::steady_clock::now() < deadline) {
        uv_run(loop, UV_RUN_NOWAIT);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    CHECK(result.calls == 0);   // the login was not restarted
    CHECK(clt.refresh_failures == 1);
    CHECK(uv_is_active((uv_handle_t *) clt.timer));   // the next refresh is scheduled

    close_ext_client(loop, &clt);
}

TEST_CASE("ext-oidc-start-requests-the-configuration-again-after-a-failure", "[oidc]") {
    // a configuration without endpoints is a failure
    FakeTokenEndpoint server;
    server.hang = false;
    server.setBody("{}");

    uv_loop_t *loop = uv_loop_new();
    ext_oidc_client_t clt{};
    ExtResult result;
    init_ext_client(loop, &clt, "http://127.0.0.1:" + std::to_string(server.port), &result);

    REQUIRE(ext_oidc_client_start(&clt, ext_result_cb) == 0);
    run_until_calls(loop, result, 1);
    REQUIRE(result.calls == 1);
    CHECK(result.status == EXT_OIDC_CONFIG_FAILED);

    REQUIRE(ext_oidc_client_start(&clt, ext_result_cb) == 0);
    run_until_calls(loop, result, 2);
    CHECK(result.calls == 2);
    CHECK(result.status == EXT_OIDC_CONFIG_FAILED);

    close_ext_client(loop, &clt);
}

// A closed client starts no request (tlsuv #441): a start that has to fetch the configuration first fails it at once,
// and leaves no configuration in flight that the next start would wait for.
TEST_CASE("ext-oidc-start-on-a-closed-client-fails-the-configuration-at-once", "[ext-oidc][cancel]") {
    uv_loop_t *loop = uv_loop_new();
    ext_oidc_client_t clt{};
    ExtResult result;
    init_ext_client(loop, &clt, "http://127.0.0.1:1", &result);
    REQUIRE(ext_oidc_client_close(&clt, [](ext_oidc_client_t *) {}) == 0);

    ext_oidc_client_start(&clt, ext_result_cb);

    CHECK(result.calls == 1);
    CHECK(result.status == EXT_OIDC_CONFIG_FAILED);
    CHECK(clt.config == nullptr);
    close_ext_client(loop, &clt);
}
