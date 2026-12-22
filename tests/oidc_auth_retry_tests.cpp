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
//
// Covers the "identity was just enrolled" failure mode: on an HA controller the
// new identity may not have replicated to the node the SDK reached yet, so the
// OIDC authorize/login leg rejects perfectly good credentials with 401/403/404.
//
// Before the fix, every failure in the auth chain funneled through
// failed_auth_req() straight to OIDC_TOKEN_FAILED -> ZitiAuthStateUnauthenticated
// -> ztx_set_unauthenticated(), which schedules no retry. On a first-ever
// authentication there is no services-refresh timer running either (that is only
// armed once auth succeeds), so the context stayed unauthenticated until the
// process restarted. library/oidc.c now treats such a failure as temporary for a
// bounded window (clt->auth_retry_window), retrying the whole flow with
// full-jitter backoff and staying silent - no auth_cb, so no session teardown or
// event churn - until either the flow succeeds or the window closes.
//
// Like tests/oidc_recovery_tests.cpp, these tests drive library/oidc.c's
// oidc_client_t directly against a local fake HTTP endpoint. Discovery is skipped
// by hand-populating clt.config's authorization_endpoint/token_endpoint, which is
// all oidc_client_start() reads. There is no HTTP-mocking seam in this codebase -
// every "mock" here is a real loopback socket server.

#include "catch2_includes.hpp"
#include <catch2/generators/catch_generators.hpp>

#include "oidc.h"
#include "auth_method.h"
#include "internal_model.h"
#include "totp_jwt.h"
#include <ziti/model_collections.h>
#include <tlsuv/tlsuv.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <limits>
#include <cstring>
#include <deque>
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

// Three dot-separated base64url(no padding) segments; zt_jwt_parse only requires
// the payload to be valid base64url JSON carrying a string "iss" (and an integer
// "exp" if present). The signature segment is never decoded or verified.
// exp = 4000000000 is the year 2096, so these never look expired.
// A self-signed throwaway, only ever handed to tls->load_cert() so that
// auth_cb() picks the /oidc/login/cert leg. tlsuv's set_own_cert does not check
// that the key matches, and the fake endpoint is plain HTTP, so no handshake
// ever uses either one.
constexpr const char *FAKE_CERT_PEM =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDITCCAgmgAwIBAgIUJw0OAtVUYQKY4TxnlYH1sFAYvFQwDQYJKoZIhvcNAQEL\n"
    "BQAwHzEdMBsGA1UEAwwUb2lkYy1hdXRoLXJldHJ5LXRlc3QwIBcNMjYwODMxMTgx\n"
    "NjUxWhgPMjEyNjA4MDcxODE2NTFaMB8xHTAbBgNVBAMMFG9pZGMtYXV0aC1yZXRy\n"
    "eS10ZXN0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArnqNzs1mOV1N\n"
    "MWA5WJKr/oEi4IBACmVICKyMuvQ0Zd/80A7q7dzg8P57iVc2FNUGKqcwFwnTe8yW\n"
    "Hd7Ojs60voGi7TQZ09Ss0FJSEIJF+TP2C3Mjpol1lmChq52aIoMAg1kNPYHAChSq\n"
    "48A33yiBjqHgux/7cqrC30EJuzsEEBxH0AEbtuPaQEmvPQyA/ptwmvjHYOWRh3gC\n"
    "J9MbjG8CUJ3c1erJOW7RCHoO+SQzcn8JKWsr27nPE5DqIvsGXG71+o4AskNghW8u\n"
    "65A56UaEL7t2KxNZVuB1M5QiUUxMtlej+8Bt8bUZwJnhBXqn+iNO2nzz8VFuKCKW\n"
    "FKSUP6FjDQIDAQABo1MwUTAdBgNVHQ4EFgQU+5IiErKluU8fFwavCC7xjN6VJMgw\n"
    "HwYDVR0jBBgwFoAU+5IiErKluU8fFwavCC7xjN6VJMgwDwYDVR0TAQH/BAUwAwEB\n"
    "/zANBgkqhkiG9w0BAQsFAAOCAQEAixyiJVX+gyoOOsownVmlo9Th5vhMPZ1Sq2Ge\n"
    "0pnlTpNpk8ou9PhpXyl46W5xFZBfRH0HoNsyw27BGv6Ps0m1CvL6pQoJHRlSpAPm\n"
    "DcqzmKH4VvDO47r7JMDrBsiB+YEntLoWgon7W01smIhJKn5ZB8coV0ulscXhnzJc\n"
    "5wlnsCfZAQmtp8BuJ3aJUgu2QSPWT4uv81ZFBbcVjH2l3AwYyvsu4/oa7KcSnBeG\n"
    "DVX4mtO9t3Q8Kcjn5x4TmIUTMNIKRhuZZZobZmovjZrhUpLFYjiB4YV27RJoTJYk\n"
    "VlqVlwrkug/0QtSR4Z0oVjjslpjlpjCjYzTa94qY6sBawZqNGw==\n"
    "-----END CERTIFICATE-----\n";

constexpr const char *FAKE_JWT =
    "eyJhbGciOiJub25lIn0.eyJpc3MiOiJ0ZXN0IiwiZXhwIjo0MDAwMDAwMDAwfQ.sig";

// oidc.c's auth chain, and the fake response each leg needs to advance:
//   POST authorization_endpoint  -> 302 Location: ...?authRequestID=..  (auth_cb)
//   POST /oidc/login/ext-jwt     -> 302 Location: <path>                (login_cb)
//   GET  <that path>             -> 302 Location: ...?code=..           (code_cb)
//   POST token_endpoint          -> 200 {access_token, refresh_token}   (token_cb)
constexpr const char *AUTHORIZE_PATH = "/authorize";
constexpr const char *LOGIN_JWT_PATH = "/oidc/login/ext-jwt";
constexpr const char *LOGIN_CERT_PATH = "/oidc/login/cert";
constexpr const char *CODE_PATH = "/oidc/redirect";
constexpr const char *TOKEN_PATH = "/token";
// where oidc_client_configure() asks for the endpoints (only the auth method does, TestClient skips it)
constexpr const char *DISCOVERY_PATH = "/oidc/.well-known/openid-configuration";

// A local OIDC-ish endpoint. The authorize leg serves a scripted queue of HTTP
// statuses (so a test can say "fail with 401 twice, then let the flow through");
// once the queue is drained it answers with the redirect that advances the flow.
// One thread per connection, independent of the test's uv_loop.
class FakeOidcEndpoint {
public:
    using Headers = std::vector<std::pair<std::string, std::string>>;

    uint16_t port{};
    std::atomic<int> authorize_count{0};
    std::atomic<int> login_count{0};
    std::atomic<int> token_count{0};

    // each entry is a full status line + optional extra headers + optional JSON
    // body served to one authorize request; empty queue == serve the success
    // redirect. authorize_at records uv-independent arrival times so a test can
    // assert on the gap the retry actually waited.
    void scriptAuthorizeFailure(const std::string &statusLine,
                                const std::string &body = "",
                                const Headers &headers = {}) {
        std::lock_guard<std::mutex> lock(mu_);
        authorize_script_.push_back({statusLine, body, headers});
    }

    // as scriptAuthorizeFailure, but for the login leg (cert or ext-jwt)
    void scriptLoginFailure(const std::string &statusLine, const std::string &body = "") {
        std::lock_guard<std::mutex> lock(mu_);
        login_script_.push_back({statusLine, body, {}});
    }

    // as scriptAuthorizeFailure, but for the token endpoint (a refresh, and the last leg of a login)
    void scriptTokenFailure(const std::string &statusLine, const std::string &body = "", const Headers &headers = {}) {
        std::lock_guard<std::mutex> lock(mu_);
        token_script_.push_back({statusLine, body, headers});
    }

    // milliseconds between the Nth and (N+1)th authorize request
    int64_t authorizeGapMs(size_t n) const {
        std::lock_guard<std::mutex> lock(mu_);
        if (authorize_at_.size() <= n + 1) return -1;
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   authorize_at_[n + 1] - authorize_at_[n]).count();
    }

    // the access_token the token endpoint hands out: FAKE_JWT unless a test says otherwise
    void serveAccessToken(const std::string &jwt) {
        std::lock_guard<std::mutex> lock(mu_);
        access_token_ = jwt;
    }

    FakeOidcEndpoint() {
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

    // the body of the last request to the token endpoint: it says which grant the client asked for
    std::string lastTokenBody() const {
        std::lock_guard<std::mutex> lock(mu_);
        return last_token_body_;
    }

    // Stop answering. The port is closed, so a new connection is refused: a port that is bound but does not
    // listen makes connections hang on macOS, which is not the failure this stands for.
    void goDark() {
        if (listen_fd_ == INVALID_SOCK) return;
        stop_ = true;
        shutdown(listen_fd_, SHUT_BOTH);
        CLOSESOCK(listen_fd_);
        if (accept_thread_.joinable()) accept_thread_.join();
        listen_fd_ = INVALID_SOCK;
    }

    // Listen again on the port it had, after goDark().
    void comeBack() {
        if (listen_fd_ != INVALID_SOCK) return;
        listen_fd_ = (int) ::socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, (const char *) &one, sizeof(one));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        REQUIRE(::bind(listen_fd_, (sockaddr *) &addr, sizeof(addr)) == 0);

        listen(listen_fd_, 16);
        stop_ = false;
        accept_thread_ = std::thread([this] { acceptLoop(); });
    }

    // From here on the request for the OIDC configuration is answered with this status and nothing else: a
    // controller that answers, but not with what the client needs (the OIDC API is not where it looks).
    void failDiscovery(const std::string &statusLine) {
        std::lock_guard<std::mutex> lock(mu_);
        discovery_status_ = statusLine;
    }

    ~FakeOidcEndpoint() {
        goDark();
        for (auto &t: workers_) {
            if (t.joinable()) t.join();
        }
#if _WIN32
        WSACleanup();
#endif
    }

    std::string url(const char *path) const {
        return "http://127.0.0.1:" + std::to_string(port) + path;
    }

private:
    struct ScriptedResp {
        std::string statusLine;
        std::string body;
        Headers headers;
    };

    void acceptLoop() {
        while (!stop_) {
            int client = (int) accept(listen_fd_, nullptr, nullptr);
            if (client == INVALID_SOCK) {
                if (stop_) return;
                continue;
            }
            workers_.emplace_back([this, client] { serve(client); });
        }
    }

    // Read the request line + headers, then drain exactly Content-Length bytes of
    // body. Leaving unread bytes in the receive buffer and closing produces an
    // abortive close (RST) on Windows, which can discard the response we already
    // handed to send() - see the same note in oidc_recovery_tests.cpp.
    void serve(int client) {
        char buf[8192];
        std::string received;
        size_t headerEnd;
        while ((headerEnd = received.find("\r\n\r\n")) == std::string::npos) {
            ssize_t n = recv(client, buf, sizeof(buf), 0);
            if (n <= 0) { CLOSESOCK(client); return; }
            received.append(buf, (size_t) n);
        }

        size_t contentLength = 0;
        size_t clPos = received.find("Content-Length:");
        if (clPos != std::string::npos && clPos < headerEnd) {
            contentLength = (size_t) std::strtoul(received.c_str() + clPos + strlen("Content-Length:"), nullptr, 10);
        }
        while (received.size() - (headerEnd + 4) < contentLength) {
            ssize_t n = recv(client, buf, sizeof(buf), 0);
            if (n <= 0) { CLOSESOCK(client); return; }
            received.append(buf, (size_t) n);
        }
        const std::string body = received.substr(headerEnd + 4, contentLength);

        // route on the exact request path: substring matching is a trap here,
        // since the legs share prefixes with each other
        std::string requestLine = received.substr(0, received.find("\r\n"));
        size_t targetStart = requestLine.find(' ');
        size_t targetEnd = requestLine.rfind(' ');
        std::string target = (targetStart == std::string::npos || targetEnd <= targetStart)
                                 ? std::string()
                                 : requestLine.substr(targetStart + 1, targetEnd - targetStart - 1);
        std::string path = target.substr(0, target.find('?'));
        std::string resp = respondTo(path, body);
        send(client, resp.data(), resp.size(), 0);
        // shutdown the write side before closing so the client is guaranteed to
        // see the response before the FIN
        shutdown(client, SHUT_SEND);
        CLOSESOCK(client);
    }

    std::string respondTo(const std::string &path, const std::string &body) {
        if (path == AUTHORIZE_PATH) {
            authorize_count++;
            ScriptedResp scripted;
            bool haveScripted = false;
            {
                std::lock_guard<std::mutex> lock(mu_);
                authorize_at_.push_back(std::chrono::steady_clock::now());
                if (!authorize_script_.empty()) {
                    scripted = authorize_script_.front();
                    authorize_script_.pop_front();
                    haveScripted = true;
                }
            }
            if (haveScripted) {
                return response(scripted.statusLine, scripted.headers, scripted.body);
            }
            // auth_cb only reads authRequestID out of this query - it picks the
            // login path itself (LOGIN_CERT vs LOGIN_JWT), so the path here is
            // never followed
            return response("302 Found", {{"Location", url(LOGIN_JWT_PATH) + "?authRequestID=test-req-1&x=1"}});
        }

        if (path == LOGIN_JWT_PATH || path == LOGIN_CERT_PATH) {
            login_count++;
            ScriptedResp scripted;
            bool haveScripted = false;
            {
                std::lock_guard<std::mutex> lock(mu_);
                if (!login_script_.empty()) {
                    scripted = login_script_.front();
                    login_script_.pop_front();
                    haveScripted = true;
                }
            }
            if (haveScripted) {
                return response(scripted.statusLine, {}, scripted.body);
            }
            return response("302 Found", {{"Location", url(CODE_PATH) + "?state=test-state"}});
        }

        if (path == CODE_PATH) {
            return response("302 Found", {{"Location", url("/auth/callback") + "?code=test-code&state=test-state"}});
        }

        if (path == TOKEN_PATH) {
            token_count++;
            std::string access_token;
            {
                std::lock_guard<std::mutex> lock(mu_);
                access_token = access_token_;
                last_token_body_ = body;
                if (!token_script_.empty()) {
                    ScriptedResp scripted = token_script_.front();
                    token_script_.pop_front();
                    return response(scripted.statusLine, scripted.headers, scripted.body);
                }
            }
            std::string tokens = "{\"access_token\":\"" + access_token +
                                 "\",\"refresh_token\":\"" + FAKE_JWT + "\"}";
            return response("200 OK", {{"Content-Type", "application/json"}}, tokens);
        }

        if (path == DISCOVERY_PATH) {
            {
                std::lock_guard<std::mutex> lock(mu_);
                if (!discovery_status_.empty()) {
                    return response(discovery_status_);
                }
            }
            std::string body = "{\"authorization_endpoint\":\"" + url(AUTHORIZE_PATH) +
                               "\",\"token_endpoint\":\"" + url(TOKEN_PATH) + "\"}";
            return response("200 OK", {{"Content-Type", "application/json"}}, body);
        }

        return response("404 Not Found");
    }

    static std::string response(const std::string &statusLine,
                                const Headers &headers = {},
                                const std::string &body = "") {
        std::string out = "HTTP/1.1 " + statusLine + "\r\n";
        for (const auto &h: headers) {
            out += h.first + ": " + h.second + "\r\n";
        }
        out += "Content-Length: " + std::to_string(body.size()) + "\r\n";
        out += "Connection: close\r\n\r\n";
        out += body;
        return out;
    }

    int listen_fd_{};
    std::atomic<bool> stop_{false};
    std::thread accept_thread_;
    std::vector<std::thread> workers_;
    mutable std::mutex mu_;
    std::string access_token_ = FAKE_JWT;
    std::string last_token_body_;
    std::string discovery_status_;
    std::deque<ScriptedResp> authorize_script_;
    std::deque<ScriptedResp> login_script_;
    std::deque<ScriptedResp> token_script_;
    std::vector<std::chrono::steady_clock::time_point> authorize_at_;
};

struct AuthResult {
    int calls = 0;
    enum oidc_status status{};
    std::string token;
};

// Everything oidc_client_start() and the login leg actually read, wired up
// without going through discovery: the two endpoints from the OIDC config, and
// one non-expired ext token so auth_cb picks the ext-jwt login path (a cert
// would send it to /oidc/login/cert instead, and with neither it bails out with
// "no credentials provided").
// Which credential the client presents. It decides which login leg auth_cb()
// picks, and therefore whether a 401/403/404 there is treated as replication lag
// (cert) or as a settled rejection (ext JWT).
enum class Creds { ExtJwt, Cert };

struct TestClient {
    uv_loop_t *loop{};
    tls_context *tls{};
    oidc_client_t clt{};
    AuthResult result{};
    zt_x509 x509{};

    TestClient(const FakeOidcEndpoint &server, uint64_t retry_window_ms, Creds creds = Creds::ExtJwt) {
        loop = uv_loop_new();
        tls = default_tls_context();
        REQUIRE(oidc_client_init(loop, &clt, server.url("/oidc").c_str(), tls) == 0);

        clt.auth_retry_window = retry_window_ms;
        clt.data = &result;

        json_object *cfg = json_object_new_object();
        json_object_object_add(cfg, "authorization_endpoint",
                               json_object_new_string(server.url(AUTHORIZE_PATH).c_str()));
        json_object_object_add(cfg, "token_endpoint",
                               json_object_new_string(server.url(TOKEN_PATH).c_str()));
        clt.config = cfg;

        if (creds == Creds::Cert) {
            REQUIRE(tls->generate_key(&x509.key) == 0);
            REQUIRE(tls->load_cert(&x509.cert, FAKE_CERT_PEM, strlen(FAKE_CERT_PEM)) == 0);
            clt.x509 = &x509;
        } else {
            auto *jwt = (zt_jwt *) calloc(1, sizeof(zt_jwt));
            REQUIRE(zt_jwt_parse(FAKE_JWT, jwt) == 0);
            model_map_set(&clt.ext_tokens, cstr_str(&jwt->issuer), jwt);
        }
    }

    ~TestClient() {
        oidc_client_close(&clt, [](oidc_client_t *) {});
        for (int i = 0; i < 10 && uv_run(loop, UV_RUN_ONCE) != 0; i++) {}
        // clt.x509 points at our own member, so oidc_client_close does not free
        // it - drop the key/cert here
        zt_x509_drop(&x509);
        // uv_loop_new() heap-allocates the loop, so uv_loop_close() alone leaks it
        // and LeakSanitizer flags it even on an otherwise passing run.
        uv_loop_delete(loop);
        tls->free_ctx(tls);
    }

    int start() {
        return oidc_client_start(&clt, [](oidc_client_t *c, enum oidc_status status, const void *data) {
            auto *r = (AuthResult *) c->data;
            r->calls++;
            r->status = status;
            if (status == OIDC_TOKEN_OK && data) r->token = zt_credentials_token((const ziti_credential_t *) data);
        });
    }

    // pump the loop until pred() or the timeout elapses
    template<typename Pred>
    void pumpUntil(Pred pred, std::chrono::milliseconds timeout) {
        auto deadline = std::chrono::steady_clock::now() + timeout;
        while (!pred() && std::chrono::steady_clock::now() < deadline) {
            uv_run(loop, UV_RUN_NOWAIT);
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }

    void pumpFor(std::chrono::milliseconds duration) {
        pumpUntil([] { return false; }, duration);
    }
};

// What the context offers when the client cannot reach its controller: controllers (origins) one at a time,
// then nothing. `asked` records the provider URL the client was on every time it asked.
struct Offers {
    std::vector<std::string> list;
    size_t next = 0;
    std::vector<std::string> asked;
};

const char *offer_next(void *ctx, const char *current) {
    auto *offers = static_cast<Offers *>(ctx);
    offers->asked.emplace_back(current);
    return offers->next < offers->list.size() ? offers->list[offers->next++].c_str() : nullptr;
}

// The real auth method against a fake controller, with a failover selector, logging in with an ext JWT.
struct FailoverClient {
    uv_loop_t *loop{};
    zt_x509 creds{};
    api_path api{};
    ziti_auth_method_t *auth{};
    std::vector<ziti_auth_state> states; // every state the auth method reported

    FailoverClient(const FakeOidcEndpoint &first, Offers &offers) {
        std::string json = R"({"path": "/oidc", "apiBaseUrls": [")" + first.url("") + R"("]})";
        REQUIRE(parse_api_path(&api, json.c_str(), json.size()) >= 0);

        loop = uv_loop_new();
        auth = new_oidc_auth(loop, &api, FAKE_CERT_PEM, &creds);
        REQUIRE(auth != nullptr);
        REQUIRE(auth->set_ext_jwt(auth, FAKE_JWT) == 0);
        REQUIRE(auth->set_failover(auth, offer_next, &offers) == 0);
    }

    ~FailoverClient() {
        auth->free(auth);
        uv_run(loop, UV_RUN_DEFAULT);
        uv_loop_delete(loop);
        free_api_path(&api);
    }

    void start() {
        REQUIRE(auth->start(auth, [](void *ctx, ziti_auth_state state, const void *) {
            static_cast<FailoverClient *>(ctx)->states.push_back(state);
        }, this) == 0);
    }

    oidc_client_t *client() {
        return reinterpret_cast<oidc_client_t *>(reinterpret_cast<char *>(auth) - offsetof(oidc_client_t, api));
    }

    template<typename Pred>
    void run_until(Pred pred, std::chrono::milliseconds timeout = std::chrono::seconds(20)) {
        // generous: on Windows a refused loopback connection takes about two seconds, and a case may need two
        auto deadline = std::chrono::steady_clock::now() + timeout;
        while (!pred() && std::chrono::steady_clock::now() < deadline) {
            uv_run(loop, UV_RUN_NOWAIT);
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }
};

} // namespace

// A 5xx is transient on any leg, so it is retried without ever telling the app,
// and only becomes OIDC_TOKEN_FAILED once the window closes. The 3s window
// guarantees at least one retry: the first backoff is
// next_backoff(0, 5, 1000) == random % 2000, clamped to the window.
TEST_CASE("oidc-auth-retries-transient-5xx-then-reports-once", "[oidc]") {
    FakeOidcEndpoint server;
    for (int i = 0; i < 20; i++) server.scriptAuthorizeFailure("503 Service Unavailable");

    TestClient c(server, 3000);
    REQUIRE(c.start() == 0);

    // while the window is open the app hears nothing at all
    c.pumpUntil([&] { return server.authorize_count.load() >= 2; }, std::chrono::seconds(4));
    CHECK(server.authorize_count.load() >= 2);
    CHECK(c.result.calls == 0);

    // once it closes, the failure surfaces exactly once
    c.pumpUntil([&] { return c.result.calls > 0; }, std::chrono::seconds(6));
    REQUIRE(c.result.calls == 1);
    CHECK(c.result.status == OIDC_TOKEN_FAILED);

    // and nothing keeps retrying afterwards
    int settled = server.authorize_count.load();
    c.pumpFor(std::chrono::milliseconds(500));
    CHECK(server.authorize_count.load() == settled);
    CHECK(c.result.calls == 1);
}

// The window opens *at* the first failure, so the smallest possible window still
// buys exactly one retry; the failure the app sees is the second attempt's.
// Pins the floor of the behavior: the window can never swallow the failure
// entirely, and an exhausted window reports once and stops.
TEST_CASE("oidc-auth-smallest-window-retries-once-then-reports", "[oidc]") {
    FakeOidcEndpoint server;
    for (int i = 0; i < 5; i++) server.scriptAuthorizeFailure("503 Service Unavailable");

    TestClient c(server, 1);
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return c.result.calls > 0; }, std::chrono::seconds(5));
    REQUIRE(c.result.calls == 1);
    CHECK(c.result.status == OIDC_TOKEN_FAILED);
    CHECK(server.authorize_count.load() == 2);

    c.pumpFor(std::chrono::milliseconds(300));
    CHECK(server.authorize_count.load() == 2);
    CHECK(c.result.calls == 1);
}

// Guards against over-broad classification: a 400 that is not zitadel's generic
// server_error is a real rejection and must fail on the first attempt even with a
// generous window.
TEST_CASE("oidc-auth-does-not-retry-permanent-failure", "[oidc]") {
    FakeOidcEndpoint server;
    for (int i = 0; i < 5; i++) {
        server.scriptAuthorizeFailure("400 Bad Request", R"({"error":"invalid_request"})");
    }

    TestClient c(server, 60000);
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return c.result.calls > 0; }, std::chrono::seconds(5));
    REQUIRE(c.result.calls == 1);
    CHECK(c.result.status == OIDC_TOKEN_FAILED);

    c.pumpFor(std::chrono::milliseconds(500));
    CHECK(server.authorize_count.load() == 1);
}

// A refresh answered with a success status but no tokens to read (the body is not JSON, or JSON that is not an object)
// did not get the client a token, and the controller did not reject the refresh token either: the refresh is tried
// again, as after a transport error. It used to end the authentication for good, with "access_token was not provided"
// and no refresh scheduled (GH-1308).
TEST_CASE("oidc-refresh-retries-a-success-status-without-tokens", "[oidc][GH-1308]") {
    const std::string body = GENERATE(std::string("not json"), std::string("[]"), std::string(R"("ok")"));
    CAPTURE(body);
    FakeOidcEndpoint server;
    TestClient c(server, 60000);
    REQUIRE(c.start() == 0);
    c.pumpUntil([&] { return c.result.calls > 0; }, std::chrono::seconds(5));
    REQUIRE(c.result.calls == 1);
    REQUIRE(c.result.status == OIDC_TOKEN_OK);

    server.scriptTokenFailure("200 OK", body, {{"Content-Type", "application/json"}});
    REQUIRE(oidc_client_refresh(&c.clt) == 0);
    c.pumpUntil([&] { return c.clt.refresh_failures == 1 || c.result.calls > 1; }, std::chrono::seconds(5));

    CHECK(c.result.calls == 1);   // the application was told nothing
    CHECK(c.clt.refresh_failures == 1);
    CHECK(uv_is_active((const uv_handle_t *) c.clt.timer));   // the next refresh is scheduled
    CHECK(server.authorize_count.load() == 1);   // and it is a refresh, not a new login
}

// The bug this whole change exists for: a just-enrolled identity has not reached
// the controller node we landed on, so the *cert* login leg rejects it, then the
// identity replicates partway through the window and the retried flow completes.
// The app sees a single successful auth rather than a permanent failure.
TEST_CASE("oidc-auth-recovers-once-identity-replicates", "[oidc]") {
    FakeOidcEndpoint server;
    server.scriptLoginFailure("401 Unauthorized");
    server.scriptLoginFailure("404 Not Found");
    // script exhausted: the next login completes the flow

    TestClient c(server, 20000, Creds::Cert);
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return c.result.calls > 0; }, std::chrono::seconds(15));

    REQUIRE(c.result.calls == 1);
    CHECK(c.result.status == OIDC_TOKEN_OK);
    CHECK(c.result.token == FAKE_JWT);
    CHECK(server.login_count.load() == 3);
    CHECK(server.token_count.load() == 1);

    // the window is closed out on success, so a later failure gets a fresh one
    CHECK(c.clt.auth_failures == 0);
    CHECK(c.clt.auth_retry_until == 0);
}

// Regression guard for openziti/ziti-tunnel-sdk-c
// TestExternalAuthSingleSigner/enrollToNoneRejectsUnknownControllerIdentity: a
// 401 on the *ext-jwt* login means the token maps to no identity on this
// controller, which waiting cannot fix. Retrying it silently left the tunneler
// with no "controller disconnected" event at all, so the test timed out. It must
// be reported on the first attempt.
TEST_CASE("oidc-auth-does-not-retry-rejected-ext-jwt-login", "[oidc]") {
    FakeOidcEndpoint server;
    for (int i = 0; i < 5; i++) {
        server.scriptLoginFailure("401 Unauthorized",
                                  R"({"code":"UNAUTHORIZED","message":"The request could not be completed."})");
    }

    TestClient c(server, 60000, Creds::ExtJwt);
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return c.result.calls > 0; }, std::chrono::seconds(5));

    REQUIRE(c.result.calls == 1);
    CHECK(c.result.status == OIDC_TOKEN_FAILED);
    CHECK(server.login_count.load() == 1);

    c.pumpFor(std::chrono::milliseconds(500));
    CHECK(server.login_count.load() == 1);
    CHECK(c.result.calls == 1);
}

// The authorize leg runs before any credential is presented, so a 401 there is
// not a replication symptom either and must not open the window.
TEST_CASE("oidc-auth-does-not-retry-401-on-authorize-leg", "[oidc]") {
    FakeOidcEndpoint server;
    for (int i = 0; i < 5; i++) server.scriptAuthorizeFailure("401 Unauthorized");

    TestClient c(server, 60000, Creds::Cert);
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return c.result.calls > 0; }, std::chrono::seconds(5));

    REQUIRE(c.result.calls == 1);
    CHECK(c.result.status == OIDC_TOKEN_FAILED);
    CHECK(server.authorize_count.load() == 1);
}

// A 429 carrying Retry-After paces the retry by what the server asked for
// rather than by our own jitter, provided the wait still fits in the window.
TEST_CASE("oidc-auth-honours-retry-after-on-429", "[oidc]") {
    FakeOidcEndpoint server;
    // 3s is deliberately outside the range next_backoff() can produce on the
    // first attempt (random % 2000 ms), so the gap assertion below can only pass
    // if the header was actually honoured
    server.scriptAuthorizeFailure("429 Too Many Requests", "", {{"Retry-After", "3"}});
    // script exhausted: the next authorize completes the flow

    TestClient c(server, 20000);
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return c.result.calls > 0; }, std::chrono::seconds(10));

    REQUIRE(c.result.calls == 1);
    CHECK(c.result.status == OIDC_TOKEN_OK);
    REQUIRE(server.authorize_count.load() == 2);

    // the retry waited ~3s because the server said so; the first-attempt backoff
    // tops out at 2000 ms, so this gap is unreachable without the header
    int64_t gap = server.authorizeGapMs(0);
    CHECK(gap >= 2900);
    CHECK(gap < 6000);
}

// Retry-After longer than the remaining window: coming back sooner than the
// server asked would defeat the header, so stop retrying and report instead.
TEST_CASE("oidc-auth-gives-up-when-retry-after-exceeds-window", "[oidc]") {
    FakeOidcEndpoint server;
    server.scriptAuthorizeFailure("429 Too Many Requests", "", {{"Retry-After", "600"}});

    TestClient c(server, 5000);
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return c.result.calls > 0; }, std::chrono::seconds(5));

    REQUIRE(c.result.calls == 1);
    CHECK(c.result.status == OIDC_TOKEN_FAILED);
    CHECK(server.authorize_count.load() == 1);
}

// The HTTP-date form of Retry-After is not parsed (it would need strptime, which
// MSVC lacks); an unusable value must fall back to normal backoff rather than
// being read as "retry immediately" or aborting the retry.
TEST_CASE("oidc-auth-falls-back-to-backoff-on-unparsable-retry-after", "[oidc]") {
    FakeOidcEndpoint server;
    server.scriptAuthorizeFailure("429 Too Many Requests", "",
                                  {{"Retry-After", "Wed, 21 Oct 2099 07:28:00 GMT"}});

    TestClient c(server, 20000);
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return c.result.calls > 0; }, std::chrono::seconds(10));

    REQUIRE(c.result.calls == 1);
    CHECK(c.result.status == OIDC_TOKEN_OK);
    CHECK(server.authorize_count.load() == 2);
}

namespace {
// A URL on a port nobody listens on: connecting to it is refused, which is a transport error (no HTTP status).
std::string refusedUrl(const char *path) {
    int fd = (int) ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE(::bind(fd, (sockaddr *) &addr, sizeof(addr)) == 0);
    socklen_t len = sizeof(addr);
    REQUIRE(getsockname(fd, (sockaddr *) &addr, &len) == 0);
    CLOSESOCK(fd);
    return "http://127.0.0.1:" + std::to_string(ntohs(addr.sin_port)) + path;
}

void setEndpoint(TestClient &c, const char *key, const std::string &url) {
    json_object_object_add((json_object *) c.clt.config, key, json_object_new_string(url.c_str()));
}
} // namespace

// GH-1185: a transport error says nothing about the identity or the login, only that the network is away, for as long
// as it is. It is retried for as long as it lasts, whatever the window, and the app hears nothing until the flow gets
// through. A 1 ms window is the smallest: any other failure is reported at the second attempt, a few ms after the first.
TEST_CASE("oidc-auth-retries-a-transport-error-past-the-window", "[oidc]") {
    FakeOidcEndpoint server;
    TestClient c(server, 1);
    setEndpoint(c, "authorization_endpoint", refusedUrl(AUTHORIZE_PATH));
    REQUIRE(c.start() == 0);

    c.pumpFor(std::chrono::milliseconds(400));
    CHECK(c.result.calls == 0);

    // the network is back
    setEndpoint(c, "authorization_endpoint", server.url(AUTHORIZE_PATH));
    c.pumpUntil([&] { return c.result.calls > 0; }, std::chrono::seconds(10));

    REQUIRE(c.result.calls == 1);
    CHECK(c.result.status == OIDC_TOKEN_OK);
}

// The same on a late leg: the login got through, so the controller knows the identity, which ends the retries of the
// failures that may be replication lag. The answer to the request for the token never came: that is not one of them.
TEST_CASE("oidc-auth-retries-a-transport-error-after-the-login-got-through", "[oidc]") {
    FakeOidcEndpoint server;
    TestClient c(server, 60000);
    setEndpoint(c, "token_endpoint", refusedUrl(TOKEN_PATH));
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return server.login_count.load() >= 1; }, std::chrono::seconds(5));
    REQUIRE(server.login_count.load() >= 1);
    c.pumpFor(std::chrono::milliseconds(400));
    CHECK(c.result.calls == 0);

    setEndpoint(c, "token_endpoint", server.url(TOKEN_PATH));
    c.pumpUntil([&] { return c.result.calls > 0; }, std::chrono::seconds(10));

    REQUIRE(c.result.calls == 1);
    CHECK(c.result.status == OIDC_TOKEN_OK);
}

// The time of an outage does not count against the window of the failures that are not transport errors: a 503 opens the
// window, the outage outlasts it, and the first 503 after the network is back is retried like the first one was.
TEST_CASE("oidc-auth-outage-does-not-use-up-the-window-of-other-failures", "[oidc]") {
    FakeOidcEndpoint server;
    server.scriptAuthorizeFailure("503 Service Unavailable");
    TestClient c(server, 1000);
    REQUIRE(c.start() == 0);

    // the first attempt gets its 503, which opens the window
    c.pumpUntil([&] { return server.authorize_count.load() >= 1; }, std::chrono::seconds(5));
    REQUIRE(server.authorize_count.load() == 1);

    // the network goes away for longer than the window
    setEndpoint(c, "authorization_endpoint", refusedUrl(AUTHORIZE_PATH));
    c.pumpFor(std::chrono::milliseconds(1200));
    CHECK(c.result.calls == 0);

    // and comes back, with a 503 first
    server.scriptAuthorizeFailure("503 Service Unavailable");
    setEndpoint(c, "authorization_endpoint", server.url(AUTHORIZE_PATH));
    c.pumpUntil([&] { return c.result.calls > 0; }, std::chrono::seconds(20));

    REQUIRE(c.result.calls == 1);
    CHECK(c.result.status == OIDC_TOKEN_OK);
}

// The context re-authenticates around the time its auth method says the session expires: the exp of the access token.
// Where a long is 64 bits wide, 2096 (the exp of FAKE_JWT) must survive in the struct timeval; where it is 32 bits wide
// the largest representable time is the best that can be said.
TEST_CASE("oidc-auth-method-expires-with-its-access-token", "[oidc]") {
    const int64_t exp = GENERATE(static_cast<int64_t>(time(nullptr)) + 3600, INT64_C(4000000000));
    CAPTURE(exp);

    FakeOidcEndpoint server;
    server.serveAccessToken(totp_test::b64url(R"({"alg":"none"})") + "." +
                            totp_test::b64url(R"({"iss":"test","exp":)" + std::to_string(exp) + "}") + ".sig");

    std::string json = R"({"path": "/oidc", "apiBaseUrls": [")" + server.url("") + R"("]})";
    api_path api{};
    REQUIRE(parse_api_path(&api, json.c_str(), json.size()) >= 0);

    zt_x509 creds{};
    uv_loop_t *loop = uv_loop_new();
    ziti_auth_method_t *auth = new_oidc_auth(loop, &api, FAKE_CERT_PEM, &creds);
    REQUIRE(auth != nullptr);
    // the ext jwt makes the login leg the ext-jwt one, see TestClient
    REQUIRE(auth->set_ext_jwt(auth, FAKE_JWT) == 0);

    struct Seen {
        int calls = 0;
        ziti_auth_state state{};
    } seen;
    REQUIRE(auth->start(auth, [](void *ctx, ziti_auth_state state, const void *) {
        auto *s = (Seen *) ctx;
        s->calls++;
        s->state = state;
    }, &seen) == 0);

    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (seen.calls == 0 && std::chrono::steady_clock::now() < deadline) {
        uv_run(loop, UV_RUN_NOWAIT);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    REQUIRE(seen.calls == 1);
    CHECK(seen.state == ZitiAuthStateFullyAuthenticated);
    const struct timeval *expires = auth->expiration(auth);
    REQUIRE(expires != nullptr);
    CHECK(static_cast<int64_t>(expires->tv_sec) == std::min<int64_t>(exp, (std::numeric_limits<long>::max)()));

    auth->free(auth);
    uv_run(loop, UV_RUN_DEFAULT);
    uv_loop_delete(loop);
    free_api_path(&api);
}

// The identity is logged in at one controller of a cluster, and that controller goes away: the renewal moves to
// the next controller the context offers, with the refresh token it has, and the context never hears of it.
TEST_CASE("oidc-refresh-fails-over-to-another-controller", "[oidc]") {
    FakeOidcEndpoint a, b;
    Offers offers;
    offers.list = {b.url("")};
    FailoverClient c(a, offers);

    c.start();
    c.run_until([&] { return c.states.size() == 1; });
    REQUIRE(c.states.size() == 1);

    a.goDark();
    REQUIRE(c.auth->force_refresh(c.auth) == 0);
    c.run_until([&] { return c.states.size() == 2; });

    REQUIRE(c.states.size() == 2);
    CHECK(c.states[0] == ZitiAuthStateFullyAuthenticated);
    CHECK(c.states[1] == ZitiAuthStateFullyAuthenticated);

    REQUIRE(offers.asked.size() == 1);
    CHECK(offers.asked[0].find(std::to_string(a.port)) != std::string::npos);

    CHECK(b.token_count >= 1);
    CHECK(b.lastTokenBody().find("grant_type=refresh_token") != std::string::npos);
    CHECK(b.authorize_count == 0);
    CHECK(b.login_count == 0);
}

// Nowhere to go (the selector has nothing, or offers the controller the client is on): the client stays where it
// is and retries as it always did, it does not loop and it does not report a failure.
TEST_CASE("oidc-failover-without-a-usable-offer-keeps-the-backoff", "[oidc]") {
    const bool offer_its_own = GENERATE(false, true);

    FakeOidcEndpoint a;
    Offers offers;
    if (offer_its_own) {
        offers.list = {a.url("")};
    }
    FailoverClient c(a, offers);

    c.start();
    c.run_until([&] { return c.states.size() == 1; });
    REQUIRE(c.states.size() == 1);

    a.goDark();
    REQUIRE(c.auth->force_refresh(c.auth) == 0);
    c.run_until([&] { return offers.asked.size() == 1; });
    c.run_until([] { return false; }, std::chrono::milliseconds(500));

    CHECK(offers.asked.size() == 1);
    CHECK(c.states.size() == 1);
    CHECK(c.client()->refresh_failures == 1);
    CHECK(std::string(cstr_str(&c.client()->provider_url)) == a.url("/oidc"));
}

// Without a refresh token the client has to log in again, and the controller it logs in at is gone: the login
// moves to the next controller, not into the retry loop of the one that does not answer.
TEST_CASE("oidc-login-fails-over-when-the-controller-goes-away", "[oidc]") {
    FakeOidcEndpoint a, b;
    Offers offers;
    offers.list = {b.url("")};
    FailoverClient c(a, offers);

    c.start();
    c.run_until([&] { return c.states.size() == 1; });
    REQUIRE(c.states.size() == 1);

    zt_jwt_drop(&c.client()->refresh_token);
    a.goDark();
    REQUIRE(c.auth->force_refresh(c.auth) == 0);
    c.run_until([&] { return c.states.size() == 2; });

    REQUIRE(c.states.size() == 2);
    CHECK(c.states[1] == ZitiAuthStateFullyAuthenticated);
    REQUIRE(offers.asked.size() == 1);
    CHECK(offers.asked[0].find(std::to_string(a.port)) != std::string::npos);
    CHECK(b.login_count >= 1);
    CHECK(b.lastTokenBody().find("grant_type=authorization_code") != std::string::npos);
}

// The controller the client is sent to cannot give its configuration either: that is another controller that
// cannot be reached, so the client moves on (and when nothing is left it goes back, see the next cases).
TEST_CASE("oidc-failover-moves-on-when-the-next-controller-is-unreachable", "[oidc]") {
    FakeOidcEndpoint a, b, third;
    Offers offers;
    offers.list = {b.url(""), third.url("")};
    FailoverClient c(a, offers);

    c.start();
    c.run_until([&] { return c.states.size() == 1; });
    REQUIRE(c.states.size() == 1);

    a.goDark();
    b.goDark();
    REQUIRE(c.auth->force_refresh(c.auth) == 0);
    c.run_until([&] { return c.states.size() == 2; });

    REQUIRE(c.states.size() == 2);
    CHECK(c.states[1] == ZitiAuthStateFullyAuthenticated);
    REQUIRE(offers.asked.size() == 2);
    CHECK(offers.asked[0].find(std::to_string(a.port)) != std::string::npos);
    CHECK(offers.asked[1].find(std::to_string(b.port)) != std::string::npos);
    CHECK(third.token_count >= 1);
    CHECK(third.lastTokenBody().find("grant_type=refresh_token") != std::string::npos);
}

// The client is closed while the configuration of the controller it was sent to is being fetched. Nothing to
// assert but that it ends cleanly: leak checking (ASAN/LSan on Linux) is the judge.
TEST_CASE("oidc-closing-while-failing-over-is-clean", "[oidc]") {
    FakeOidcEndpoint a, b;
    Offers offers;
    offers.list = {b.url("")};
    FailoverClient c(a, offers);

    c.start();
    c.run_until([&] { return c.states.size() == 1; });
    REQUIRE(c.states.size() == 1);

    a.goDark();
    REQUIRE(c.auth->force_refresh(c.auth) == 0);
    c.run_until([&] { return offers.asked.size() == 1; });

    CHECK(offers.asked.size() == 1);
}

// Every controller the client can be sent to is gone, the one it was on too. The client does not give up (that
// would refuse every dial while the access token is still good): it goes back to where it worked and retries as a
// failed refresh does, and it works there as soon as that controller is back.
TEST_CASE("oidc-failover-with-nowhere-left-puts-the-client-back-where-it-was", "[oidc]") {
    FakeOidcEndpoint a, b;
    Offers offers;
    offers.list = {b.url("")};
    FailoverClient c(a, offers);

    c.start();
    c.run_until([&] { return c.states.size() == 1; });
    REQUIRE(c.states.size() == 1);

    a.goDark();
    b.goDark();
    REQUIRE(c.auth->force_refresh(c.auth) == 0);
    // a refused the refresh, b its configuration, and nothing else is offered
    c.run_until([&] { return offers.asked.size() == 2; });
    c.run_until([] { return false; }, std::chrono::milliseconds(500));

    REQUIRE(offers.asked.size() == 2);
    CHECK(c.states.size() == 1);
    CHECK(std::string(cstr_str(&c.client()->provider_url)) == a.url("/oidc"));
    CHECK(c.client()->config != nullptr);
    CHECK(uv_is_active((const uv_handle_t *) c.client()->timer));

    // the controller it was on is back: the next refresh works there, as if nothing had happened
    a.comeBack();
    REQUIRE(c.auth->force_refresh(c.auth) == 0);
    c.run_until([&] { return c.states.size() == 2; });

    REQUIRE(c.states.size() == 2);
    CHECK(c.states[1] == ZitiAuthStateFullyAuthenticated);
    CHECK(a.lastTokenBody().find("grant_type=refresh_token") != std::string::npos);
}

// A controller that answers, but not with an OIDC configuration (its OIDC API is not where the client looks), is not
// one that cannot be reached: the selector is not asked about it, which would take it out of the rotation of the REST
// requests, and the client goes back to where it worked.
TEST_CASE("oidc-failover-does-not-give-up-on-a-controller-that-answered", "[oidc]") {
    FakeOidcEndpoint a, b, third;
    b.failDiscovery("404 Not Found");
    Offers offers;
    offers.list = {b.url(""), third.url("")};
    FailoverClient c(a, offers);

    c.start();
    c.run_until([&] { return c.states.size() == 1; });
    REQUIRE(c.states.size() == 1);

    a.goDark();
    REQUIRE(c.auth->force_refresh(c.auth) == 0);
    c.run_until([&] { return offers.asked.size() >= 1; });
    c.run_until([] { return false; }, std::chrono::milliseconds(500));

    CHECK(offers.asked.size() == 1);
    CHECK(c.states.size() == 1);
    CHECK(std::string(cstr_str(&c.client()->provider_url)) == a.url("/oidc"));
    CHECK(third.token_count == 0);
}

// A controller that answers with a server error is alive, and is given time to recover. One that keeps doing so is not
// serving its clients though (it may be cut off from its cluster), and another controller, connected to it, may: after
// three answers in a row the refresh moves, with the refresh token the client has.
TEST_CASE("oidc-refresh-fails-over-when-the-controller-keeps-answering-with-a-server-error", "[oidc]") {
    const std::string status = GENERATE(as<std::string>{}, "500 Internal Server Error", "502 Bad Gateway",
                                        "503 Service Unavailable", "504 Gateway Timeout");
    FakeOidcEndpoint a, b;
    Offers offers;
    offers.list = {b.url("")};
    FailoverClient c(a, offers);

    c.start();
    c.run_until([&] { return c.states.size() == 1; });
    REQUIRE(c.states.size() == 1);

    for (int i = 0; i < 3; i++) a.scriptTokenFailure(status);

    // a controller that answers is not given up on at the first answer, nor at the second
    for (int failures = 1; failures <= 2; failures++) {
        REQUIRE(c.auth->force_refresh(c.auth) == 0);
        c.run_until([&] { return c.client()->refresh_failures == failures; }, std::chrono::seconds(5));
        REQUIRE(c.client()->refresh_failures == failures);
        REQUIRE(offers.asked.empty());
    }

    REQUIRE(c.auth->force_refresh(c.auth) == 0);
    c.run_until([&] { return c.states.size() == 2; }, std::chrono::seconds(5));

    REQUIRE(c.states.size() == 2);
    CHECK(c.states[1] == ZitiAuthStateFullyAuthenticated);
    REQUIRE(offers.asked.size() == 1);
    CHECK(offers.asked[0].find(std::to_string(a.port)) != std::string::npos);
    CHECK(b.lastTokenBody().find("grant_type=refresh_token") != std::string::npos);
    CHECK(b.authorize_count == 0);
}

// The run has to be unbroken, and only server errors are in it. A 429 is the controller pacing its clients: it does not
// say that the controller cannot serve, and it starts the count again.
TEST_CASE("oidc-refresh-does-not-count-rate-limiting-as-a-server-error", "[oidc]") {
    const std::string other = "429 Too Many Requests";
    FakeOidcEndpoint a, b;
    Offers offers;
    offers.list = {b.url("")};
    FailoverClient c(a, offers);

    c.start();
    c.run_until([&] { return c.states.size() == 1; });
    REQUIRE(c.states.size() == 1);

    for (const std::string &status: {std::string("503 Service Unavailable"), std::string("503 Service Unavailable"),
                                     other, std::string("503 Service Unavailable"),
                                     std::string("503 Service Unavailable")}) {
        a.scriptTokenFailure(status);
    }
    for (int failures = 1; failures <= 5; failures++) {
        REQUIRE(c.auth->force_refresh(c.auth) == 0);
        c.run_until([&] { return c.client()->refresh_failures == failures; }, std::chrono::seconds(5));
        REQUIRE(c.client()->refresh_failures == failures);
    }
    CHECK(offers.asked.empty());

    // it is still the controller the client works with
    REQUIRE(c.auth->force_refresh(c.auth) == 0);
    c.run_until([&] { return c.states.size() == 2; }, std::chrono::seconds(5));
    REQUIRE(c.states.size() == 2);
    CHECK(offers.asked.empty());
    CHECK(b.token_count == 0);
    CHECK(a.lastTokenBody().find("grant_type=refresh_token") != std::string::npos);
}

// The same for a login: the client has no refresh token and logs in again, and the controller keeps answering with a
// server error.
TEST_CASE("oidc-login-fails-over-when-the-controller-keeps-answering-with-a-server-error", "[oidc]") {
    const std::string status = GENERATE(as<std::string>{}, "500 Internal Server Error", "503 Service Unavailable");
    FakeOidcEndpoint a, b;
    Offers offers;
    offers.list = {b.url("")};
    FailoverClient c(a, offers);

    c.start();
    c.run_until([&] { return c.states.size() == 1; });
    REQUIRE(c.states.size() == 1);

    zt_jwt_drop(&c.client()->refresh_token);
    for (int i = 0; i < 3; i++) a.scriptAuthorizeFailure(status);
    REQUIRE(c.auth->force_refresh(c.auth) == 0);
    // the backoff between the attempts is a few seconds
    c.run_until([&] { return c.states.size() == 2; }, std::chrono::seconds(15));

    REQUIRE(c.states.size() == 2);
    CHECK(c.states[1] == ZitiAuthStateFullyAuthenticated);
    REQUIRE(offers.asked.size() == 1);
    CHECK(offers.asked[0].find(std::to_string(a.port)) != std::string::npos);
    CHECK(a.authorize_count == 4); // the login of the start, and the three that were answered with an error
    CHECK(b.login_count >= 1);
    CHECK(b.lastTokenBody().find("grant_type=authorization_code") != std::string::npos);
}

// Nowhere to go: the client stays where it is, and asks again after another three answers, not at every one.
TEST_CASE("oidc-server-errors-with-nowhere-to-go-ask-for-a-controller-once-per-run", "[oidc]") {
    FakeOidcEndpoint a;
    Offers offers;
    FailoverClient c(a, offers);

    c.start();
    c.run_until([&] { return c.states.size() == 1; });
    REQUIRE(c.states.size() == 1);

    for (int i = 0; i < 4; i++) a.scriptTokenFailure("503 Service Unavailable");
    for (int failures = 1; failures <= 4; failures++) {
        REQUIRE(c.auth->force_refresh(c.auth) == 0);
        c.run_until([&] { return c.client()->refresh_failures == failures; }, std::chrono::seconds(5));
        REQUIRE(c.client()->refresh_failures == failures);
    }

    CHECK(offers.asked.size() == 1);
    CHECK(c.states.size() == 1);
    CHECK(std::string(cstr_str(&c.client()->provider_url)) == a.url("/oidc"));
}

// A closed client starts no request: a login started on one fails at once, through the callback, and leaves no
// request behind (tlsuv #441: tlsuv_http_req() gives NULL on a closed client).
TEST_CASE("oidc-login-started-on-a-closed-client-fails-at-once", "[oidc]") {
    FakeOidcEndpoint server;
    TestClient c(server, 0);
    REQUIRE(oidc_client_close(&c.clt, [](oidc_client_t *) {}) == 0);

    c.start();

    CHECK(c.result.calls == 1);
    CHECK(c.result.status == OIDC_TOKEN_FAILED);
    CHECK(c.clt.request == nullptr);
    CHECK(server.authorize_count.load() == 0);
}
