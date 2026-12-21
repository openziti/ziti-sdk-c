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

// Covers the CSR-at-login flow in library/oidc.c: the CSR carried in the login
// body, the session_cert returned with the token, and CSR rotation on refresh.
//
// Like tests/oidc_auth_retry_tests.cpp these drive oidc_client_t directly against
// a loopback HTTP endpoint (tests/fake_edge_endpoint.h; discovery is skipped by
// hand-populating clt.config), so they cannot exercise TLS: cert *installation*
// is covered manually.

#include "fake_edge_endpoint.h" // first: it includes <map>

#include "auth_method.h"
#include "oidc.h"
#include <ziti/model_collections.h>
#include <tlsuv/tlsuv.h>

namespace {

// CSR_PEM is an opaque string to oidc.c
constexpr const char *CSR_PEM =
    "-----BEGIN CERTIFICATE REQUEST-----\nQUFBQQ==\n-----END CERTIFICATE REQUEST-----\n";

// A self-signed throwaway, only ever handed to tls->load_cert() so that auth_cb()
// picks the /oidc/login/cert leg. It is the cert of none of the keys the tests make, so
// tls->set_own_cert() refuses to pair it with one (oidc-pop-cert-for-another-key-is-dropped
// relies on that), and the fake endpoint is plain HTTP, so no handshake ever uses it.
// (the same cert tests/oidc_auth_retry_tests.cpp uses)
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

// what the client's callbacks saw, in order. All callbacks run on the test
// thread (the test pumps the uv loop), so no locking is needed.
struct Events {
    std::vector<std::string> log;
    std::string token;           // the token of the last OIDC_TOKEN_OK
    int tokens = 0;
    int failures = 0;
};

// Which credential the client presents. It decides which login leg auth_cb() picks:
// an identity cert goes to /oidc/login/cert, an ext token to /oidc/login/ext-jwt.
enum class Creds { ExtJwt, Cert };

// An oidc_client_t wired up without discovery: the two endpoints from the OIDC
// config and either one non-expired ext token or an identity cert.
struct PopClient {
    uv_loop_t *loop{};
    tls_context *tls{};
    oidc_client_t clt{};
    Events ev{};
    zt_x509 x509{};

    explicit PopClient(const FakeEdgeEndpoint &server, uint64_t retry_window_ms = 3000,
                       Creds creds = Creds::ExtJwt) {
        loop = uv_loop_new();
        tls = default_tls_context();
        REQUIRE(oidc_client_init(loop, &clt, server.url("/oidc").c_str(), tls) == 0);

        clt.auth_retry_window = retry_window_ms;
        clt.data = &ev;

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

    ~PopClient() {
        oidc_client_close(&clt, [](oidc_client_t *) {});
        for (int i = 0; i < 10 && uv_run(loop, UV_RUN_ONCE) != 0; i++) {}
        // clt.x509 points at our own member, so oidc_client_close does not free it
        zt_x509_drop(&x509);
        // uv_loop_new() heap-allocates the loop; uv_loop_close() alone leaks it
        uv_loop_delete(loop);
        tls->free_ctx(tls);
    }

    int start() {
        return oidc_client_start(&clt, [](oidc_client_t *c, enum oidc_status status, const void *data) {
            auto *e = (Events *) c->data;
            if (status == OIDC_TOKEN_OK) {
                e->log.push_back("token");
                e->tokens++;
                e->token = zt_credentials_token((const ziti_credential_t *) data);
            } else if (status == OIDC_TOKEN_FAILED) {
                e->log.push_back("failed");
                e->failures++;
            }
        });
    }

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

// the JSON login body as the controller would parse it
json_object *parseBody(const std::string &body) {
    json_object *j = json_tokener_parse(body.c_str());
    REQUIRE(j != nullptr);
    return j;
}

} // namespace

TEST_CASE("oidc-pop-login-carries-csr", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    PopClient c(server);
    REQUIRE(oidc_client_set_csr(&c.clt, CSR_PEM, false) == 0);
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return c.ev.tokens > 0; }, std::chrono::seconds(5));
    REQUIRE(c.ev.tokens == 1);

    auto logins = server.bodies(LOGIN_JWT_PATH);
    REQUIRE(logins.size() == 1);
    json_object *body = parseBody(logins[0]);
    json_object *csr = json_object_object_get(body, "csrPem");
    REQUIRE(csr != nullptr);
    CHECK(std::string(json_object_get_string(csr)) == CSR_PEM);
    json_object_put(body);
}

TEST_CASE("oidc-pop-login-omits-csr-when-not-set", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    PopClient c(server);
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return c.ev.tokens > 0; }, std::chrono::seconds(5));
    REQUIRE(c.ev.tokens == 1);

    auto logins = server.bodies(LOGIN_JWT_PATH);
    REQUIRE(logins.size() == 1);
    json_object *body = parseBody(logins[0]);
    CHECK(json_object_object_get(body, "csrPem") == nullptr);
    CHECK(json_object_object_get(body, "sdkInfo") != nullptr); // the rest of the body is intact
    json_object_put(body);
}

TEST_CASE("oidc-pop-cert-login-carries-csr", "[oidc][oidc-pop]") {
    // identities with a cert of their own log in over /oidc/login/cert and ask for a session cert too
    FakeEdgeEndpoint server;
    PopClient c(server, 3000, Creds::Cert);
    REQUIRE(oidc_client_set_csr(&c.clt, CSR_PEM, false) == 0);
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return c.ev.tokens > 0; }, std::chrono::seconds(5));
    REQUIRE(c.ev.tokens == 1);

    CHECK(server.bodies(LOGIN_JWT_PATH).empty());
    auto logins = server.bodies(LOGIN_CERT_PATH);
    REQUIRE(logins.size() == 1);
    json_object *body = parseBody(logins[0]);
    json_object *csr = json_object_object_get(body, "csrPem");
    REQUIRE(csr != nullptr);
    CHECK(std::string(json_object_get_string(csr)) == CSR_PEM);
    json_object_put(body);
}

TEST_CASE("oidc-pop-invalid-csr-is-reported-once-without-retry", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.scriptLogin("400 Bad Request",
                       R"({"error":"invalid_request","error_description":"invalid CSR: asn1: syntax error"})");
    PopClient c(server, 60000);
    REQUIRE(oidc_client_set_csr(&c.clt, CSR_PEM, false) == 0);
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return c.ev.failures > 0; }, std::chrono::seconds(5));
    REQUIRE(c.ev.failures == 1);

    c.pumpFor(std::chrono::milliseconds(500));
    CHECK(c.ev.failures == 1);
    CHECK(server.bodies(LOGIN_JWT_PATH).size() == 1);
}

TEST_CASE("oidc-pop-token-callback-carries-the-credentials", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    PopClient c(server);
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return c.ev.tokens > 0; }, std::chrono::seconds(5));
    REQUIRE(c.ev.tokens == 1);
    CHECK(c.ev.token == FAKE_JWT);
}
