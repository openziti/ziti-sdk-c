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

#include <catch2/generators/catch_generators.hpp>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <cstdarg>
#include <cstdio>
#include <functional>

namespace {

// CSR_PEM is an opaque string to oidc.c. SESSION_CERT_PEM is deliberately NOT a parseable
// certificate (oidc.c loads session_cert, so tests that need a real one use FAKE_CERT_PEM below)
constexpr const char *CSR_PEM =
    "-----BEGIN CERTIFICATE REQUEST-----\nQUFBQQ==\n-----END CERTIFICATE REQUEST-----\n";
constexpr const char *SESSION_CERT_PEM =
    "-----BEGIN CERTIFICATE-----\nQkJCQg==\n-----END CERTIFICATE-----\n";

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
    // the key and cert of every X509 credential the chains carried, in order. borrowed: they belong to the client,
    // which frees a pair only after the callback that replaces it has returned
    std::vector<zt_x509> certs;
    // runs inside every OIDC_TOKEN_OK callback, after the chain was recorded
    std::function<void(oidc_client_t *, const ziti_credential_t *)> inspect;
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
                auto *chain = (const ziti_credential_t *) data;
                e->log.push_back("token");
                e->tokens++;
                e->token = zt_credentials_token(chain);
                for (auto *cred = chain; cred != nullptr; cred = cred->next) {
                    if (cred->type == ZITI_CRED_TYPE_X509) e->certs.push_back(cred->x509);
                }
                if (e->inspect) e->inspect(c, chain);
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

TEST_CASE("oidc-pop-login-omits-csr-when-not-set", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    PopClient c(server, 3000, Creds::Cert); // an identity cert: the client does not ask for a session cert
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return c.ev.tokens > 0; }, std::chrono::seconds(5));
    REQUIRE(c.ev.tokens == 1);

    auto logins = server.bodies(LOGIN_CERT_PATH);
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

// the controller signs the CSR of a login when the code is exchanged, and rejects the exchange when it cannot. an
// identity without a cert has nothing to fall back on: the failure is reported once, without a retry
TEST_CASE("oidc-pop-invalid-csr-is-reported-once-without-retry", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.scriptToken("400 Bad Request",
                       R"({"error":"invalid_request","error_description":"invalid CSR: asn1: syntax error"})");
    PopClient c(server, 60000);
    c.clt.session_cert_enabled = true;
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

namespace {

// waits until the client has delivered `want` tokens
void authAndRefresh(PopClient &c, int want) {
    c.pumpUntil([&] { return c.ev.tokens == want; }, std::chrono::seconds(5));
    REQUIRE(c.ev.tokens == want);
}

std::string csrOfLogin(const std::string &body) {
    json_object *b = parseBody(body);
    json_object *csr = json_object_object_get(b, "csrPem");
    std::string out = csr ? json_object_get_string(csr) : "";
    json_object_put(b);
    return out;
}

// win32crypto writes the older header, "NEW CERTIFICATE REQUEST", which the controller takes as well
bool isCsrPem(const std::string &pem) {
    return pem.find("-----BEGIN CERTIFICATE REQUEST-----") != std::string::npos ||
           pem.find("-----BEGIN NEW CERTIFICATE REQUEST-----") != std::string::npos;
}

} // namespace

TEST_CASE("oidc-pop-login-generates-a-key-and-a-csr", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);

    auto logins = server.bodies(LOGIN_JWT_PATH);
    REQUIRE(logins.size() == 1);
    CHECK(isCsrPem(csrOfLogin(logins[0])));
    CHECK(c.clt.pending_key != nullptr); // no cert came back: the key waits for the next login
}

// an identity with a cert logs in without a session cert when the controller rejects the CSR of its login: the login
// restarts once, without a CSR, and the session cert is not asked for over HTTP, which the same signer would refuse
TEST_CASE("oidc-pop-a-rejected-csr-falls-back-to-a-login-without-one", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.scriptToken("400 Bad Request",
                       R"({"error":"invalid_request","error_description":"invalid CSR: could not sign cert"})");
    server.issueHttpCerts(3600); // would be answered, if it were asked
    PopClient c(server, 60000, Creds::Cert);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);
    c.pumpFor(std::chrono::milliseconds(300));

    CHECK(c.ev.failures == 0);
    CHECK(c.ev.token == FAKE_JWT);
    auto logins = server.bodies(LOGIN_CERT_PATH);
    REQUIRE(logins.size() == 2);
    CHECK(isCsrPem(csrOfLogin(logins[0])));
    CHECK(csrOfLogin(logins[1]).empty());
    CHECK(server.certBodies().empty());

    // the token comes with the identity cert, and the client keeps no key for a cert that will not come
    REQUIRE(c.ev.certs.size() == 1);
    CHECK(c.ev.certs[0].cert == c.x509.cert);
    CHECK(c.clt.pending_key == nullptr);
    CHECK(c.clt.csr_pem == nullptr);
    CHECK(c.clt.session_pair.cert == nullptr);
    CHECK(c.clt.cert_req == nullptr);
}

// a login of its own asks for a session cert again: the controller may have been fixed
TEST_CASE("oidc-pop-a-login-of-its-own-asks-again-after-a-rejected-csr", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.scriptToken("400 Bad Request", R"({"error":"invalid_request","error_description":"invalid CSR"})");
    PopClient c(server, 60000, Creds::Cert);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);
    REQUIRE(c.ev.certs.size() == 1);
    CHECK(c.ev.certs[0].cert == c.x509.cert);

    server.issueCerts(3600);
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 2);

    auto logins = server.bodies(LOGIN_CERT_PATH);
    REQUIRE(logins.size() == 3); // the rejected one, the one without a CSR, and this one
    CHECK(csrOfLogin(logins[1]).empty());
    CHECK(isCsrPem(csrOfLogin(logins[2])));
    REQUIRE(c.ev.certs.size() == 2);
    CHECK(c.ev.certs[1].cert == c.clt.session_pair.cert);
    CHECK(c.clt.session_pair_src == OIDC_PAIR_LOGIN);
}

// only the rejection of a CSR is worked around: any other 400 is a failure, as it was
TEST_CASE("oidc-pop-a-400-that-is-not-about-the-csr-is-not-worked-around", "[oidc][oidc-pop]") {
    SECTION("another error") {
        FakeEdgeEndpoint server;
        server.scriptToken("400 Bad Request", R"({"error":"invalid_grant","error_description":"code expired"})");
        PopClient c(server, 60000, Creds::Cert);
        c.clt.session_cert_enabled = true;
        REQUIRE(c.start() == 0);
        c.pumpUntil([&] { return c.ev.failures > 0; }, std::chrono::seconds(5));
        REQUIRE(c.ev.failures == 1);
        c.pumpFor(std::chrono::milliseconds(300));
        CHECK(c.ev.failures == 1);
        CHECK(server.bodies(LOGIN_CERT_PATH).size() == 1);
    }
    SECTION("no CSR was sent") {
        FakeEdgeEndpoint server;
        server.scriptToken("400 Bad Request", R"({"error":"invalid_request","error_description":"nope"})");
        PopClient c(server, 60000, Creds::Cert); // a cert identity that does not ask for a session cert
        REQUIRE_FALSE(c.clt.session_cert_enabled);
        REQUIRE(c.start() == 0);
        c.pumpUntil([&] { return c.ev.failures > 0; }, std::chrono::seconds(5));
        REQUIRE(c.ev.failures == 1);
        c.pumpFor(std::chrono::milliseconds(300));
        CHECK(c.ev.failures == 1);
        CHECK(server.bodies(LOGIN_CERT_PATH).size() == 1);
    }
}

TEST_CASE("oidc-pop-session-cert-arrives-as-a-pair-with-the-token", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueCerts(3600);
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);

    // one callback, one chain: the token and the pair it is bound to, which the client keeps owning
    CHECK(c.ev.token == FAKE_JWT);
    REQUIRE(c.ev.certs.size() == 1);
    CHECK(c.ev.certs[0].key != nullptr);
    CHECK(c.ev.certs[0].cert != nullptr);
    CHECK(c.clt.session_pair.key == c.ev.certs[0].key);
    CHECK(c.clt.session_pair.cert == c.ev.certs[0].cert);

    // the client presents it on its own TLS context from now on and keeps only what it needs to rotate it
    CHECK(c.clt.pending_key == nullptr);
    CHECK(c.clt.csr_pem == nullptr);
    uv_timeval64_t now;
    uv_gettimeofday(&now);
    CHECK(c.clt.session_cert_rotate_at > now.tv_sec + 2300); // two thirds of the hour
    CHECK(c.clt.session_cert_rotate_at < now.tv_sec + 2500);
}

TEST_CASE("oidc-pop-empty-session-cert-is-ignored", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.scriptToken("200 OK", std::string(R"({"access_token":")") + FAKE_JWT +
                                 R"(","refresh_token":")" + FAKE_JWT + R"(","session_cert":""})");
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);

    CHECK(c.ev.certs.empty());
    CHECK(c.clt.session_pair.cert == nullptr);
    CHECK(c.clt.pending_key != nullptr); // still waiting for its cert
}

TEST_CASE("oidc-pop-unparseable-session-cert-is-dropped", "[oidc][oidc-pop]") {
    // the token is still delivered: refusing it would turn a bad cert into a login loop
    FakeEdgeEndpoint server;
    server.setSessionCert(SESSION_CERT_PEM); // deliberately not a certificate
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);

    CHECK(c.ev.certs.empty());
    CHECK(c.clt.session_pair.cert == nullptr);
}

TEST_CASE("oidc-pop-cert-for-another-key-is-dropped", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.setSessionCert(FAKE_CERT_PEM); // a good cert, but not for the key of the CSR
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);

    CHECK(c.ev.token == FAKE_JWT);
    CHECK(c.ev.certs.empty());
    CHECK(c.clt.session_pair.cert == nullptr);
}

TEST_CASE("oidc-pop-the-refresh-timer-wakes-for-the-rotation", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueCerts(60);
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);

    // the token is good for decades, the cert for a minute: the next wake-up is two thirds into the cert's life
    uint64_t due = uv_timer_get_due_in(c.clt.timer);
    CHECK(due >= 35000);
    CHECK(due <= 41000);
}

TEST_CASE("oidc-pop-a-due-rotation-sends-a-new-csr-and-delivers-the-new-pair", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueCerts(3600);
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);
    REQUIRE(c.ev.certs.size() == 1);

    c.clt.session_cert_rotate_at = 1; // due long ago
    REQUIRE(oidc_client_refresh(&c.clt) == 0);
    authAndRefresh(c, 2);

    auto tok = server.bodies(TOKEN_PATH); // [0] code exchange, [1] refresh
    REQUIRE(tok.size() == 2);
    CHECK(tok[1].find("csr_pem=") != std::string::npos);
    // a form parser reads a bare '+' as a space, and the base64 of a CSR has them: the form goes out percent-encoded
    // (tlsuv before v0.46.7 left '+' as it was)
    CHECK(tok[1].find('+') == std::string::npos);
    REQUIRE(c.ev.certs.size() == 2);
    CHECK(c.ev.certs[1].key != c.ev.certs[0].key); // a new key for the new cert
    CHECK(c.clt.session_pair.cert == c.ev.certs[1].cert);
    CHECK_FALSE(c.clt.csr_rotate);                 // a successful response settles the rotation
    CHECK(c.clt.session_cert_rotate_at > 1);       // and the next one is scheduled
}

TEST_CASE("oidc-pop-a-refresh-before-the-rotation-is-due-sends-no-csr", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueCerts(3600);
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);

    REQUIRE(oidc_client_refresh(&c.clt) == 0);
    authAndRefresh(c, 2);

    auto tok = server.bodies(TOKEN_PATH);
    REQUIRE(tok.size() == 2);
    CHECK(tok[1].find("csr_pem=") == std::string::npos); // or the controller would mint a cert every cycle
    // the cert in use is still presented, and chained with the new token: the same pair, not a new one
    REQUIRE(c.ev.certs.size() == 2);
    CHECK(c.ev.certs[1].cert == c.ev.certs[0].cert);
    CHECK(c.ev.certs[1].key == c.ev.certs[0].key);
    CHECK(c.clt.session_pair.cert == c.ev.certs[0].cert);
}

TEST_CASE("oidc-pop-rotation-without-cert-in-response", "[oidc][oidc-pop]") {
    // the controller ignores csr_pem for sessions that are not cert-bound: the refresh succeeds with no
    // session_cert, which must not look like a failure
    FakeEdgeEndpoint server;
    server.issueCerts(3600);
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);

    server.issueCerts(0);
    c.clt.session_cert_rotate_at = 1;
    REQUIRE(oidc_client_refresh(&c.clt) == 0);
    authAndRefresh(c, 2);

    CHECK(c.ev.failures == 0);
    REQUIRE(c.ev.certs.size() == 2);
    CHECK(c.ev.certs[1].cert == c.ev.certs[0].cert); // the cert in use stays, and is chained again
    CHECK_FALSE(c.clt.csr_rotate);
    CHECK(c.clt.session_cert_rotate_at == 0); // gave up rotating
    CHECK(c.clt.session_pair.cert == c.ev.certs[0].cert);
}

// the controller answers a rotation with a cert that cannot be used: the cert in use stays, and the rotation is tried
// again later with the same key, not given up as it is when the controller issues no cert
TEST_CASE("oidc-pop-an-unusable-cert-in-a-rotation-is-tried-again-later", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueCerts(3600);
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);
    REQUIRE(c.ev.certs.size() == 1);

    server.scriptToken("200 OK", std::string(R"({"access_token":")") + FAKE_JWT + R"(","refresh_token":")" +
                                 FAKE_JWT + R"(","session_cert":"not a certificate"})");
    c.clt.session_cert_rotate_at = 1; // due long ago
    REQUIRE(oidc_client_refresh(&c.clt) == 0);
    authAndRefresh(c, 2);

    // the cert in use stays, chained with the new token
    REQUIRE(c.ev.certs.size() == 2);
    CHECK(c.ev.certs[1].cert == c.ev.certs[0].cert);
    CHECK(c.clt.session_pair.cert == c.ev.certs[0].cert);
    // and the rotation is due again later, with the key of its CSR waiting
    uv_timeval64_t now;
    uv_gettimeofday(&now);
    CHECK(c.clt.session_cert_rotate_at > now.tv_sec);
    CHECK(c.clt.pending_key != nullptr);

    // when it is due, the next refresh carries the CSR of the same key, and the new pair arrives
    c.clt.session_cert_rotate_at = 1;
    REQUIRE(oidc_client_refresh(&c.clt) == 0);
    authAndRefresh(c, 3);
    auto tok = server.bodies(TOKEN_PATH); // [0] code exchange, [1] and [2] the refreshes that rotate
    REQUIRE(tok.size() == 3);
    CHECK_FALSE(fakeEdgeFormValue(tok[1], "csr_pem").empty());
    CHECK(fakeEdgeFormValue(tok[1], "csr_pem") == fakeEdgeFormValue(tok[2], "csr_pem"));
    REQUIRE(c.ev.certs.size() == 3);
    CHECK(c.ev.certs[2].cert != c.ev.certs[0].cert);
    CHECK(c.clt.session_pair.cert == c.ev.certs[2].cert);
}

TEST_CASE("oidc-pop-failed-rotation-stays-pending", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueCerts(3600);
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);

    server.scriptToken("503 Service Unavailable", R"({"error":"server_error"})");
    c.clt.session_cert_rotate_at = 1;
    REQUIRE(oidc_client_refresh(&c.clt) == 0);
    c.pumpUntil([&] { return server.bodies(TOKEN_PATH).size() == 2; }, std::chrono::seconds(5));
    REQUIRE(server.bodies(TOKEN_PATH).size() == 2);
    c.pumpFor(std::chrono::milliseconds(200));

    // transient failure: nobody was told, and the next refresh carries the CSR of the same key again
    CHECK(c.ev.tokens == 1);
    CHECK(c.ev.failures == 0);
    CHECK(c.clt.csr_rotate);
    CHECK(c.clt.pending_key != nullptr);
}

TEST_CASE("oidc-pop-a-restarted-login-submits-a-csr-for-a-new-key", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueCerts(3600);
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);

    // a refresh that is rejected for good makes oidc.c restart the whole login itself; ziti.c is not involved
    server.scriptToken("400 Bad Request", R"({"error":"invalid_grant"})");
    REQUIRE(oidc_client_refresh(&c.clt) == 0);
    c.pumpUntil([&] { return c.ev.tokens == 2; }, std::chrono::seconds(10));
    REQUIRE(c.ev.tokens == 2);

    auto logins = server.bodies(LOGIN_JWT_PATH);
    REQUIRE(logins.size() == 2);
    auto first = csrOfLogin(logins[0]);
    auto second = csrOfLogin(logins[1]);
    CHECK_FALSE(first.empty());
    CHECK_FALSE(second.empty());
    CHECK(first != second);          // the first key stayed with its cert, the new login has its own
    REQUIRE(c.ev.certs.size() == 2);
    CHECK(c.ev.certs[1].key != c.ev.certs[0].key);
}

namespace {
// whether a delivered pair can still be used: ASan fails the test when the client freed it
bool pairIsAlive(const zt_x509 &pair) {
    char *pem = nullptr;
    size_t len = 0;
    bool alive = pair.cert->get_text(pair.cert) != nullptr && pair.key->to_pem(pair.key, &pem, &len) == 0 && len > 0;
    free(pem);
    return alive;
}
} // namespace

TEST_CASE("oidc-pop-the-replaced-pair-is-alive-in-the-callback-that-replaces-it", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueCerts(3600);
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);
    REQUIRE(c.ev.certs.size() == 1);

    // the second delivery replaces the first pair: whoever holds it (ztx's TLS contexts) is told about the new one
    // by this very callback, so the old one must still be there
    bool alive = false;
    c.ev.inspect = [&](oidc_client_t *, const ziti_credential_t *) {
        if (c.ev.certs.size() == 2) alive = pairIsAlive(c.ev.certs[0]);
    };
    c.clt.session_cert_rotate_at = 1; // due long ago
    REQUIRE(oidc_client_refresh(&c.clt) == 0);
    authAndRefresh(c, 2);

    CHECK(alive);
    REQUIRE(c.ev.certs.size() == 2);
    CHECK(c.ev.certs[1].cert != c.ev.certs[0].cert);
    // and it is freed once the callback has returned
    CHECK(c.clt.retired_pair.cert == nullptr);
    CHECK(c.clt.retired_pair.key == nullptr);
}

TEST_CASE("oidc-pop-an-abandoned-pair-is-retired-until-the-next-callback", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueCerts(3600);
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);
    REQUIRE(c.ev.certs.size() == 1);
    const zt_x509 first = c.ev.certs[0];

    // a refresh that is rejected for good restarts the whole login with a new key: the first pair is abandoned,
    // but nobody was told yet, so it stays alive until the delivery for the new login has returned
    bool alive = false;
    const void *retired_in_callback = nullptr;
    const void *held_in_callback = nullptr;
    c.ev.inspect = [&](oidc_client_t *clt, const ziti_credential_t *) {
        if (c.ev.certs.size() != 2) return;
        alive = pairIsAlive(first);
        retired_in_callback = clt->retired_pair.cert;
        held_in_callback = clt->session_pair.cert;
    };
    server.scriptToken("400 Bad Request", R"({"error":"invalid_grant"})");
    REQUIRE(oidc_client_refresh(&c.clt) == 0);
    c.pumpUntil([&] { return c.ev.tokens == 2; }, std::chrono::seconds(10));
    REQUIRE(c.ev.tokens == 2);

    CHECK(alive);
    CHECK(retired_in_callback == first.cert);
    REQUIRE(c.ev.certs.size() == 2);
    CHECK(held_in_callback == c.ev.certs[1].cert);
    CHECK(c.clt.retired_pair.cert == nullptr); // freed after the callback returned
}

TEST_CASE("oidc-pop-close-does-not-read-the-lent-identity", "[oidc][oidc-pop]") {
    // the identity cert is lent for the logins: a caller may let it go before it closes the client
    // (tests/integ/oidc-tests.cpp does), so closing reads none of it, with a session pair to let go of or without
    FakeEdgeEndpoint server;
    bool with_pair = GENERATE(true, false);
    if (with_pair) server.issueCerts(3600);
    PopClient c(server, 3000, Creds::Cert);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);
    CHECK((c.clt.session_pair.cert != nullptr) == with_pair);

    auto *lent = new zt_x509{c.x509.key, c.x509.cert};
    c.clt.x509 = lent;
    delete lent; // ASan reports a read of it when ~PopClient closes the client
}

TEST_CASE("oidc-pop-the-identity-cert-is-chained-when-there-is-no-session-pair", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    PopClient c(server, 3000, Creds::Cert);
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);

    CHECK(c.ev.token == FAKE_JWT);
    REQUIRE(c.ev.certs.size() == 1);
    CHECK(c.ev.certs[0].key == c.x509.key);
    CHECK(c.ev.certs[0].cert == c.x509.cert);
    CHECK(c.clt.session_pair.cert == nullptr);
}

TEST_CASE("oidc-pop-an-identity-without-a-cert-chains-the-token-alone", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    PopClient c(server); // an ext token and no identity cert: it asks for a session cert, and the endpoint has none to give
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);

    CHECK(c.ev.token == FAKE_JWT);
    CHECK(c.ev.certs.empty());
}

namespace {
struct AuthLog {
    int authenticated = 0;
    std::string token;
    bool has_cert = false; // the chain carried an X509 credential with a key and a cert
};

// collects what dump() prints
int collectDump(void *arg, const char *fmt, ...) {
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    static_cast<std::string *>(arg)->append(line);
    return n;
}
} // namespace

// an auth method made by new_oidc_auth asks for a session cert without being told to: that is what the SDK uses
TEST_CASE("oidc-pop-the-auth-method-asks-for-a-session-cert", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueCerts(3600);

    std::string json = R"({"path": "/oidc", "apiBaseUrls": [")" + server.url("") + R"("]})";
    api_path api{};
    REQUIRE(parse_api_path(&api, json.c_str(), json.size()) >= 0);

    zt_x509 creds{};
    uv_loop_t *loop = uv_loop_new();
    // the endpoint is plain HTTP, so the CA is never used
    ziti_auth_method_t *m = new_oidc_auth(loop, &api, FAKE_CERT_PEM, &creds);
    REQUIRE(m != nullptr);

    AuthLog out;
    REQUIRE(m->set_ext_jwt(m, FAKE_JWT) == 0);
    REQUIRE(m->start(m, [](void *ctx, ziti_auth_state state, const void *data) {
        auto *o = (AuthLog *) ctx;
        if (state == ZitiAuthStateFullyAuthenticated) {
            auto *chain = (const ziti_credential_t *) data;
            o->authenticated++;
            o->token = zt_credentials_token(chain);
            for (auto *cred = chain; cred != nullptr; cred = cred->next) {
                if (cred->type == ZITI_CRED_TYPE_X509 && cred->x509.key != nullptr && cred->x509.cert != nullptr) {
                    o->has_cert = true;
                }
            }
        }
    }, &out) == 0);

    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (out.authenticated == 0 && std::chrono::steady_clock::now() < deadline) {
        uv_run(loop, UV_RUN_NOWAIT);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    // one call carries the token and the pair it is bound to
    CHECK(out.authenticated == 1);
    CHECK(out.token == FAKE_JWT);
    CHECK(out.has_cert);

    auto logins = server.bodies(LOGIN_JWT_PATH);
    REQUIRE(logins.size() == 1);
    CHECK(isCsrPem(csrOfLogin(logins[0])));

    std::string dump;
    m->dump(m, collectDump, &dump);
    CHECK(dump.find("session cert requested[true] presented[true]") != std::string::npos);

    // the method owns the pair: freeing the method frees it
    m->stop(m);
    m->free(m);
    for (int i = 0; i < 10 && uv_run(loop, UV_RUN_ONCE) != 0; i++) {}
    uv_loop_delete(loop);
    free_api_path(&api);
}

namespace {

X509_REQ *parseCsr(const char *pem) {
    BIO *in = BIO_new_mem_buf(pem, -1);
    X509_REQ *req = PEM_read_bio_X509_REQ(in, nullptr, nullptr, nullptr);
    BIO_free(in);
    return req;
}

// the "csr" of the body of a request for a session cert
std::string csrOfPost(const std::string &body) {
    json_object *b = parseBody(body);
    json_object *csr = json_object_object_get(b, "csr");
    std::string out = csr ? json_object_get_string(csr) : "";
    json_object_put(b);
    return out;
}

// whether two CSRs (PEM) are for the same key
bool sameCsrKey(const std::string &a, const std::string &b) {
    X509_REQ *ra = parseCsr(a.c_str());
    X509_REQ *rb = parseCsr(b.c_str());
    bool same = false;
    if (ra != nullptr && rb != nullptr) {
        EVP_PKEY *ka = X509_REQ_get0_pubkey(ra); // owned by the request
        EVP_PKEY *kb = X509_REQ_get0_pubkey(rb);
        same = ka != nullptr && kb != nullptr && EVP_PKEY_eq(ka, kb) == 1;
    }
    X509_REQ_free(ra);
    X509_REQ_free(rb);
    return same;
}

// the HTTP step fails: the token is delivered anyway with what the client holds, and the next delivery tries again
void checkFailedHttpStep(Creds creds, const char *status, const char *body) {
    FakeEdgeEndpoint server;
    server.scriptCert(status, body);
    PopClient c(server, 3000, creds);
    c.clt.session_cert_enabled = true; // a cert identity has to ask, an ext-JWT identity asks anyway
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);

    CHECK(c.ev.token == FAKE_JWT);
    CHECK(server.certBodies().size() == 1);
    CHECK(c.clt.cert_req == nullptr);
    CHECK(c.clt.session_pair.cert == nullptr);
    if (creds == Creds::Cert) {
        REQUIRE(c.ev.certs.size() == 1);
        CHECK(c.ev.certs[0].cert == c.x509.cert); // the identity cert
    } else {
        CHECK(c.ev.certs.empty());
    }

    // the next delivery asks again, for the same key, and the pair arrives with it
    server.issueHttpCerts(3600);
    REQUIRE(oidc_client_refresh(&c.clt) == 0);
    authAndRefresh(c, 2);
    auto posts = server.certBodies();
    REQUIRE(posts.size() == 2);
    CHECK(sameCsrKey(csrOfPost(posts[0]), csrOfPost(posts[1])));
    REQUIRE_FALSE(c.ev.certs.empty());
    CHECK(c.clt.session_pair.cert != nullptr);
    CHECK(c.ev.certs.back().cert == c.clt.session_pair.cert);
}
} // namespace

TEST_CASE("oidc-pop-no-login-cert-starts-the-http-step", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueHttpCerts(3600); // the token response of the login has no session_cert
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);
    c.pumpFor(std::chrono::milliseconds(200));

    auto posts = server.certBodies();
    REQUIRE(posts.size() == 1);
    auto auth = server.certAuth();
    REQUIRE(auth.size() == 1);
    CHECK(auth[0] == std::string("Bearer ") + FAKE_JWT);
    // the CSR of the login: the key that waited for its cert is the key of the pair
    auto logins = server.bodies(LOGIN_JWT_PATH);
    REQUIRE(logins.size() == 1);
    CHECK(csrOfPost(posts[0]) == csrOfLogin(logins[0]));

    // one delivery, which waited for the step: the token and the pair
    CHECK(c.ev.tokens == 1);
    CHECK(c.ev.token == FAKE_JWT);
    REQUIRE(c.ev.certs.size() == 1);
    CHECK(c.clt.session_pair.cert == c.ev.certs[0].cert);
    CHECK(c.clt.session_pair.key == c.ev.certs[0].key);
    CHECK(c.clt.session_pair_src == OIDC_PAIR_HTTP);
    CHECK(c.clt.pending_key == nullptr);
    CHECK(c.clt.cert_req == nullptr);
}

// the controller reads the secondary ext JWT of an identity from the request, and a request for a session cert needs
// the full authentication: it carries the ext tokens of the client with the access token, as the logins do
TEST_CASE("oidc-pop-the-http-step-carries-the-ext-tokens", "[oidc][oidc-pop]") {
    // payload {"iss":"secondary","exp":4000000000}
    const std::string secondaryJwt = "eyJhbGciOiJub25lIn0.eyJpc3MiOiJzZWNvbmRhcnkiLCJleHAiOjQwMDAwMDAwMDB9.sig";

    FakeEdgeEndpoint server;
    server.issueHttpCerts(3600);
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    auto *secondary = (zt_jwt *) calloc(1, sizeof(zt_jwt));
    REQUIRE(zt_jwt_parse(secondaryJwt.c_str(), secondary) == 0);
    model_map_set(&c.clt.ext_tokens, cstr_str(&secondary->issuer), secondary);
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);
    c.pumpFor(std::chrono::milliseconds(200));

    auto auth = server.certAuthHeaders();
    REQUIRE(auth.size() == 1);
    auto carries = [&](const std::string &token) {
        return std::find(auth[0].begin(), auth[0].end(), "Bearer " + token) != auth[0].end();
    };
    CHECK(carries(FAKE_JWT));     // the access token (the fake endpoint hands out FAKE_JWT, which is also an ext token)
    CHECK(carries(secondaryJwt)); // the other ext token
    CHECK(c.ev.certs.size() == 1);
}

TEST_CASE("oidc-pop-a-login-cert-is-not-requested-over-http", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueCerts(3600);     // the login brings a cert
    server.issueHttpCerts(3600); // and the step would too
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);
    c.pumpFor(std::chrono::milliseconds(200));

    CHECK(server.certBodies().empty());
    CHECK(c.clt.session_pair_src == OIDC_PAIR_LOGIN);
    REQUIRE(c.ev.certs.size() == 1);
    CHECK(c.clt.session_pair.cert == c.ev.certs[0].cert);
}

TEST_CASE("oidc-pop-a-failed-http-step-still-delivers-the-token", "[oidc][oidc-pop]") {
    SECTION("a server error, an ext-JWT identity") {
        checkFailedHttpStep(Creds::ExtJwt, "500 Internal Server Error", R"({"error":{"message":"boom"}})");
    }
    SECTION("unauthorized, a cert identity") {
        checkFailedHttpStep(Creds::Cert, "401 Unauthorized", R"({"error":{"code":"UNAUTHORIZED"}})");
    }
    SECTION("an answer that does not parse") {
        checkFailedHttpStep(Creds::ExtJwt, "201 Created", "not json");
    }
    SECTION("an answer without a certificate, a cert identity") {
        checkFailedHttpStep(Creds::Cert, "201 Created", R"({"data":{}})");
    }
}

// the connection of the HTTP step died without a word: a forced refresh (the app says the network is back) gives up on
// that request and starts over, it does not wait for the request's timeout
TEST_CASE("oidc-pop-a-forced-refresh-gives-up-on-a-hung-http-step", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueHttpCerts(3600);
    server.holdCertRequests(1); // the first request is never answered, the next one is
    PopClient c(server);
    c.clt.session_cert_enabled = true; // the login brings no cert: the HTTP step follows
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return c.clt.cert_req != nullptr; }, std::chrono::seconds(5));
    REQUIRE(c.clt.cert_req != nullptr);
    c.pumpFor(std::chrono::milliseconds(300));
    CHECK(c.clt.cert_req != nullptr); // still waiting
    CHECK(c.ev.tokens == 0);          // the token waits for its cert

    REQUIRE(oidc_client_refresh(&c.clt) == 0);

    c.pumpUntil([&] { return c.ev.tokens > 0; }, std::chrono::seconds(5));
    REQUIRE(c.ev.tokens == 1);
    CHECK(c.ev.token == FAKE_JWT);
    CHECK(c.clt.cert_req == nullptr);
    REQUIRE(c.ev.certs.size() == 1);
    CHECK(c.ev.certs[0].cert == c.clt.session_pair.cert);
}

// nobody forces a refresh: the request gives up on its own, and the token that waited for it is delivered without a
// cert, as for any other failure of the step. the next delivery asks again
TEST_CASE("oidc-pop-a-hung-http-step-times-out", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueHttpCerts(3600);
    server.holdCertRequests(1); // the first request is never answered, the next one is
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    c.clt.cert_request_timeout = 300;
    REQUIRE(c.start() == 0);

    c.pumpUntil([&] { return c.clt.cert_req != nullptr; }, std::chrono::seconds(5));
    REQUIRE(c.clt.cert_req != nullptr);
    CHECK(c.ev.tokens == 0); // the token waits for its cert

    authAndRefresh(c, 1);
    CHECK(c.ev.token == FAKE_JWT);
    CHECK(c.clt.cert_req == nullptr);
    CHECK(c.ev.certs.empty());
    CHECK(c.clt.session_pair.cert == nullptr);

    REQUIRE(oidc_client_refresh(&c.clt) == 0);
    authAndRefresh(c, 2);
    auto posts = server.certBodies();
    REQUIRE(posts.size() == 2);
    CHECK(sameCsrKey(csrOfPost(posts[0]), csrOfPost(posts[1])));
    REQUIRE(c.ev.certs.size() == 1);
    CHECK(c.clt.session_pair.cert == c.ev.certs[0].cert);
}

TEST_CASE("oidc-pop-an-http-pair-is-renewed-after-a-due-refresh", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueHttpCerts(3600);
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);
    REQUIRE(c.ev.certs.size() == 1);
    CHECK(c.clt.session_pair_src == OIDC_PAIR_HTTP);
    const zt_x509 first = c.ev.certs[0];

    // the renewal replaces the cert and keeps the key: the first cert has to be there until the callback that
    // delivers the second has returned
    bool alive = false;
    c.ev.inspect = [&](oidc_client_t *, const ziti_credential_t *) {
        if (c.ev.certs.size() == 2) alive = pairIsAlive(first);
    };
    c.clt.session_cert_rotate_at = 1; // due long ago
    REQUIRE(oidc_client_refresh(&c.clt) == 0);
    authAndRefresh(c, 2);

    // an HTTP pair is renewed by asking again, so the refresh carries no CSR
    auto tok = server.bodies(TOKEN_PATH); // [0] code exchange, [1] refresh
    REQUIRE(tok.size() == 2);
    CHECK(tok[1].find("csr_pem=") == std::string::npos);
    auto posts = server.certBodies();
    REQUIRE(posts.size() == 2);
    CHECK(sameCsrKey(csrOfPost(posts[0]), csrOfPost(posts[1])));

    REQUIRE(c.ev.certs.size() == 2);
    CHECK(c.ev.certs[1].key == first.key);
    CHECK(c.ev.certs[1].cert != first.cert);
    CHECK(alive);
    CHECK(c.clt.session_pair.cert == c.ev.certs[1].cert);
    CHECK(c.clt.session_pair_src == OIDC_PAIR_HTTP);
    CHECK(c.clt.retired_pair.cert == nullptr); // freed after the callback returned, and the key stayed
    CHECK(c.clt.retired_pair.key == nullptr);
    CHECK(c.clt.session_cert_rotate_at > 1);
}

TEST_CASE("oidc-pop-an-identity-without-a-cert-sends-a-csr-unrequested", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    PopClient c(server); // an ext token and no identity cert; session_cert_enabled is not set
    REQUIRE_FALSE(c.clt.session_cert_enabled);
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);

    auto logins = server.bodies(LOGIN_JWT_PATH);
    REQUIRE(logins.size() == 1);
    CHECK(isCsrPem(csrOfLogin(logins[0])));
}

TEST_CASE("oidc-pop-a-cert-identity-that-did-not-ask-sends-no-csr", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueCerts(3600);
    server.issueHttpCerts(3600); // both ways to get a cert are open, neither is used
    PopClient c(server, 3000, Creds::Cert);
    REQUIRE_FALSE(c.clt.session_cert_enabled);
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);
    c.pumpFor(std::chrono::milliseconds(200));

    auto logins = server.bodies(LOGIN_CERT_PATH);
    REQUIRE(logins.size() == 1);
    CHECK(csrOfLogin(logins[0]).empty());
    CHECK(server.certBodies().empty());
    CHECK(c.clt.session_pair.cert == nullptr);
    REQUIRE(c.ev.certs.size() == 1);
    CHECK(c.ev.certs[0].cert == c.x509.cert); // the identity cert is what is chained
}


TEST_CASE("oidc-pop-a-failed-renewal-is-not-retried-at-once", "[oidc][oidc-pop]") {
    FakeEdgeEndpoint server;
    server.issueHttpCerts(3600);
    PopClient c(server);
    c.clt.session_cert_enabled = true;
    REQUIRE(c.start() == 0);
    authAndRefresh(c, 1);
    REQUIRE(c.clt.session_pair_src == OIDC_PAIR_HTTP);
    REQUIRE(c.ev.certs.size() == 1);
    const zt_x509 first = c.ev.certs[0];

    // the cert is due and the controller keeps failing the request for a new one (a path it does not serve: 404)
    server.issueHttpCerts(0);
    c.clt.session_cert_rotate_at = 1;
    REQUIRE(oidc_client_refresh(&c.clt) == 0);
    authAndRefresh(c, 2);

    // the token is delivered with the pair the client holds
    REQUIRE(c.ev.certs.size() == 2);
    CHECK(c.ev.certs[1].cert == first.cert);
    CHECK(c.clt.session_pair.cert == first.cert);

    // and nothing happens at once: a refresh that is armed for "now" would refresh, ask again, fail again, and deliver
    // again, as fast as the controller answers
    c.pumpFor(std::chrono::milliseconds(500));
    CHECK(c.ev.tokens == 2);
    CHECK(server.bodies(TOKEN_PATH).size() == 2);  // the code exchange and the one refresh
    CHECK(server.certBodies().size() == 2);        // the first ask and the one renewal that failed
    uv_timeval64_t now;
    uv_gettimeofday(&now);
    CHECK(c.clt.session_cert_rotate_at > now.tv_sec + 20); // the renewal is due later now
    CHECK(uv_timer_get_due_in(c.clt.timer) >= 20000);      // and the next wake-up is not sooner
}
