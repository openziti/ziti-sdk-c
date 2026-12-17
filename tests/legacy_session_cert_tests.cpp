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

// The legacy method asks for a session cert itself when the identity has none: POST /current-api-session/certificates
// with the session token in the zt-session header. Driven through the auth method interface, against a fake legacy
// controller. The identity is lent to the method and read live.

#include "fake_edge_endpoint.h" // first: it includes <map>

#include "auth_method.h"
#include "credentials.h"

#include <tlsuv/tls_engine.h>
#include <uv.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <functional>

namespace {

// payload {"iss":"test","exp":4000000000}; the signature is never verified
constexpr const char *FAKE_JWT =
    "eyJhbGciOiJub25lIn0.eyJpc3MiOiJ0ZXN0IiwiZXhwIjo0MDAwMDAwMDAwfQ.sig";

json_object *parseBody(const std::string &body) {
    json_object *j = json_tokener_parse(body.c_str());
    REQUIRE(j != nullptr);
    return j;
}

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

// whether a delivered pair can still be used: ASan fails the test when the method freed it
bool pairIsAlive(const zt_x509 &pair) {
    char *pem = nullptr;
    size_t len = 0;
    bool alive = pair.cert->get_text(pair.cert) != nullptr && pair.key->to_pem(pair.key, &pem, &len) == 0 && len > 0;
    free(pem);
    return alive;
}

// a key and a cert issued for it
void makeIssuedPair(tls_context *tls, tlsuv_private_key_t *key, tlsuv_certificate_t *cert) {
    REQUIRE(tls->generate_key(key) == 0);
    char *csr = nullptr;
    size_t csr_len = 0;
    REQUIRE(tls->generate_csr_to_pem(*key, &csr, &csr_len, "CN", "legacy-test", nullptr) == 0);
    std::string pem = issueCertForCsr(std::string(csr, csr_len), 3600);
    free(csr);
    REQUIRE_FALSE(pem.empty());
    REQUIRE(tls->load_cert(cert, pem.c_str(), pem.size()) == 0);
}

// NoCert: an external JWT login; Cert: a key and its cert; KeyHeld: a key whose cert is held with it (pkcs11, a
// keychain), not in the config: the TLS context presents the cert of the key
enum class IdentityKind { NoCert, Cert, KeyHeld };

struct LegacyDelivery {
    std::string token;
    zt_x509 cert{}; // the X509 of the chain, borrowed: {nullptr, nullptr} when the chain had none
};

struct LegacyRun {
    uv_loop_t *loop{};
    tls_context *tls{};
    zt_x509 identity{};
    ziti_auth_method_t *method{};
    std::vector<LegacyDelivery> deliveries;
    int other = 0; // callbacks with any other state
    std::vector<ziti_auth_state> states; // every callback, in order
    // runs inside every ZitiAuthStateFullyAuthenticated callback, after the delivery was recorded
    std::function<void(const ziti_credential_t *)> inspect;

    LegacyRun(const FakeEdgeEndpoint &server, IdentityKind kind) {
        loop = uv_loop_new();
        tls = default_tls_context();
        if (kind == IdentityKind::Cert) {
            makeIssuedPair(tls, &identity.key, &identity.cert);
            tls->set_own_cert(tls, identity.key, identity.cert);
        } else if (kind == IdentityKind::KeyHeld) {
            makeIssuedPair(tls, &identity.key, &identity.cert);
            tls->set_own_cert(tls, identity.key, identity.cert);
            identity.cert->free(identity.cert); // the context has it: the config does not
            identity.cert = nullptr;
        }
        // the edge client API as a controller reports it: the base URL holds the path
        std::string base = server.url("/edge/client/v1");
        model_string base_urls[] = {base.c_str(), nullptr};
        api_path api{};
        api.base_urls = (model_string_array) base_urls;
        method = new_legacy_auth(loop, &api, nullptr, &identity); // the method keeps its own copy of the URL
        REQUIRE(method != nullptr);
        if (kind == IdentityKind::NoCert) {
            REQUIRE(method->set_ext_jwt(method, FAKE_JWT) == 0);
        }
        REQUIRE(method->start(method, [](void *ctx, ziti_auth_state state, const void *data) {
            auto *run = (LegacyRun *) ctx;
            run->states.push_back(state);
            if (state != ZitiAuthStateFullyAuthenticated) {
                run->other++;
                return;
            }
            auto *chain = (const ziti_credential_t *) data;
            LegacyDelivery d;
            d.token = zt_credentials_token(chain);
            for (auto *cred = chain; cred != nullptr; cred = cred->next) {
                if (cred->type == ZITI_CRED_TYPE_X509) d.cert = cred->x509;
            }
            run->deliveries.push_back(d);
            if (run->inspect) run->inspect(chain);
        }, this) == 0);
    }

    ~LegacyRun() {
        method->stop(method);
        method->free(method); // the method owns the pair it made, and frees it with itself
        for (int i = 0; i < 10 && uv_run(loop, UV_RUN_ONCE) != 0; i++) {}
        zt_x509_drop(&identity); // the pair of the test, not the method's
        uv_loop_delete(loop);
        tls->free_ctx(tls);
    }

    template<typename Pred>
    void pumpUntil(Pred pred, std::chrono::milliseconds timeout) {
        auto deadline = std::chrono::steady_clock::now() + timeout;
        while (!pred() && std::chrono::steady_clock::now() < deadline) {
            uv_run(loop, UV_RUN_NOWAIT);
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }

    void waitFor(size_t deliveries_wanted) {
        pumpUntil([&] { return deliveries.size() >= deliveries_wanted; }, std::chrono::seconds(5));
        REQUIRE(deliveries.size() >= deliveries_wanted);
    }

    void pumpFor(std::chrono::milliseconds duration) {
        pumpUntil([] { return false; }, duration);
    }
};
} // namespace

TEST_CASE("legacy-an-identity-without-a-cert-requests-a-session-cert", "[legacy][session-cert]") {
    FakeEdgeEndpoint server;
    server.issueHttpCerts(3600);
    LegacyRun run(server, IdentityKind::NoCert);
    run.waitFor(1);
    run.pumpFor(std::chrono::milliseconds(200));

    // one request, made with the session the controller issued, for a key the method made
    auto sessions = server.certSessions();
    REQUIRE(sessions.size() == 1);
    CHECK(sessions[0] == "legacy-token-1");
    auto posts = server.certBodies();
    REQUIRE(posts.size() == 1);
    CHECK(csrOfPost(posts[0]).find("CERTIFICATE REQUEST-----") != std::string::npos); // win32crypto: NEW CERTIFICATE ...

    // one callback: the session and the pair it asked for
    REQUIRE(run.deliveries.size() == 1);
    CHECK(run.deliveries[0].token == "legacy-token-1");
    CHECK(run.deliveries[0].cert.key != nullptr);
    CHECK(run.deliveries[0].cert.cert != nullptr);
    CHECK(run.other == 0);
}

TEST_CASE("legacy-an-identity-with-a-cert-requests-nothing", "[legacy][session-cert]") {
    FakeEdgeEndpoint server;
    server.issueHttpCerts(3600); // the controller would issue one
    LegacyRun run(server, IdentityKind::Cert);
    run.waitFor(1);
    run.pumpFor(std::chrono::milliseconds(200));

    CHECK(server.certBodies().empty());
    REQUIRE(run.deliveries.size() == 1);
    CHECK(run.deliveries[0].token == "legacy-token-1");
    // the identity cert is what the session is delivered with
    CHECK(run.deliveries[0].cert.key == run.identity.key);
    CHECK(run.deliveries[0].cert.cert == run.identity.cert);
}

TEST_CASE("legacy-a-failed-request-delivers-the-session-alone", "[legacy][session-cert]") {
    FakeEdgeEndpoint server;
    server.scriptCert("500 Internal Server Error", R"({"error":{"message":"boom"}})");
    LegacyRun run(server, IdentityKind::NoCert);
    run.waitFor(1);
    run.pumpFor(std::chrono::milliseconds(200));

    REQUIRE(run.deliveries.size() == 1);
    CHECK(run.deliveries[0].token == "legacy-token-1");
    CHECK(run.deliveries[0].cert.cert == nullptr);
    CHECK(server.certBodies().size() == 1);

    // the next refresh of the session asks again, for the same key, and the pair arrives in a second delivery for the
    // same session
    server.issueHttpCerts(3600);
    REQUIRE(run.method->force_refresh(run.method) == 0);
    run.waitFor(2);
    run.pumpFor(std::chrono::milliseconds(200));

    REQUIRE(run.deliveries.size() == 2);
    CHECK(run.deliveries[1].token == "legacy-token-1");
    CHECK(run.deliveries[1].cert.cert != nullptr);
    CHECK(run.deliveries[1].cert.key != nullptr);
    auto posts = server.certBodies();
    REQUIRE(posts.size() == 2);
    CHECK(sameCsrKey(csrOfPost(posts[0]), csrOfPost(posts[1])));
    CHECK(server.bodies(LEGACY_AUTH_PATH).size() == 1); // no new login
}

// One http client carries every request of the method, one at a time and in the order they were made, so a refresh
// that is made after a request for a cert is answered after it. A cert request that is made from the answer to a
// refresh while a second refresh is outstanding is queued behind that one: the second answer comes first, and the
// session it carries may have an MFA query, which a cert that arrives afterwards must not hide.
TEST_CASE("legacy-a-cert-queued-behind-a-refresh-with-an-mfa-query-does-not-complete-the-login", "[legacy][session-cert]") {
    FakeEdgeEndpoint server;
    server.scriptCert("500 Internal Server Error", R"({"error":{"message":"boom"}})");
    LegacyRun run(server, IdentityKind::NoCert);
    run.waitFor(1); // the session, alone: the first request for its cert failed
    run.pumpFor(std::chrono::milliseconds(200));
    REQUIRE(run.deliveries[0].cert.cert == nullptr);
    REQUIRE(server.certBodies().size() == 1);

    // two refreshes are outstanding (a secondary token is not held back by a refresh in progress). The answer to the
    // first has no MFA query, so the method asks for the cert, behind the second; the answer to the second has one
    server.issueHttpCerts(3600);
    server.scriptSession("200 OK", FakeEdgeEndpoint::legacySession(1));
    server.scriptSession("200 OK", FakeEdgeEndpoint::legacySession(1, true));
    REQUIRE(run.method->set_ext_jwt(run.method, FAKE_JWT) == 0);
    REQUIRE(run.method->set_ext_jwt(run.method, FAKE_JWT) == 0);
    run.pumpFor(std::chrono::milliseconds(700));

    // the session waits for a code: partially authenticated, and nothing completes it
    REQUIRE(run.states.size() >= 2);
    CHECK(run.states[1] == ZitiAuthStatePartiallyAuthenticated);
    CHECK(run.states.back() == ZitiAuthStatePartiallyAuthenticated);
    CHECK(run.deliveries.size() == 1);
    CHECK(server.certBodies().size() == 1); // no request for a cert while the session waits for a code

    // the code is accepted: the refresh that follows has no query, and asks for the cert again, for the same key
    server.scriptSession("200 OK", FakeEdgeEndpoint::legacySession(1));
    REQUIRE(run.method->force_refresh(run.method) == 0);
    run.waitFor(2);
    run.pumpFor(std::chrono::milliseconds(200));

    REQUIRE(run.deliveries.size() == 2);
    CHECK(run.states.back() == ZitiAuthStateFullyAuthenticated);
    CHECK(run.deliveries[1].token == "legacy-token-1");
    CHECK(run.deliveries[1].cert.cert != nullptr);
    CHECK(run.deliveries[1].cert.key != nullptr);
    auto posts = server.certBodies();
    REQUIRE(posts.size() == 2);
    CHECK(sameCsrKey(csrOfPost(posts[0]), csrOfPost(posts[1])));
}

TEST_CASE("legacy-a-lost-session-retires-the-pair", "[legacy][session-cert]") {
    FakeEdgeEndpoint server;
    server.issueHttpCerts(3600);
    LegacyRun run(server, IdentityKind::NoCert);
    run.waitFor(1);
    REQUIRE(run.deliveries[0].cert.cert != nullptr);
    const zt_x509 first = run.deliveries[0].cert;

    // the receiver of the first delivery may present the pair until the callback for the next session has returned:
    // ASan fails the test if the method freed it before
    bool alive = false;
    run.inspect = [&](const ziti_credential_t *) {
        if (run.deliveries.size() == 2) alive = pairIsAlive(first);
    };
    server.scriptSession("401 Unauthorized", R"({"error":{"code":"UNAUTHORIZED"}})");
    REQUIRE(run.method->force_refresh(run.method) == 0);
    run.waitFor(2);
    run.pumpFor(std::chrono::milliseconds(200));

    REQUIRE(run.deliveries.size() == 2);
    CHECK(server.bodies(LEGACY_AUTH_PATH).size() == 2); // the lost session was replaced by a login
    CHECK(run.deliveries[1].token == "legacy-token-2");
    CHECK(alive);
    // a new session has its own key and cert
    REQUIRE(run.deliveries[1].cert.cert != nullptr);
    CHECK(run.deliveries[1].cert.key != first.key);
    CHECK(run.deliveries[1].cert.cert != first.cert);
    auto sessions = server.certSessions();
    REQUIRE(sessions.size() == 2);
    CHECK(sessions[1] == "legacy-token-2");
}


// a refresh is answered with another session, which waits for a code: the pair was for the session that is gone, and
// the session gets a pair of its own once the code is accepted
TEST_CASE("legacy-a-session-replaced-by-one-that-waits-for-a-code-gets-a-pair-of-its-own", "[legacy][session-cert]") {
    FakeEdgeEndpoint server;
    server.issueHttpCerts(3600);
    LegacyRun run(server, IdentityKind::NoCert);
    run.waitFor(1);
    REQUIRE(run.deliveries[0].cert.cert != nullptr);
    const zt_x509 first = run.deliveries[0].cert;

    server.scriptSession("200 OK", FakeEdgeEndpoint::legacySession(2, true));
    REQUIRE(run.method->force_refresh(run.method) == 0);
    run.pumpUntil([&] { return run.states.size() >= 2; }, std::chrono::seconds(5));
    REQUIRE(run.states.size() >= 2);
    CHECK(run.states.back() == ZitiAuthStatePartiallyAuthenticated);

    // the receiver may present the pair of the first session until the next delivery's callback has returned
    bool alive = false;
    run.inspect = [&](const ziti_credential_t *) {
        if (run.deliveries.size() == 2) alive = pairIsAlive(first);
    };
    server.scriptSession("200 OK", FakeEdgeEndpoint::legacySession(2));
    REQUIRE(run.method->force_refresh(run.method) == 0);
    run.waitFor(2);
    run.pumpFor(std::chrono::milliseconds(200));

    REQUIRE(run.deliveries.size() == 2);
    CHECK(run.deliveries[1].token == "legacy-token-2");
    REQUIRE(run.deliveries[1].cert.cert != nullptr);
    CHECK(run.deliveries[1].cert.cert != first.cert);
    auto sessions = server.certSessions();
    REQUIRE(sessions.size() == 2);
    CHECK(sessions[1] == "legacy-token-2");
    CHECK(alive);
}

// the identity gets a key and its cert while the method holds a pair (an enrollment to a cert): the session is
// delivered with the identity cert from then on, and no pair is asked for
TEST_CASE("legacy-an-identity-that-gets-a-key-is-delivered-with-its-cert-not-the-pair", "[legacy][session-cert]") {
    FakeEdgeEndpoint server;
    server.issueHttpCerts(3600);
    LegacyRun run(server, IdentityKind::NoCert);
    run.waitFor(1);
    REQUIRE(run.deliveries[0].cert.cert != nullptr);
    const zt_x509 first = run.deliveries[0].cert;

    makeIssuedPair(run.tls, &run.identity.key, &run.identity.cert); // the method reads the identity live
    bool alive = false;
    run.inspect = [&](const ziti_credential_t *) {
        if (run.deliveries.size() == 2) alive = pairIsAlive(first);
    };
    REQUIRE(run.method->force_refresh(run.method) == 0);
    run.waitFor(2);
    run.pumpFor(std::chrono::milliseconds(200));

    REQUIRE(run.deliveries.size() == 2);
    CHECK(run.deliveries[1].cert.key == run.identity.key);
    CHECK(run.deliveries[1].cert.cert == run.identity.cert);
    CHECK(alive); // the receiver may present the pair until this callback has returned
    CHECK(server.certBodies().size() == 1);
}
// One http client carries every request of the method, one at a time: a request for a cert that never answers (a
// connection that died without a FIN or an RST) would hold back the session and every request queued behind it.

TEST_CASE("legacy-a-forced-refresh-gives-up-on-a-hung-cert-request", "[legacy][session-cert]") {
    FakeEdgeEndpoint server;
    server.issueHttpCerts(3600);
    server.holdCertRequests(1);
    LegacyRun run(server, IdentityKind::NoCert);
    run.pumpUntil([&] { return server.certBodies().size() == 1; }, std::chrono::seconds(5));
    run.pumpFor(std::chrono::milliseconds(200));
    REQUIRE(server.certBodies().size() == 1);
    REQUIRE(run.deliveries.empty()); // the session waits for its cert

    // the refresh does not queue behind the hung request: it drops it, and its answer asks again
    REQUIRE(run.method->force_refresh(run.method) == 0);
    run.waitFor(1);
    run.pumpFor(std::chrono::milliseconds(200));

    REQUIRE(run.deliveries.size() == 1);
    CHECK(run.deliveries[0].token == "legacy-token-1");
    CHECK(run.deliveries[0].cert.cert != nullptr);
    CHECK(server.certBodies().size() == 2);
}

TEST_CASE("legacy-a-cert-request-that-never-answers-delivers-the-session-alone", "[legacy][session-cert]") {
    FakeEdgeEndpoint server;
    server.holdCertRequests(1);
    LegacyRun run(server, IdentityKind::NoCert);

    // the request times out (10 s): the session is delivered without a cert, as after a failed request
    run.pumpUntil([&] { return !run.deliveries.empty(); }, std::chrono::seconds(15));
    REQUIRE(run.deliveries.size() == 1);
    CHECK(run.deliveries[0].token == "legacy-token-1");
    CHECK(run.deliveries[0].cert.cert == nullptr);
    CHECK(run.other == 0);
}

// A key-held identity is one with a cert, and the method asks for none
TEST_CASE("legacy-an-identity-whose-key-holds-its-cert-requests-nothing", "[legacy][session-cert]") {
    FakeEdgeEndpoint server;
    server.issueHttpCerts(3600); // the controller would issue one
    LegacyRun run(server, IdentityKind::KeyHeld);
    run.waitFor(1);
    run.pumpFor(std::chrono::milliseconds(200));

    CHECK(server.certBodies().empty());
    REQUIRE(run.deliveries.size() == 1);
    CHECK(run.deliveries[0].token == "legacy-token-1");
    CHECK(run.deliveries[0].cert.cert == nullptr); // nothing in place of the cert of the key
}

// A forced refresh drops a cert request that hangs, and with it the delivery the answer would have made. If the
// refresh fails too (the network is still down), the session that was never delivered is tried again soon, not at the
// refresh time of a session the context has
TEST_CASE("legacy-a-failed-forced-refresh-does-not-strand-an-undelivered-session", "[legacy][session-cert]") {
    FakeEdgeEndpoint server;
    server.issueHttpCerts(3600);
    server.holdCertRequests(1);
    LegacyRun run(server, IdentityKind::NoCert);
    run.pumpUntil([&] { return server.certBodies().size() == 1; }, std::chrono::seconds(5));
    REQUIRE(server.certBodies().size() == 1);
    REQUIRE(run.deliveries.empty());

    server.scriptSession("503 Service Unavailable", R"({"error":{"message":"unavailable"}})");
    REQUIRE(run.method->force_refresh(run.method) == 0);

    // the backoff of a failed login: up to 20 s
    run.pumpUntil([&] { return !run.deliveries.empty(); }, std::chrono::seconds(30));
    REQUIRE(run.deliveries.size() == 1);
    CHECK(run.deliveries[0].token == "legacy-token-1");
    CHECK(run.deliveries[0].cert.cert != nullptr);
    CHECK(server.certBodies().size() == 2);
}
