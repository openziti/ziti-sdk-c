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

// What a context does with the cert an authentication hands it (the X509 credential of the chain, a session pair or the
// identity cert): it installs it on the controller TLS context, the channels and the e2ee contexts, and records it in
// `session_x509`; it never frees it. These tests build a bare ziti_ctx with real TLS contexts, as posture_tests.cpp does.

#include "catch2_includes.hpp"

// model_support.h #defines `map` as a DSL macro, which mangles libc++'s own <map> if it's
// included afterward -- pull the real std::map in first, before any project header can do that.
#include <map>
#include <string>

// stc/cstr.h declares _cstr_init as plain `extern`, which mangles under C++; common.h first, then cstr.h
// under C linkage, satisfies both without wrapping zt_internal.h (that breaks stc's C++ templates).
#include <stc/common.h>
extern "C" {
#include <stc/cstr.h>
}

#include "issue_cert.h"
#include "zt_internal.h"

namespace {

// a key and a cert issued for it, valid for an hour. The pair is the test's: the context only borrows it
zt_x509 makePair(tls_context *tls, const char *name) {
    zt_x509 pair{};
    REQUIRE(tls->generate_key(&pair.key) == 0);
    char *csr = nullptr;
    size_t csr_len = 0;
    REQUIRE(tls->generate_csr_to_pem(pair.key, &csr, &csr_len, "CN", name, nullptr) == 0);
    std::string pem = issueCertForCsr(std::string(csr, csr_len), 3600);
    free(csr);
    REQUIRE_FALSE(pem.empty());
    REQUIRE(tls->load_cert(&pair.cert, pem.c_str(), pem.size()) == 0);
    return pair;
}

// a new cert for the key of `pair`, as an extension of the identity cert makes
tlsuv_certificate_t reissue(tls_context *tls, const zt_x509 &pair, const char *name) {
    char *csr = nullptr;
    size_t csr_len = 0;
    REQUIRE(tls->generate_csr_to_pem(pair.key, &csr, &csr_len, "CN", name, nullptr) == 0);
    std::string pem = issueCertForCsr(std::string(csr, csr_len), 7200);
    free(csr);
    REQUIRE_FALSE(pem.empty());
    tlsuv_certificate_t cert = nullptr;
    REQUIRE(tls->load_cert(&cert, pem.c_str(), pem.size()) == 0);
    return cert;
}

// a context with the four TLS contexts of a real one, and an identity (key and cert) of its own
struct CredsCtx {
    ziti_ctx ztx{};
    zt_x509 identity{};

    CredsCtx() {
        ztx.tlsCtx = default_tls_context();
        ztx.channel_tls = default_tls_context();
        ztx.e2ee_host_tls = default_tls_context();
        ztx.e2ee_dial_tls = default_tls_context();
        identity = makePair(ztx.tlsCtx, "identity");
        ztx.id_creds = identity; // what the contexts present at the start: the identity cert
        ztx_set_channel_cert(&ztx, identity.key, identity.cert);
        REQUIRE(ztx.tlsCtx->set_own_cert(ztx.tlsCtx, identity.key, identity.cert) == 0);
    }

    ~CredsCtx() {
        ztx_clear_creds(&ztx); // the contexts let go of the pairs of the test before the test frees them
        ztx.tlsCtx->free_ctx(ztx.tlsCtx);
        ztx.channel_tls->free_ctx(ztx.channel_tls);
        ztx.e2ee_host_tls->free_ctx(ztx.e2ee_host_tls);
        ztx.e2ee_dial_tls->free_ctx(ztx.e2ee_dial_tls);
    }
};

void dropPair(zt_x509 &pair) { zt_x509_drop(&pair); }
} // namespace

TEST_CASE("ztx-install-records-the-presented-pair", "[ztx-creds]") {
    CredsCtx c;
    CHECK(c.ztx.session_x509.cert == nullptr); // nothing but the identity cert is presented at the start

    zt_x509 session = makePair(c.ztx.tlsCtx, "session");
    REQUIRE(ztx_install_creds(&c.ztx, &session));
    CHECK(c.ztx.session_x509.key == session.key);
    CHECK(c.ztx.session_x509.cert == session.cert);

    // the identity cert is a pair like any other: it can be installed again, as every delivery does
    REQUIRE(ztx_install_creds(&c.ztx, &c.identity));
    CHECK(c.ztx.session_x509.key == c.identity.key);
    CHECK(c.ztx.session_x509.cert == c.identity.cert);

    ztx_clear_creds(&c.ztx);
    dropPair(session);
    dropPair(c.identity);
    c.ztx.id_creds = {};
}

TEST_CASE("ztx-install-of-a-pair-a-context-rejects-falls-back-to-the-identity-cert", "[ztx-creds]") {
    CredsCtx c;
    zt_x509 session = makePair(c.ztx.tlsCtx, "session");
    REQUIRE(ztx_install_creds(&c.ztx, &session));

    // the key of one cert with the cert of another: the contexts refuse it
    zt_x509 other = makePair(c.ztx.tlsCtx, "other");
    zt_x509 mismatched{other.key, session.cert};
    CHECK_FALSE(ztx_install_creds(&c.ztx, &mismatched));
    CHECK(c.ztx.session_x509.key == nullptr);
    CHECK(c.ztx.session_x509.cert == nullptr);

    // the contexts were left usable: they are back to the identity cert, and take a good pair
    REQUIRE(ztx_install_creds(&c.ztx, &session));
    CHECK(c.ztx.session_x509.cert == session.cert);

    ztx_clear_creds(&c.ztx);
    dropPair(other);
    dropPair(session);
    dropPair(c.identity);
    c.ztx.id_creds = {};
}

TEST_CASE("ztx-clear-empties-presented", "[ztx-creds]") {
    CredsCtx c;
    zt_x509 session = makePair(c.ztx.tlsCtx, "session");
    REQUIRE(ztx_install_creds(&c.ztx, &session));
    REQUIRE(c.ztx.session_x509.cert == session.cert);

    ztx_clear_creds(&c.ztx);
    CHECK(c.ztx.session_x509.key == nullptr);
    CHECK(c.ztx.session_x509.cert == nullptr);

    // and a context that presented nothing has nothing to clear
    ztx_clear_creds(&c.ztx);
    CHECK(c.ztx.session_x509.cert == nullptr);

    dropPair(session);
    dropPair(c.identity);
    c.ztx.id_creds = {};
}

// the legacy method reports a failed login as ZitiAuthImpossibleToAuthenticate, and frees the pair of the session it lost
// once that callback has returned: the context must not present it any longer
TEST_CASE("ztx-impossible-to-authenticate-clears-the-presented-pair", "[ztx-creds]") {
    CredsCtx c;
    zt_x509 session = makePair(c.ztx.tlsCtx, "session");
    REQUIRE(ztx_install_creds(&c.ztx, &session));
    REQUIRE(c.ztx.session_x509.cert == session.cert);

    ziti_error err{};
    err.err = ZITI_AUTHENTICATION_FAILED;
    err.message = "authentication failed";
    ztx_auth_state_cb(&c.ztx, ZitiAuthImpossibleToAuthenticate, &err);

    CHECK(c.ztx.session_x509.key == nullptr);
    CHECK(c.ztx.session_x509.cert == nullptr);

    dropPair(session);
    dropPair(c.identity);
    c.ztx.id_creds = {};
}

TEST_CASE("ztx-extension-replaces-the-identity-cert-when-it-is-presented", "[ztx-creds]") {
    CredsCtx c;
    tlsuv_certificate_t extended = reissue(c.ztx.tlsCtx, c.identity, "extended");

    SECTION("nothing but the identity cert is presented") {
        REQUIRE(c.ztx.session_x509.cert == nullptr);
        REQUIRE(ztx_set_identity_cert(&c.ztx, c.identity.key, extended) == ZITI_OK);
        CHECK(c.ztx.session_x509.key == c.identity.key);
        CHECK(c.ztx.session_x509.cert == extended);
    }
    SECTION("the identity cert is presented") {
        REQUIRE(ztx_install_creds(&c.ztx, &c.identity));
        REQUIRE(ztx_set_identity_cert(&c.ztx, c.identity.key, extended) == ZITI_OK);
        CHECK(c.ztx.session_x509.key == c.identity.key);
        CHECK(c.ztx.session_x509.cert == extended);
    }

    // the caller records the new identity cert, as the extension does once the controller took it
    tlsuv_certificate_t old = c.identity.cert;
    c.identity.cert = extended;
    c.ztx.id_creds = c.identity;
    ztx_clear_creds(&c.ztx);
    old->free(old);
    dropPair(c.identity);
    c.ztx.id_creds = {};
}

TEST_CASE("ztx-extension-leaves-a-session-pair-alone", "[ztx-creds]") {
    CredsCtx c;
    zt_x509 session = makePair(c.ztx.tlsCtx, "session");
    REQUIRE(ztx_install_creds(&c.ztx, &session));

    // the session pair stands in for the identity cert on every context: the extension does not take its place. The
    // caller records the new identity cert, which is what the contexts go back to when the pair goes
    tlsuv_certificate_t extended = reissue(c.ztx.tlsCtx, c.identity, "extended");
    CHECK(ztx_set_identity_cert(&c.ztx, c.identity.key, extended) == ZITI_OK);
    CHECK(c.ztx.session_x509.key == session.key);
    CHECK(c.ztx.session_x509.cert == session.cert);

    tlsuv_certificate_t old = c.identity.cert;
    c.identity.cert = extended;
    c.ztx.id_creds = c.identity;
    ztx_clear_creds(&c.ztx);
    CHECK(c.ztx.session_x509.cert == nullptr);

    old->free(old);
    dropPair(session);
    dropPair(c.identity);
    c.ztx.id_creds = {};
}

namespace {
// records every set_own_cert() call on the four TLS contexts of a CredsCtx, and passes it on
struct SetOwnCertSpy {
    using SetOwnCert = int (*)(tls_context *, tlsuv_private_key_t, tlsuv_certificate_t);
    struct Call {
        tls_context *tls;
        tlsuv_private_key_t key;
        tlsuv_certificate_t cert;
    };
    static std::vector<Call> &calls() {
        static std::vector<Call> c;
        return c;
    }
    static std::map<tls_context *, SetOwnCert> &originals() {
        static std::map<tls_context *, SetOwnCert> o;
        return o;
    }
    static int record(tls_context *tls, tlsuv_private_key_t key, tlsuv_certificate_t cert) {
        calls().push_back({tls, key, cert});
        return originals()[tls](tls, key, cert);
    }

    ziti_ctx &ztx;
    explicit SetOwnCertSpy(ziti_ctx &z) : ztx(z) {
        calls().clear();
        for (tls_context *tls: {z.tlsCtx, z.channel_tls, z.e2ee_host_tls, z.e2ee_dial_tls}) {
            originals()[tls] = tls->set_own_cert;
            tls->set_own_cert = record;
        }
    }
    ~SetOwnCertSpy() {
        for (auto &o: originals()) o.first->set_own_cert = o.second;
        originals().clear();
    }
};

// a session cert the context asked for through the controller (main's way): the context owns it
void giveControllerSessionCert(CredsCtx &c) {
    zt_x509 session = makePair(c.ztx.channel_tls, "controller-session");
    c.ztx.session_creds.key = session.key;
    c.ztx.session_creds.cert = session.cert;
    REQUIRE(ztx_set_channel_cert(&c.ztx, session.key, session.cert) == 0);
}
} // namespace

// a key whose cert is kept with it (a pkcs11 key with the cert on the token): the identity config has no cert, and the
// contexts present the key, which brings its cert. Clearing must not take the key away from them
TEST_CASE("ztx-clear-presents-the-identity-key-when-its-cert-is-held-with-it", "[ztx-creds]") {
    CredsCtx c;
    c.ztx.id_creds.cert = nullptr;
    {
        SetOwnCertSpy spy(c.ztx);
        ztx_clear_creds(&c.ztx);
        REQUIRE(SetOwnCertSpy::calls().size() == 4);
        for (auto &call: SetOwnCertSpy::calls()) {
            CHECK(call.key == c.identity.key);
            CHECK(call.cert == nullptr);
        }
    }
    c.ztx.id_creds = c.identity;
    ztx_clear_creds(&c.ztx);
    dropPair(c.identity);
    c.ztx.id_creds = {};
}

// until the OIDC method delivers a cert of its own, the context asks the controller for a session cert of an identity
// without one: a chain that carries no cert (an OIDC token) leaves that cert alone
TEST_CASE("ztx-a-chain-without-a-cert-leaves-a-controller-session-cert-alone", "[ztx-creds]") {
    CredsCtx c;
    giveControllerSessionCert(c);
    tlsuv_certificate_t controller_cert = c.ztx.session_creds.cert;

    ziti_credential_t token{};
    token.type = ZITI_CRED_TYPE_JWT;
    ztx_present_chain(&c.ztx, &token);

    CHECK(c.ztx.session_creds.cert == controller_cert);
    CHECK(c.ztx.session_x509.cert == nullptr);

    ztx_clear_creds(&c.ztx); // frees the controller's cert, the context's own
    CHECK(c.ztx.session_creds.cert == nullptr);
    dropPair(c.identity);
    c.ztx.id_creds = {};
}

TEST_CASE("ztx-a-chain-with-a-cert-replaces-a-controller-session-cert", "[ztx-creds]") {
    CredsCtx c;
    giveControllerSessionCert(c);
    zt_x509 pair = makePair(c.ztx.tlsCtx, "method-session");

    ziti_credential_t cert{};
    REQUIRE(zt_credential_from_x509(pair.key, pair.cert, &cert) == 0);
    ziti_credential_t token{};
    token.type = ZITI_CRED_TYPE_JWT;
    token.next = &cert;
    ztx_present_chain(&c.ztx, &token);

    CHECK(c.ztx.session_creds.key == nullptr); // freed: the method's pair takes its place
    CHECK(c.ztx.session_creds.cert == nullptr);
    CHECK(c.ztx.session_x509.key == pair.key);
    CHECK(c.ztx.session_x509.cert == pair.cert);

    ztx_clear_creds(&c.ztx);
    dropPair(pair);
    dropPair(c.identity);
    c.ztx.id_creds = {};
}

TEST_CASE("ztx-a-chain-without-a-cert-clears-a-presented-pair", "[ztx-creds]") {
    CredsCtx c;
    zt_x509 pair = makePair(c.ztx.tlsCtx, "method-session");
    ziti_credential_t cert{};
    REQUIRE(zt_credential_from_x509(pair.key, pair.cert, &cert) == 0);
    ziti_credential_t token{};
    token.type = ZITI_CRED_TYPE_JWT;
    token.next = &cert;
    ztx_present_chain(&c.ztx, &token);
    REQUIRE(c.ztx.session_x509.cert == pair.cert);

    // a method that delivers no cert any more (a switch to OIDC): the pair is not presented after the callback
    token.next = nullptr;
    ztx_present_chain(&c.ztx, &token);
    CHECK(c.ztx.session_x509.cert == nullptr);

    dropPair(pair);
    dropPair(c.identity);
    c.ztx.id_creds = {};
}

// a method that delivers a pair: the context asks the controller for none of its own
TEST_CASE("ztx-asks-no-controller-session-cert-while-a-pair-is-presented", "[ztx-creds]") {
    CredsCtx c;
    zt_x509 pair = makePair(c.ztx.tlsCtx, "method-session");
    REQUIRE(ztx_install_creds(&c.ztx, &pair));
    ziti_identity identity{};
    identity.id = (char *) "test-identity";
    c.ztx.identity_data = (ziti_identity_data *) &identity;
    c.ztx.auth_state = ZitiAuthStateFullyAuthenticated;

    ztx_request_session_cert(&c.ztx);
    CHECK(c.ztx.session_creds.key == nullptr); // no key made, nothing asked

    c.ztx.identity_data = nullptr;
    ztx_clear_creds(&c.ztx);
    dropPair(pair);
    dropPair(c.identity);
    c.ztx.id_creds = {};
}

// every refresh of a legacy login delivers its cert again (the identity cert, or the same session pair): the contexts
// already present it and are left alone. Setting a cert is not free: win32crypto writes the key to the user key store
TEST_CASE("ztx-install-of-the-presented-pair-again-touches-no-context", "[ztx-creds]") {
    CredsCtx c;
    zt_x509 session = makePair(c.ztx.tlsCtx, "session");
    REQUIRE(ztx_install_creds(&c.ztx, &session));
    {
        SetOwnCertSpy spy(c.ztx);
        REQUIRE(ztx_install_creds(&c.ztx, &session));
        CHECK(SetOwnCertSpy::calls().empty());
        CHECK(c.ztx.session_x509.cert == session.cert);

        // a renewed cert for the same key is installed
        zt_x509 renewed{session.key, reissue(c.ztx.tlsCtx, session, "renewed")};
        REQUIRE(ztx_install_creds(&c.ztx, &renewed));
        CHECK(SetOwnCertSpy::calls().size() == 4);
        CHECK(c.ztx.session_x509.cert == renewed.cert);
        ztx_clear_creds(&c.ztx);
        renewed.cert->free(renewed.cert);
    }
    dropPair(session);
    dropPair(c.identity);
    c.ztx.id_creds = {};
}

// the controller TLS context refuses a pair: the other contexts are not given it, so they never present a cert that the
// controller one does not. They go back to the identity cert with it
TEST_CASE("ztx-install-of-a-pair-the-controller-context-refuses-reaches-no-other-context", "[ztx-creds]") {
    CredsCtx c;
    zt_x509 session = makePair(c.ztx.tlsCtx, "session");
    zt_x509 other = makePair(c.ztx.tlsCtx, "other");
    zt_x509 mismatched{other.key, session.cert}; // the key of one cert with the cert of another: refused
    {
        SetOwnCertSpy spy(c.ztx);
        CHECK_FALSE(ztx_install_creds(&c.ztx, &mismatched));
        for (auto &call: SetOwnCertSpy::calls()) {
            if (call.tls != c.ztx.tlsCtx) {
                CHECK(call.cert != mismatched.cert);
            }
        }
        // the last word on every context is the identity cert
        std::map<tls_context *, tlsuv_certificate_t> last;
        for (auto &call: SetOwnCertSpy::calls()) last[call.tls] = call.cert;
        CHECK(last.size() == 4);
        for (auto &l: last) CHECK(l.second == c.identity.cert);
    }

    ztx_clear_creds(&c.ztx);
    dropPair(other);
    dropPair(session);
    dropPair(c.identity);
    c.ztx.id_creds = {};
}
