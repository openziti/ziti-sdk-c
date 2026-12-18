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

// Covers the helpers the auth methods share to ask the controller for a session certificate (session_cert_req.h):
// the key and the CSR, the body of the request, the certificate in the answer, and when to ask again.

#include "catch2_includes.hpp"

#include "issue_cert.h"
#include "session_cert_req.h"

#include <json-c/json.h>
#include <tlsuv/tls_engine.h>

#include <openssl/pem.h>
#include <openssl/x509.h>

#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>

namespace {
// a CSR as the request body carries it: the helper does not parse it
constexpr const char *CSR_PEM =
    "-----BEGIN CERTIFICATE REQUEST-----\nQUFBQQ==\n-----END CERTIFICATE REQUEST-----\n";
// a PEM block that is not a certificate
constexpr const char *SESSION_CERT_PEM =
    "-----BEGIN CERTIFICATE-----\nQkJCQg==\n-----END CERTIFICATE-----\n";

X509_REQ *parseCsr(const char *pem) {
    BIO *in = BIO_new_mem_buf(pem, -1);
    X509_REQ *req = PEM_read_bio_X509_REQ(in, nullptr, nullptr, nullptr);
    BIO_free(in);
    return req;
}

std::string csrSubject(X509_REQ *req, int nid) {
    char buf[128] = {};
    X509_NAME_get_text_by_NID(X509_REQ_get_subject_name(req), nid, buf, sizeof(buf));
    return buf;
}

// {"data": {"certificate": pem}}, the way the controller wraps the answer to a CSR
std::string certResponse(const char *pem) {
    json_object *data = json_object_new_object();
    json_object_object_add(data, "certificate", json_object_new_string(pem));
    json_object *root = json_object_new_object();
    json_object_object_add(root, "data", data);
    std::string out = json_object_to_json_string(root);
    json_object_put(root);
    return out;
}

// the result of zt_session_cert_from_response for a response body, the cert it loaded or nullptr
int certFromResponse(tls_context *tls, const std::string &body, tlsuv_certificate_t *cert) {
    json_object *json = json_tokener_parse(body.c_str());
    REQUIRE(json != nullptr);
    int rc = zt_session_cert_from_response(tls, json, cert);
    json_object_put(json);
    return rc;
}
} // namespace

TEST_CASE("session-cert-csr-generates-a-key-and-keeps-a-given-one", "[session-cert]") {
    tls_context *tls = default_tls_context();

    // no key: one is generated, and the CSR is for it
    tlsuv_private_key_t key = nullptr;
    char *csr = nullptr;
    REQUIRE(zt_session_cert_csr(tls, &key, "ziti-sdk-test", &csr) == 0);
    REQUIRE(key != nullptr);
    REQUIRE(csr != nullptr);
    // win32crypto writes the older header, "NEW CERTIFICATE REQUEST", which the controller takes as well
    std::string csr_pem(csr);
    CHECK((csr_pem.rfind("-----BEGIN CERTIFICATE REQUEST-----", 0) == 0 ||
           csr_pem.rfind("-----BEGIN NEW CERTIFICATE REQUEST-----", 0) == 0));

    X509_REQ *req = parseCsr(csr);
    REQUIRE(req != nullptr);
    CHECK(csrSubject(req, NID_commonName) == "ziti-sdk-test");
    CHECK(csrSubject(req, NID_organizationName) == "OpenZiti");
    CHECK(csrSubject(req, NID_organizationalUnitName) == "ziti-sdk");
    X509_REQ_free(req);

    // a cert issued for the CSR pairs with the key: the check the OIDC client makes before it takes a cert
    std::string pem = issueCertForCsr(csr, 3600);
    free(csr);
    REQUIRE_FALSE(pem.empty());
    tlsuv_certificate_t cert = nullptr;
    REQUIRE(tls->load_cert(&cert, pem.c_str(), pem.size()) == 0);
    CHECK(tls->set_own_cert(tls, key, cert) == 0);

    // a key that is given is kept, and the CSR is made for it
    tlsuv_private_key_t given = key;
    char *again = nullptr;
    REQUIRE(zt_session_cert_csr(tls, &key, "ziti-sdk-again", &again) == 0);
    CHECK(key == given);
    REQUIRE(again != nullptr);
    req = parseCsr(again);
    REQUIRE(req != nullptr);
    CHECK(csrSubject(req, NID_commonName) == "ziti-sdk-again");
    X509_REQ_free(req);
    pem = issueCertForCsr(again, 3600);
    free(again);
    tlsuv_certificate_t cert_again = nullptr;
    REQUIRE(tls->load_cert(&cert_again, pem.c_str(), pem.size()) == 0);
    CHECK(tls->set_own_cert(tls, key, cert_again) == 0);

    cert_again->free(cert_again);
    cert->free(cert);
    key->free(key);
    tls->free_ctx(tls);
}

TEST_CASE("session-cert-request-body-is-the-csr-field", "[session-cert]") {
    size_t len = 0;
    char *body = zt_session_cert_request_body(CSR_PEM, &len);
    REQUIRE(body != nullptr);
    CHECK(len == strlen(body));

    json_object *json = json_tokener_parse(body);
    free(body);
    REQUIRE(json != nullptr);
    CHECK(json_object_object_length(json) == 1);
    json_object *csr = nullptr;
    REQUIRE(json_object_object_get_ex(json, "csr", &csr));
    CHECK(std::string(json_object_get_string(csr)) == CSR_PEM);
    json_object_put(json);
}

TEST_CASE("session-cert-response-yields-the-certificate", "[session-cert]") {
    tls_context *tls = default_tls_context();

    // a cert issued for a key of ours (FAKE_CERT_PEM is a CA, which the OpenSSL backend does not describe)
    tlsuv_private_key_t key = nullptr;
    char *csr = nullptr;
    REQUIRE(zt_session_cert_csr(tls, &key, "session-cert-test", &csr) == 0);
    std::string issued = issueCertForCsr(csr, 3600);
    free(csr);
    REQUIRE_FALSE(issued.empty());

    tlsuv_certificate_t cert = nullptr;
    REQUIRE(certFromResponse(tls, certResponse(issued.c_str()), &cert) == 0);
    REQUIRE(cert != nullptr);
    CHECK(cert->get_text(cert) != nullptr);
    CHECK(tls->set_own_cert(tls, key, cert) == 0); // it is the cert that was issued for the key
    cert->free(cert); // the cert is the caller's

    // each of these is an error that leaves nothing behind
    SECTION("no data") {
        cert = nullptr;
        CHECK(certFromResponse(tls, R"({"meta":{}})", &cert) != 0);
        CHECK(cert == nullptr);
    }
    SECTION("no certificate") {
        cert = nullptr;
        CHECK(certFromResponse(tls, R"({"data":{"cas":"x"}})", &cert) != 0);
        CHECK(cert == nullptr);
    }
    SECTION("an empty certificate") {
        cert = nullptr;
        CHECK(certFromResponse(tls, certResponse(""), &cert) != 0);
        CHECK(cert == nullptr);
    }
    SECTION("a certificate that does not parse") {
        cert = nullptr;
        CHECK(certFromResponse(tls, certResponse(SESSION_CERT_PEM), &cert) != 0);
        CHECK(cert == nullptr);
    }

    key->free(key);
    tls->free_ctx(tls);
}

TEST_CASE("session-cert-due-time", "[session-cert]") {
    const int64_t now = (int64_t) time(nullptr);
    const int64_t year = 365LL * 24 * 3600;
    // the clock may tick over between reading `now` here and in the helper
    auto dueIn = [&](int64_t left, int64_t expected) {
        int64_t due = zt_session_cert_due_at((uint64_t) (now + left));
        INFO("left " << left << ", due " << (due - now) << " s from now, expected " << expected);
        return due >= now + expected - 2 && due <= now + expected + 2;
    };

    CHECK(dueIn(year, year * 2 / 3)); // two thirds of what is left
    CHECK(dueIn(60, 40));
    CHECK(dueIn(40, 30));    // two thirds would be 26 s: never sooner than 30 s
    CHECK(dueIn(10, 30));
    CHECK(dueIn(-100, 30));  // already expired
    CHECK(zt_session_cert_due_at(0) == 0); // unknown expiration: never rotated
}
