// Copyright (c) 2023-2026.  NetFoundry Inc
//
// 	Licensed under the Apache License, Version 2.0 (the "License");
// 	you may not use this file except in compliance with the License.
// 	You may obtain a copy of the License at
//
// 	https://www.apache.org/licenses/LICENSE-2.0
//
// 	Unless required by applicable law or agreed to in writing, software
// 	distributed under the License is distributed on an "AS IS" BASIS,
// 	WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// 	See the License for the specific language governing permissions and
// 	limitations under the License.

#include "catch2/catch_test_macros.hpp"
#include "catch2/matchers/catch_matchers_string.hpp"
#include <catch2/generators/catch_generators.hpp>
#include <cstring>
#include <string>
#include "internal_model.h"
#include <jwt.h>
#include "credentials.h"
#include "issue_cert.h"
#include <tlsuv/tls_engine.h>

#if _WIN32
#include <windows.h>
#include <bcrypt.h>
#endif

extern "C" int parse_enrollment_jwt(
    const char *token, ziti_enrollment_jwt_header *zejh, ziti_enrollment_jwt *zej,
    char **sig, size_t *sig_len);

static const char jwt[] =
    "eyJhbGciOiJSUzI1NiIsImtpZCI6ImUwYzZhZTkxYzE0YzljOTViOGMwYTUyMzY4NmEzNzF"
    "jOGY1MGUxNDAiLCJ0eXAiOiJKV1QifQ.eyJpc3MiOiJodHRwczovL2ZkMjAwZmQzLWEyZDk"
    "tNDU3Zi1iYzBiLWY5YjhlZTdkMjg5OC5wcm9kdWN0aW9uLm5ldGZvdW5kcnkuaW86NDQzIi"
    "wic3ViIjoiQVo1allCLTBGIiwiYXVkIjpbIiJdLCJleHAiOjE3MDQ2NjE2OTUsImp0aSI6I"
    "jA5Mjk3NDc5LTQ4OTQtNDBhMC1iYjQyLTkwMzBkNGJkZDA1YSIsImVtIjoib3R0In0.M8bE"
    "8bz9DvgYG6AERBXv597g5vK6tkhFBT_bBZeiL6s8hFkft-6YLNAz6pR13y0SD7di4afcXmf"
    "BdqILF7pPiX8qaSC7bfHyrBfa0iLtNmkxensJqQul2sTLtiqa8_hlLen8y000_kaXKqdzsk"
    "2X5QcyRLh1C_5AUkyWrzIPQ7JUIlpzIE1yo4Ac0jfB7TF36he9eY1ap_ruST8I4iWA6Nlid"
    "1zMDw2ET0ANTbm5Gu5KBaGQ_Sc7ZDjC_LRAOeO4lH5_XhxpT-0ehHqsJxP2YwR8OIppkYUm"
    "OtNr2uRdLNjMdHNWtpF7A3igNMyqZMfv1eOnEV9GsqT56kM34qozCKF3VCJrRZo63feehKY"
    "sMdm_HHcDUPm4GiBp2z9zc1xiJeZVrSXzpOecULq8o3163XvTE8uF-chJGMFa5O3dYQxbzj"
    "6YlrHQol8C5FQjZwyO88-jR8ZlEANNYMQNVzE0ZdC-YAW-0aXRyv9XdoYuKY2Ba9YJ-wqrp"
    "5yr0QxpWjpJAPj7VAvBDb91HYXFA4VpvbLeCuhgJSchMK0w_RDGdd5Td-27DIQOIMaf17Hy"
    "5iYxWOfCa0G_2zDMxMCTuxmQksMata0uaEdf6bE_Uj4ZfWd3oY7ExINm_oXjhG7lcZvzd9y"
    "EgJuxV98N7JfQwVkGynSEiivjd2hvRuUYnJXxszI";

TEST_CASE("load_jwt","[model]") {

    ziti_enrollment_jwt_header zejh{};
    ziti_enrollment_jwt zej{};

    size_t siglen;
    char * sig;
    parse_enrollment_jwt(jwt, &zejh, &zej, &sig, &siglen);

    CHECK(zejh.alg == jwt_sig_method_RS256);

    CHECK_THAT(zej.controller, Catch::Matchers::Equals("https://fd200fd3-a2d9-457f-bc0b-f9b8ee7d2898.production.netfoundry.io:443"));
    CHECK(zej.method == ziti_enrollment_methods.ott);
    CHECK_THAT(zej.subject, Catch::Matchers::Equals("AZ5jYB-0F"));
    CHECK_THAT(zej.token, Catch::Matchers::Equals("09297479-4894-40a0-bb42-9030d4bdd05a"));

    free(sig);
    free_ziti_enrollment_jwt(&zej);
    free_ziti_enrollment_jwt_header(&zejh);
}

TEST_CASE("zt_jwt_parse","[model]") {
    zt_jwt jwt_struct{};
    int rc = zt_jwt_parse(jwt, &jwt_struct);
    CHECK(rc == 0);
    CHECK_THAT(cstr_str(&jwt_struct.issuer),
               Catch::Matchers::Equals("https://fd200fd3-a2d9-457f-bc0b-f9b8ee7d2898.production.netfoundry.io:443"));
    CHECK(jwt_struct.expiration == 1704661695);
    CHECK_THAT(json_object_get_string(json_object_object_get(jwt_struct.claims, "sub")), Catch::Matchers::Equals("AZ5jYB-0F"));
    CHECK_THAT(json_object_get_string(json_object_object_get(jwt_struct.claims, "jti")), Catch::Matchers::Equals("09297479-4894-40a0-bb42-9030d4bdd05a"));

    zt_jwt_drop(&jwt_struct);
}

TEST_CASE("zt_jwt_parse negative", "[model]") {
    auto tc = GENERATE(table<const char*, const char*>({
        // structure errors
        {"empty string",           ""},
        {"no dots",                "eyJhbGciOiJSUzI1NiJ9"},
        {"only one dot",           "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0"},
        {"dots only",              "..."},
        {"empty segments",         ".."},

        // header decode/parse errors
        {"invalid base64 header",  "!!!invalid!!!.cGF5bG9hZA.c2ln"},
        {"header not json",        "bm90IGpzb24.cGF5bG9hZA.c2ln"},             // "not json"

        // payload decode/parse errors
        {"invalid base64 payload", "eyJhbGciOiJSUzI1NiJ9.!!!invalid!!!.c2ln"},
        {"payload not json",       "eyJhbGciOiJSUzI1NiJ9.bm90IGpzb24.c2ln"},  // "not json"
        {"payload is json array",  "eyJhbGciOiJSUzI1NiJ9.WzEsIDJd.c2ln"},     // [1, 2]
        {"empty json payload",     "eyJhbGciOiJSUzI1NiJ9.e30.c2ln"},           // {}

        // iss claim errors
        {"missing iss claim",      "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2ln"},         // {"sub":"test"}
        {"iss not a string",       "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOjEyM30.c2ln"},              // {"iss":123}
        {"iss is null",            "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiBudWxsfQ.c2ln"},            // {"iss": null}
        {"iss is boolean",         "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiB0cnVlfQ.c2ln"},            // {"iss": true}
        {"iss is array",           "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiBbImEiXX0.c2ln"},           // {"iss": ["a"]}
        {"iss is object",          "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiB7fX0.c2ln"},               // {"iss": {}}

        // exp claim errors
        {"exp not an int",         "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ0ZXN0IiwiZXhwIjoibm90YW5pbnQifQ.c2ln"},  // {"iss":"test","exp":"notanint"}
        {"exp is boolean",         "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiAidGVzdCIsICJleHAiOiB0cnVlfQ.c2ln"},       // {"iss":"test","exp":true}
        {"exp is float",           "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiAidGVzdCIsICJleHAiOiAxLjV9.c2ln"},         // {"iss":"test","exp":1.5}
    }));

    DYNAMIC_SECTION(std::get<0>(tc)) {
        zt_jwt jwt_struct{};
        int rc = zt_jwt_parse(std::get<1>(tc), &jwt_struct);
        CHECK(rc != 0);
    }
}

TEST_CASE("zt_jwt_parse valid", "[model]") {
    struct valid_case {
        const char *label;
        const char *input;
        const char *expected_iss;
        uint64_t expected_exp;
    };
    auto tc = GENERATE(values<valid_case>({
        // {"iss":"https://example.com","exp":1704661695}
        {"with exp",
         "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIiwiZXhwIjoxNzA0NjYxNjk1fQ.c2ln",
         "https://example.com", 1704661695},
        // {"iss":"https://example.com"}
        {"without exp",
         "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJodHRwczovL2V4YW1wbGUuY29tIn0.c2ln",
         "https://example.com", 0},
        // json-c represents JSON null as NULL pointer, parser treats it as absent exp
        // {"iss":"test","exp":null}
        {"exp is null",
         "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiAidGVzdCIsICJleHAiOiBudWxsfQ.c2ln",
         "test", 0},
        // parser doesn't validate header structure, only that it's valid JSON
        // header: [1, 2], payload: {"iss":"test"}
        {"header is json array",
         "WzEsIDJd.eyJpc3MiOiJ0ZXN0In0.c2ln",
         "test", 0},
    }));

    DYNAMIC_SECTION(tc.label) {
        zt_jwt jwt_struct{};
        int rc = zt_jwt_parse(tc.input, &jwt_struct);
        CHECK(rc == 0);
        CHECK_THAT(cstr_str(&jwt_struct.issuer), Catch::Matchers::Equals(tc.expected_iss));
        CHECK(jwt_struct.expiration == tc.expected_exp);
        zt_jwt_drop(&jwt_struct);
    }
}

// a token is expired from the second of its `exp` on, which is when the controller turns it down
TEST_CASE("zt_jwt_expired", "[model]") {
    zt_jwt token{};
    token.expiration = 1704661695;

    auto at = [](int64_t sec, int32_t usec = 0) { return uv_timeval64_t{sec, usec}; };
    CHECK_FALSE(zt_jwt_expired(&token, at(token.expiration - 1, 999999)));
    CHECK(zt_jwt_expired(&token, at(token.expiration)));
    CHECK(zt_jwt_expired(&token, at(token.expiration + 1)));

    // no exp: it does not expire
    token.expiration = 0;
    CHECK_FALSE(zt_jwt_expired(&token, at(1704661695)));
}

TEST_CASE("zt_jwt_parse extra dots", "[model]") {
    zt_jwt jwt_struct{};
    // header.payload.sig.extra — extra segment; verify no crash
    int rc = zt_jwt_parse("eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ0ZXN0In0.c2ln.ZXh0cmE", &jwt_struct);
    (void)rc;
    zt_jwt_drop(&jwt_struct);
}

TEST_CASE("jwt cred", "[model]") {
    ziti_credential_t cred{};
    int rc = zt_credential_from_jwt(jwt, &cred);
    CHECK(rc == 0);
    CHECK(cred.type == ZITI_CRED_TYPE_JWT);
    CHECK(cstr_equals(&cred.jwt.issuer, "https://fd200fd3-a2d9-457f-bc0b-f9b8ee7d2898.production.netfoundry.io:443"));
    zt_credential_drop(&cred);
}

TEST_CASE("credential chain: token from a JWT credential", "[model]") {
    ziti_credential_t cred{};
    REQUIRE(zt_credential_from_jwt(jwt, &cred) == 0);

    CHECK(std::string(zt_credentials_token(&cred)) == jwt);

    zt_credential_drop(&cred);
}

TEST_CASE("credential chain: token skips credentials that are not tokens", "[model]") {
    ziti_credential_t cred{};
    REQUIRE(zt_credential_from_jwt(jwt, &cred) == 0);
    ziti_credential_t cert_only{}; // carries no token, nothing to drop
    cert_only.type = ZITI_CRED_TYPE_X509;
    cert_only.next = &cred;

    CHECK(std::string(zt_credentials_token(&cert_only)) == jwt);

    zt_credential_drop(&cred);
}

TEST_CASE("credential chain: legacy session token", "[model]") {
    ziti_api_session session{};
    session.id = (char *) "legacy-id";
    session.token = (char *) "legacy-token";
    ziti_credential_t cred{};
    REQUIRE(zt_credential_from_legacy(&session, &cred) == 0);

    CHECK(std::string(zt_credentials_token(&cred)) == "legacy-token");

    zt_credential_drop(&cred);
}

TEST_CASE("credential chain: constructors start a chain of one, drop does not follow the link", "[model]") {
    ziti_credential_t cred{};
    REQUIRE(zt_credential_from_jwt(jwt, &cred) == 0);
    CHECK(cred.next == nullptr);

    // the link points at a credential somebody else owns: dropping this one leaves that one alone
    ziti_credential_t other{};
    REQUIRE(zt_credential_from_jwt(jwt, &other) == 0);
    cred.next = &other;
    zt_credential_drop(&cred);
    CHECK(cstr_str(&other.jwt.encoded) != nullptr);
    CHECK(std::string(cstr_str(&other.jwt.encoded)) == jwt);
    zt_credential_drop(&other);
}

TEST_CASE("credential chain: empty and NULL", "[model]") {
    ziti_credential_t no_token{};
    no_token.type = ZITI_CRED_TYPE_X509;
    CHECK(zt_credentials_token(&no_token) == nullptr);
    CHECK(zt_credentials_token(nullptr) == nullptr);
}

namespace {
// a key and a cert issued for it: the OpenSSL backend reports an expiration only for a leaf cert
void makeIssuedPair(tls_context *tls, tlsuv_private_key_t *key, tlsuv_certificate_t *cert) {
    REQUIRE(tls->generate_key(key) == 0);
    char *csr = nullptr;
    size_t csr_len = 0;
    REQUIRE(tls->generate_csr_to_pem(*key, &csr, &csr_len, "CN", "credential-test", nullptr) == 0);
    std::string pem = issueCertForCsr(std::string(csr, csr_len), 3600);
    free(csr);
    REQUIRE_FALSE(pem.empty());
    REQUIRE(tls->load_cert(cert, pem.c_str(), pem.size()) == 0);
}
} // namespace

TEST_CASE("credential-x509-is-borrowed", "[model][credentials]") {
    tls_context *tls = default_tls_context();
    tlsuv_private_key_t key{};
    tlsuv_certificate_t cert{};
    makeIssuedPair(tls, &key, &cert);

    ziti_credential_t cred{};
    REQUIRE(zt_credential_from_x509(key, cert, &cred) == 0);
    CHECK(cred.type == ZITI_CRED_TYPE_X509);
    CHECK(cred.x509.key == key);
    CHECK(cred.x509.cert == cert);
    CHECK(cred.expiration > 0);
    CHECK(cred.next == nullptr);

    // the credential is a view: whoever made the pair frees it
    cert->free(cert);
    key->free(key);
    tls->free_ctx(tls);
}

TEST_CASE("credential-drop-leaves-a-borrowed-pair-alone", "[model][credentials]") {
    tls_context *tls = default_tls_context();
    tlsuv_private_key_t key{};
    tlsuv_certificate_t cert{};
    makeIssuedPair(tls, &key, &cert);

    ziti_credential_t cred{};
    REQUIRE(zt_credential_from_x509(key, cert, &cred) == 0);
    zt_credential_drop(&cred);

    // still alive and usable: a drop that freed them would fail here under ASan
    CHECK(cert->get_text(cert) != nullptr);
    char *pem = nullptr;
    size_t pem_len = 0;
    CHECK(key->to_pem(key, &pem, &pem_len) == 0);
    CHECK(pem_len > 0);
    free(pem);

    cert->free(cert);
    key->free(key);
    tls->free_ctx(tls);
}

// base64url without padding, as JWS uses it
static std::string b64url(const std::string &in) {
    std::string out(4 * ((in.size() + 2) / 3) + 1, '\0');
    int n = EVP_EncodeBlock((unsigned char *) out.data(), (const unsigned char *) in.data(), (int) in.size());
    out.resize((size_t) n);
    for (auto &c : out) {
        if (c == '+') c = '-';
        else if (c == '/') c = '_';
    }
    while (!out.empty() && out.back() == '=') out.pop_back();
    return out;
}

static std::string jwtHeader(const std::string &alg) {
    return b64url(R"({"alg":")" + alg + R"(","typ":"JWT"})");
}

static std::string jwtPayload(const std::string &subject) {
    return b64url(R"({"iss":"https://ctrl.example:1280","sub":")" + subject + R"(","em":"ott","jti":"tok-1"})");
}

// an ML-DSA key with a self-signed certificate, and an enrollment JWT signed with it as RFC 9964 says:
// pure ML-DSA (no pre-hash, empty context) over "<header>.<payload>"
struct MldsaJwt {
    std::string cert_pem;
    std::string token;
};

static bool makeMldsaJwt(const std::string &alg, MldsaJwt &out) {
    EVP_PKEY *key = EVP_PKEY_Q_keygen(nullptr, nullptr, alg.c_str());
    if (key == nullptr) return false; // OpenSSL older than 3.5

    X509 *x = X509_new();
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 4243);
    X509_gmtime_adj(X509_getm_notBefore(x), -60);
    X509_gmtime_adj(X509_getm_notAfter(x), 3600);
    X509_set_pubkey(x, key);
    X509_NAME *name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *) "mldsa-ctrl", -1, -1, 0);
    X509_set_issuer_name(x, name);
    X509_sign(x, key, nullptr);

    BIO *bio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(bio, x);
    char *data = nullptr;
    long len = BIO_get_mem_data(bio, &data);
    out.cert_pem.assign(data, (size_t) len);
    BIO_free(bio);
    X509_free(x);

    std::string input = jwtHeader(alg) + "." + jwtPayload("mldsa-test");
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    size_t sig_len = 0;
    bool ok = EVP_DigestSignInit_ex(md, nullptr, nullptr, nullptr, nullptr, key, nullptr) == 1 &&
              EVP_DigestSign(md, nullptr, &sig_len, (const unsigned char *) input.data(), input.size()) == 1;
    std::string sig(sig_len, '\0');
    ok = ok && EVP_DigestSign(md, (unsigned char *) sig.data(), &sig_len,
                              (const unsigned char *) input.data(), input.size()) == 1;
    sig.resize(sig_len);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);

    out.token = input + "." + b64url(sig);
    return ok;
}

// CNG has ML-DSA from Windows 11 24H2 / Windows Server 2025 with the November 2025 update
static bool cngHasMldsa() {
#if _WIN32
    BCRYPT_ALG_HANDLE alg = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, L"ML-DSA", nullptr, 0))) return false;
    BCryptCloseAlgorithmProvider(alg, 0);
    return true;
#else
    return false;
#endif
}

TEST_CASE("enrollment jwt: ML-DSA alg names", "[model]") {
    auto [name, alg] = GENERATE(table<std::string, jwt_sig_method>({
        {"ML-DSA-44", jwt_sig_method_ML_DSA_44},
        {"ML-DSA-65", jwt_sig_method_ML_DSA_65},
        {"ML-DSA-87", jwt_sig_method_ML_DSA_87},
    }));
    CAPTURE(name);

    std::string token = jwtHeader(name) + "." + jwtPayload("mldsa-test") + "." + b64url("sig");
    ziti_enrollment_jwt_header zejh{};
    ziti_enrollment_jwt zej{};
    char *sig = nullptr;
    size_t sig_len = 0;
    REQUIRE(parse_enrollment_jwt(token.c_str(), &zejh, &zej, &sig, &sig_len) == 0);

    CHECK(zejh.alg == alg);
    CHECK_THAT(jwt_sig_methods.name(zejh.alg), Catch::Matchers::Equals(name));

    free(sig);
    free_ziti_enrollment_jwt(&zej);
    free_ziti_enrollment_jwt_header(&zejh);
}

TEST_CASE("enrollment jwt: ML-DSA signature", "[model][crypto]") {
    std::string alg = GENERATE("ML-DSA-44", "ML-DSA-65", "ML-DSA-87");
    CAPTURE(alg);

    MldsaJwt jwt;
    if (!makeMldsaJwt(alg, jwt)) {
        SKIP("the test's OpenSSL cannot sign with " << alg << ": " << OpenSSL_version(OPENSSL_VERSION));
    }

    // OpenSSL 3.5+ and Windows CNG (where it has ML-DSA) verify ML-DSA; other backends may not have it,
    // and must refuse it cleanly
    tls_context *tls = default_tls_context();
    std::string version = tls->version();
    bool must_verify = version.rfind("OpenSSL", 0) == 0 ||
                       (version.rfind("win32crypto", 0) == 0 && cngHasMldsa());
    tlsuv_certificate_t cert = nullptr;
    int load_rc = tls->load_cert(&cert, jwt.cert_pem.c_str(), jwt.cert_pem.size());
    if (load_rc != 0 && !must_verify) {
        tls->free_ctx(tls);
        SKIP("no ML-DSA certificates in " << version);
    }
    REQUIRE(load_rc == 0);

    ziti_enrollment_jwt_header zejh{};
    ziti_enrollment_jwt zej{};
    char *sig = nullptr;
    size_t sig_len = 0;
    REQUIRE(parse_enrollment_jwt(jwt.token.c_str(), &zejh, &zej, &sig, &sig_len) == 0);

    int rc = verify_enrollment_jwt(cert, zejh.alg, jwt.token.c_str(), sig, sig_len);
    if (rc != 0 && !must_verify) {
        free(sig);
        free_ziti_enrollment_jwt(&zej);
        free_ziti_enrollment_jwt_header(&zejh);
        cert->free(cert);
        tls->free_ctx(tls);
        SKIP("no ML-DSA verify in " << version);
    }
    CHECK(rc == 0);

    SECTION("a changed payload does not verify") {
        // the signature of the original token over a different signing input
        std::string forged = jwtHeader(alg) + "." + jwtPayload("someone-else") + jwt.token.substr(jwt.token.rfind('.'));
        CHECK(verify_enrollment_jwt(cert, zejh.alg, forged.c_str(), sig, sig_len) != 0);
    }

    SECTION("a changed signature does not verify") {
        sig[sig_len / 2] ^= 0x01;
        CHECK(verify_enrollment_jwt(cert, zejh.alg, jwt.token.c_str(), sig, sig_len) != 0);
    }

    SECTION("the signature does not verify under a pre-hash algorithm") {
        CHECK(verify_enrollment_jwt(cert, jwt_sig_method_ES256, jwt.token.c_str(), sig, sig_len) != 0);
    }

    free(sig);
    free_ziti_enrollment_jwt(&zej);
    free_ziti_enrollment_jwt_header(&zejh);
    cert->free(cert);
    tls->free_ctx(tls);
}
