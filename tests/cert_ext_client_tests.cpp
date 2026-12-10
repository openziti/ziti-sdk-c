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

// The client of the controller for the extension of the identity cert (cert_ext_client.h), against a fake controller:
// what it sends (the address, the body and the tokens of the controller's own client, as they are at the time of the
// request) and what the caller gets for each kind of answer, exactly once.
//
// What the fake controller cannot tell is that the connection presents the identity cert: it is plain HTTP.

// stc/cstr.h declares _cstr_init as plain `extern`, which mangles under C++; common.h first, then cstr.h
// under C linkage, satisfies both (as in posture_tests.cpp). Needed to fill in a zt_jwt, and it has to be before
// the headers that include cstr.h themselves.
#include <stc/common.h>
extern "C" {
#include <stc/cstr.h>
}

#include "fake_controller.h"

#include "catch2_includes.hpp"

#include "cert_ext_client.h"
#include "ziti_ctrl.h"

#include <ziti/errors.h>

#include <algorithm>

using namespace fake_controller;

namespace {
    const std::string EXTEND_PATH = "/current-identity/authenticators/auth1/extend";
    const std::string VERIFY_PATH = "/current-identity/authenticators/auth1/extend-verify";

    using Values = std::vector<std::string>;

    bool ends_with(const std::string &s, const std::string &suffix) {
        return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
    }

    // what a controller that is fine answers
    std::string good_answer(const std::string &path) {
        if (path == "/version") return json_response("200 OK", R"({"data":{"version":"v0.0.0"}})");
        if (ends_with(path, EXTEND_PATH)) {
            return json_response("200 OK", R"({"data":{"clientCert":"new-cert","ca":"the-cas"}})");
        }
        if (ends_with(path, VERIFY_PATH)) return json_response("200 OK", R"({"data":{}})");
        return not_found();
    }

    // a controller with the tokens of an API session, and a client of its own for the identity cert (which is
    // taken from the test, as the context does)
    struct fixture {
        uv_loop_t *loop = test_loop();
        tls_context *tls = default_tls_context();
        ziti_controller ctrl{};
        cert_ext_client_t *id = nullptr;

        explicit fixture(const std::string &url, bool legacy = false, bool token = true) {
            model_list urls = {};
            model_list_append(&urls, (void *) url.c_str());
            REQUIRE(ziti_ctrl_init(loop, &ctrl, &urls, tls) == ZITI_OK);
            model_list_clear(&urls, nullptr);
            ziti_ctrl_set_legacy(&ctrl, legacy);
            if (token) ziti_ctrl_set_token(&ctrl, "session1");
        }

        void open(const char *authenticator = "auth1") {
            REQUIRE(cert_ext_client_open(&ctrl, default_tls_context(), authenticator, &id) == ZITI_OK);
            REQUIRE(id != nullptr);
        }

        // the controller keeps its own copy: the jwt is gone when this returns
        void set_ext(const char *issuer, const char *token) {
            zt_jwt jwt{};
            jwt.issuer = cstr_from(issuer);
            jwt.encoded = cstr_from(token);
            ziti_ctrl_set_ext_token(&ctrl, &jwt);
            zt_jwt_drop(&jwt);
        }

        void close() {
            cert_ext_client_t *c = id;
            id = nullptr;
            cert_ext_client_close(c);
        }

        ~fixture() {
            close();
            ziti_ctrl_close(&ctrl);
            uv_run(loop, UV_RUN_DEFAULT);
            tls->free_ctx(tls);
        }
    };

    struct result {
        int calls = 0;
        bool got_data = false;
        std::string cert, ca;
        bool failed = false;
        int err = ZITI_OK;
        int http_code = 0;
        std::string code, message;

        bool called() const { return calls > 0; }

        void record(const ziti_error *e) {
            calls++;
            if (e) {
                failed = true;
                err = e->err;
                http_code = (int) e->http_code;
                code = e->code ? e->code : "";
                message = e->message ? e->message : "";
            }
        }
    };

    void on_extend(ziti_extend_cert_authenticator_resp *resp, const ziti_error *err, void *ctx) {
        auto r = static_cast<result *>(ctx);
        r->record(err);
        if (resp) {
            r->got_data = true;
            r->cert = resp->client_cert_pem ? resp->client_cert_pem : "";
            r->ca = resp->cas_pem ? resp->cas_pem : "";
            free_ziti_extend_cert_authenticator_resp_ptr(resp);
        }
    }

    void on_verify(void *, const ziti_error *err, void *ctx) {
        static_cast<result *>(ctx)->record(err);
    }

    Values sorted(Values v) {
        std::sort(v.begin(), v.end());
        return v;
    }

    // the members of a JSON object that are strings, as "name=value", sorted (the models are pretty printed)
    Values string_members(const std::string &json) {
        Values members;
        json_object *obj = json_tokener_parse(json.c_str());
        if (obj != nullptr) {
            json_object_object_foreach(obj, key, val) {
                members.push_back(std::string(key) + "=" + json_object_get_string(val));
            }
            json_object_put(obj);
        }
        return sorted(members);
    }
}

TEST_CASE("cert-ext-client-extends-the-cert-with-the-tokens-of-the-controller", "[controller][cert_ext_client]") {
    FakeHttpServer server([](const std::string &, const std::string &path) { return good_answer(path); });
    fixture f(server.url());
    f.set_ext("issuer-a", "a1");
    f.open();

    result res;
    cert_ext_client_extend(f.id, "the-csr", on_extend, &res);
    run_loop_until(f.loop, [&] { return res.called(); });

    REQUIRE(server.count(EXTEND_PATH) == 1);
    CHECK(string_members(server.last_body(EXTEND_PATH)) == Values{"clientCertCsr=the-csr"});
    CHECK(sorted(server.last_header(EXTEND_PATH, "Authorization")) == Values{"Bearer a1", "Bearer session1"});
    CHECK(server.last_header(EXTEND_PATH, "zt-session").empty());
    CHECK(server.last_header(EXTEND_PATH, "Content-Type") == Values{"application/json"});

    CHECK(res.calls == 1);
    CHECK_FALSE(res.failed);
    CHECK(res.got_data);
    CHECK(res.cert == "new-cert");
    CHECK(res.ca == "the-cas");
}

TEST_CASE("cert-ext-client-verifies-the-cert", "[controller][cert_ext_client]") {
    FakeHttpServer server([](const std::string &, const std::string &path) { return good_answer(path); });
    fixture f(server.url());
    f.open();

    result res;
    cert_ext_client_verify(f.id, "new-cert", on_verify, &res);
    run_loop_until(f.loop, [&] { return res.called(); });

    REQUIRE(server.count(VERIFY_PATH) == 1);
    CHECK(string_members(server.last_body(VERIFY_PATH)) == Values{"clientCert=new-cert"});
    CHECK(server.last_header(VERIFY_PATH, "Authorization") == Values{"Bearer session1"});
    CHECK(res.calls == 1);
    CHECK_FALSE(res.failed);
}

// the client is opened for the whole extension, and the tokens change in the time it takes (the API session is
// renewed, an external token is refreshed): a request goes out with the ones that the controller has at that time,
// and nothing goes out twice
TEST_CASE("cert-ext-client-sends-the-tokens-that-the-controller-has-at-the-time-of-the-request", "[controller][cert_ext_client]") {
    FakeHttpServer server([](const std::string &, const std::string &path) { return good_answer(path); });
    fixture f(server.url());
    f.set_ext("issuer-a", "a1");
    f.open();

    ziti_ctrl_set_token(&f.ctrl, "session2");
    f.set_ext("issuer-a", "a2");
    f.set_ext("issuer-b", "b1");

    result res;
    cert_ext_client_extend(f.id, "the-csr", on_extend, &res);
    run_loop_until(f.loop, [&] { return res.called(); });
    REQUIRE(res.calls == 1);
    CHECK(sorted(server.last_header(EXTEND_PATH, "Authorization")) ==
          Values{"Bearer a2", "Bearer b1", "Bearer session2"});

    ziti_ctrl_set_token(&f.ctrl, "session3");
    result res2;
    cert_ext_client_verify(f.id, "new-cert", on_verify, &res2);
    run_loop_until(f.loop, [&] { return res2.called(); });
    REQUIRE(res2.calls == 1);
    CHECK(sorted(server.last_header(VERIFY_PATH, "Authorization")) ==
          Values{"Bearer a2", "Bearer b1", "Bearer session3"});
}

// the order is that of the requests of the controller's own client
TEST_CASE("cert-ext-client-sends-the-tokens-in-the-order-of-the-controller-client", "[controller][cert_ext_client]") {
    FakeHttpServer server([](const std::string &, const std::string &path) { return good_answer(path); });
    fixture f(server.url());
    f.set_ext("issuer-a", "a1");
    f.set_ext("issuer-b", "b1");
    f.open();

    // what the client of the controller puts on the wire is what its headers list gives: ask it with a request (the
    // fake controller has no such identity, the answer is not the point)
    result own;
    ziti_ctrl_current_identity(&f.ctrl, [](ziti_identity_data *data, const ziti_error *err, void *ctx) {
        static_cast<result *>(ctx)->record(err);
        free_ziti_identity_data_ptr(data);
    }, &own);
    run_loop_until(f.loop, [&] { return own.called(); });
    REQUIRE(own.calls == 1);
    Values expected = server.last_header("/current-identity", "Authorization");
    REQUIRE(expected.size() == 3);

    result res;
    cert_ext_client_extend(f.id, "the-csr", on_extend, &res);
    run_loop_until(f.loop, [&] { return res.called(); });
    REQUIRE(res.calls == 1);
    CHECK(server.last_header(EXTEND_PATH, "Authorization") == expected);
}

TEST_CASE("cert-ext-client-sends-the-session-header-to-a-legacy-controller", "[controller][cert_ext_client]") {
    FakeHttpServer server([](const std::string &, const std::string &path) { return good_answer(path); });
    fixture f(server.url(), true);
    f.open();

    result res;
    cert_ext_client_extend(f.id, "the-csr", on_extend, &res);
    run_loop_until(f.loop, [&] { return res.called(); });

    REQUIRE(res.calls == 1);
    CHECK(server.last_header(EXTEND_PATH, "zt-session") == Values{"session1"});
    CHECK(server.last_header(EXTEND_PATH, "Authorization").empty());
}

TEST_CASE("cert-ext-client-uses-the-api-path-of-the-controller", "[controller][cert_ext_client]") {
    FakeHttpServer server([](const std::string &, const std::string &path) {
        if (path == "/version") {
            return json_response("200 OK", R"({"data":{"version":"v0.0.0","apiVersions":{"edge":{"v1":{"path":"/edge/client/v1"}}}}})");
        }
        return good_answer(path);
    });
    fixture f(server.url());
    run_loop_until(f.loop, [&] { return f.ctrl.version.api_versions != nullptr; });
    REQUIRE(f.ctrl.version.api_versions != nullptr);
    f.open();

    result res;
    cert_ext_client_extend(f.id, "the-csr", on_extend, &res);
    run_loop_until(f.loop, [&] { return res.called(); });

    REQUIRE(res.calls == 1);
    CHECK_FALSE(res.failed);
    CHECK(server.count("/edge/client/v1" + EXTEND_PATH) == 1);
}

TEST_CASE("cert-ext-client-gives-the-error-of-the-controller", "[controller][cert_ext_client]") {
    FakeHttpServer server([](const std::string &, const std::string &path) {
        if (ends_with(path, EXTEND_PATH)) return api_error("401 Unauthorized", "UNAUTHORIZED");
        if (ends_with(path, VERIFY_PATH)) return api_error("400 Bad Request", "CERT_FAILED_VALIDATION");
        return good_answer(path);
    });
    fixture f(server.url());
    f.open();

    result ext;
    cert_ext_client_extend(f.id, "the-csr", on_extend, &ext);
    run_loop_until(f.loop, [&] { return ext.called(); });
    CHECK(ext.calls == 1);
    CHECK(ext.failed);
    CHECK_FALSE(ext.got_data);
    CHECK(ext.err == ZITI_AUTHENTICATION_FAILED);
    CHECK(ext.http_code == 401);
    CHECK(ext.code == "UNAUTHORIZED");
    CHECK(ext.message == "fake controller");

    result ver;
    cert_ext_client_verify(f.id, "new-cert", on_verify, &ver);
    run_loop_until(f.loop, [&] { return ver.called(); });
    CHECK(ver.calls == 1);
    CHECK(ver.failed);
    CHECK(ver.err == ZITI_CERT_FAILED_VALIDATION);
    CHECK(ver.http_code == 400);
}

TEST_CASE("cert-ext-client-refuses-an-answer-that-is-not-what-it-asked-for", "[controller][cert_ext_client]") {
    FakeHttpServer server([](const std::string &, const std::string &path) {
        if (ends_with(path, EXTEND_PATH)) return json_response("200 OK", "{}");   // no data
        if (ends_with(path, VERIFY_PATH)) return http_response("502 Bad Gateway", {{"Content-Type", "text/plain"}}, "gone");
        return good_answer(path);
    });
    fixture f(server.url());
    f.open();

    result ext;
    cert_ext_client_extend(f.id, "the-csr", on_extend, &ext);
    run_loop_until(f.loop, [&] { return ext.called(); });
    CHECK(ext.calls == 1);
    CHECK(ext.failed);
    CHECK_FALSE(ext.got_data);
    CHECK(ext.err == ZITI_INVALID_STATE);
    CHECK(ext.code == "INVALID_CONTROLLER_RESPONSE");

    result ver;
    cert_ext_client_verify(f.id, "new-cert", on_verify, &ver);
    run_loop_until(f.loop, [&] { return ver.called(); });
    CHECK(ver.calls == 1);
    CHECK(ver.failed);
    CHECK(ver.err == ZITI_INVALID_STATE);
    CHECK(ver.http_code == 502);
}

// the cert is what the extension is for: an answer that has data but no cert would be a cert of nothing for the caller
TEST_CASE("cert-ext-client-refuses-an-extension-without-a-cert", "[controller][cert_ext_client]") {
    const std::string data = GENERATE(std::string(R"({"data":{}})"), std::string(R"({"data":{"ca":"the-cas"}})"));
    FakeHttpServer server([&](const std::string &, const std::string &path) {
        if (ends_with(path, EXTEND_PATH)) return json_response("200 OK", data);
        return good_answer(path);
    });
    fixture f(server.url());
    f.open();

    result ext;
    cert_ext_client_extend(f.id, "the-csr", on_extend, &ext);
    run_loop_until(f.loop, [&] { return ext.called(); });
    CHECK(ext.calls == 1);
    CHECK(ext.failed);
    CHECK_FALSE(ext.got_data);
    CHECK(ext.err == ZITI_INVALID_STATE);
    CHECK(ext.code == "INVALID_CONTROLLER_RESPONSE");
}

// a response that stops after its headers is no answer, whatever the status in them is: a verification is not taken on
// it (the new cert would be installed), and an extension is not told to be an answer that is not valid
TEST_CASE("cert-ext-client-does-not-take-a-response-that-is-cut-off", "[controller][cert_ext_client]") {
    const bool verify = GENERATE(false, true);
    INFO("verification: " << verify);
    FakeHttpServer server([](const std::string &, const std::string &path) {
        if (ends_with(path, EXTEND_PATH)) return unfinished_json_response("200 OK", 200, R"({"data":{"clientCert":"new)");
        if (ends_with(path, VERIFY_PATH)) return unfinished_json_response("200 OK", 100, R"({"data")");
        return good_answer(path);
    });
    fixture f(server.url());
    f.open();

    result res;
    if (verify) {
        cert_ext_client_verify(f.id, "new-cert", on_verify, &res);
    } else {
        cert_ext_client_extend(f.id, "the-csr", on_extend, &res);
    }
    run_loop_until(f.loop, [&] { return res.called(); });

    REQUIRE(res.called());
    CHECK(res.calls == 1);
    CHECK(res.failed);
    CHECK_FALSE(res.got_data);
    CHECK(res.err == ZITI_CONTROLLER_UNAVAILABLE);
    CHECK(res.code == "CONTROLLER_UNAVAILABLE");
}

// the client is closed when the response has its headers and no more: the request is failed as one that is closed under
// it before them (ZITI_DISABLED), and a verification is not taken
TEST_CASE("cert-ext-client-closed-after-the-headers-of-a-response-fails-the-request", "[controller][cert_ext_client]") {
    const bool verify = GENERATE(false, true);
    INFO("verification: " << verify);
    std::atomic<bool> release{false};
    FakeHttpServer server([](const std::string &, const std::string &path) {
        if (ends_with(path, EXTEND_PATH)) return unfinished_json_response("200 OK", 200, R"({"data":{"clientCert":"new)");
        if (ends_with(path, VERIFY_PATH)) return unfinished_json_response("200 OK", 100, R"({"data")");
        return good_answer(path);
    });
    server.hold_after_response(release);   // the rest of the body does not come
    fixture f(server.url());
    f.open();

    result res;
    const std::string path = verify ? VERIFY_PATH : EXTEND_PATH;
    if (verify) {
        cert_ext_client_verify(f.id, "new-cert", on_verify, &res);
    } else {
        cert_ext_client_extend(f.id, "the-csr", on_extend, &res);
    }
    run_loop_until(f.loop, [&] { return server.count(path) == 1; });
    REQUIRE(server.count(path) == 1);
    run_loop_until(f.loop, [] { return false; }, 300);   // the headers get to the client
    CHECK_FALSE(res.called());

    f.close();
    run_loop_until(f.loop, [&] { return res.called(); });
    release = true;

    REQUIRE(res.called());
    CHECK(res.calls == 1);
    CHECK(res.failed);
    CHECK_FALSE(res.got_data);
    CHECK(res.err == ZITI_DISABLED);
}

// a failure that comes without the error of the API: the status says what went wrong, or the error that has no code
TEST_CASE("cert-ext-client-says-what-it-can-of-a-failure-without-an-api-error", "[controller][cert_ext_client]") {
    FakeHttpServer server([](const std::string &, const std::string &path) {
        if (ends_with(path, EXTEND_PATH)) return json_response("500 Internal Server Error", R"({"unrelated":"x"})");
        if (ends_with(path, VERIFY_PATH)) return json_response("400 Bad Request", R"({"error":{"message":"no code"}})");
        return good_answer(path);
    });
    fixture f(server.url());
    f.open();

    result ext;
    cert_ext_client_extend(f.id, "the-csr", on_extend, &ext);
    run_loop_until(f.loop, [&] { return ext.called(); });
    CHECK(ext.calls == 1);
    CHECK(ext.failed);
    CHECK_FALSE(ext.got_data);
    CHECK(ext.err == ZITI_INVALID_STATE);
    CHECK(ext.http_code == 500);
    CHECK(ext.code == "INVALID_CONTROLLER_RESPONSE");
    CHECK(ext.message.find("Internal Server Error") != std::string::npos);

    result ver;
    cert_ext_client_verify(f.id, "new-cert", on_verify, &ver);
    run_loop_until(f.loop, [&] { return ver.called(); });
    CHECK(ver.calls == 1);
    CHECK(ver.failed);
    CHECK(ver.err == ZITI_INVALID_STATE);
    CHECK(ver.http_code == 400);
    CHECK(ver.code == "INVALID_CONTROLLER_RESPONSE");
    CHECK(ver.message.find("no code") != std::string::npos);
}

// the verification does not use what the controller answers with, only that it did
TEST_CASE("cert-ext-client-takes-any-success-as-the-verification", "[controller][cert_ext_client]") {
    FakeHttpServer server([](const std::string &, const std::string &path) {
        if (ends_with(path, VERIFY_PATH)) return http_response("200 OK", {{"Content-Type", "text/plain"}}, "ok");
        return good_answer(path);
    });
    fixture f(server.url());
    f.open();

    result ver;
    cert_ext_client_verify(f.id, "new-cert", on_verify, &ver);
    run_loop_until(f.loop, [&] { return ver.called(); });
    CHECK(ver.calls == 1);
    CHECK_FALSE(ver.failed);
}

TEST_CASE("cert-ext-client-says-so-when-the-controller-is-not-there", "[controller][cert_ext_client]") {
    FakeHttpServer server([](const std::string &, const std::string &path) { return good_answer(path); }, false);
    fixture f(server.url());
    f.open();

    result res;
    cert_ext_client_extend(f.id, "the-csr", on_extend, &res);
    run_loop_until(f.loop, [&] { return res.called(); });

    CHECK(res.calls == 1);
    CHECK(res.failed);
    CHECK(res.err == ZITI_CONTROLLER_UNAVAILABLE);
}

TEST_CASE("cert-ext-client-sends-nothing-without-an-api-session", "[controller][cert_ext_client]") {
    FakeHttpServer server([](const std::string &, const std::string &path) { return good_answer(path); });
    fixture f(server.url(), false, false);
    f.open();

    result res;
    cert_ext_client_extend(f.id, "the-csr", on_extend, &res);
    // the answer is there when the call returns, nothing went out
    CHECK(res.calls == 1);
    CHECK(res.failed);
    CHECK(res.err == ZITI_AUTHENTICATION_FAILED);
    CHECK(res.code == "UNAUTHORIZED");
    run_loop_until(f.loop, [&] { return false; }, 100);
    CHECK(server.count(EXTEND_PATH) == 0);
    CHECK(res.calls == 1);
}

// the context has no client of this kind when the one it had is closed (or it never opened one)
TEST_CASE("cert-ext-client-that-is-not-there-fails-the-request", "[controller][cert_ext_client]") {
    result ext;
    cert_ext_client_extend(nullptr, "the-csr", on_extend, &ext);
    CHECK(ext.calls == 1);
    CHECK(ext.failed);
    CHECK(ext.err == ZITI_DISABLED);

    result ver;
    cert_ext_client_verify(nullptr, "new-cert", on_verify, &ver);
    CHECK(ver.calls == 1);
    CHECK(ver.err == ZITI_DISABLED);

    cert_ext_client_close(nullptr);   // nothing
}

// a request in flight when the client is closed (the context stops) is not left without an answer
TEST_CASE("cert-ext-client-closed-under-a-request-fails-it-once", "[controller][cert_ext_client]") {
    std::atomic<bool> release{false};
    FakeHttpServer server([&](const std::string &, const std::string &path) {
        if (ends_with(path, EXTEND_PATH)) {   // the answer comes when the test is done with the client
            for (int i = 0; i < 500 && !release; i++) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
        }
        return good_answer(path);
    });
    fixture f(server.url());
    f.open();

    result res;
    cert_ext_client_extend(f.id, "the-csr", on_extend, &res);
    run_loop_until(f.loop, [&] { return server.count(EXTEND_PATH) == 1; });
    REQUIRE(server.count(EXTEND_PATH) == 1);
    CHECK_FALSE(res.called());

    f.close();
    run_loop_until(f.loop, [&] { return res.called(); });
    release = true;
    run_loop_until(f.loop, [&] { return false; }, 100);

    CHECK(res.calls == 1);
    CHECK(res.failed);
    CHECK_FALSE(res.got_data);
    CHECK(res.err == ZITI_DISABLED);
}

// the context closes the client from the callback that tells it is done: that, and a second close, are fine
TEST_CASE("cert-ext-client-may-be-closed-by-its-own-callback", "[controller][cert_ext_client]") {
    FakeHttpServer server([](const std::string &, const std::string &path) { return good_answer(path); });
    fixture f(server.url());
    f.open();

    struct closing_result : result {
        cert_ext_client_t **id = nullptr;
    } res;
    res.id = &f.id;
    cert_ext_client_verify(f.id, "new-cert", [](void *, const ziti_error *err, void *ctx) {
        auto r = static_cast<closing_result *>(ctx);
        r->record(err);
        cert_ext_client_t *c = *r->id;
        *r->id = nullptr;
        cert_ext_client_close(c);
        cert_ext_client_close(c);   // it is closing: nothing
    }, &res);
    run_loop_until(f.loop, [&] { return res.called(); });
    run_loop_until(f.loop, [&] { return false; }, 100);

    CHECK(res.calls == 1);
    CHECK_FALSE(res.failed);
    CHECK(f.id == nullptr);
}

TEST_CASE("cert-ext-client-needs-a-controller-that-is-open", "[controller][cert_ext_client]") {
    FakeHttpServer server([](const std::string &, const std::string &path) { return good_answer(path); });
    fixture f(server.url());
    ziti_ctrl_close(&f.ctrl);

    tls_context *tls = default_tls_context();
    cert_ext_client_t *id = nullptr;
    CHECK(cert_ext_client_open(&f.ctrl, tls, "auth1", &id) == ZITI_INVALID_STATE);
    CHECK(id == nullptr);
    tls->free_ctx(tls);   // not taken: the caller still has it
}

// the client is for the authenticator it is opened with, in both requests, and has its own copy of the id
TEST_CASE("cert-ext-client-extends-and-verifies-the-authenticator-it-is-opened-with", "[controller][cert_ext_client]") {
    const std::string extend = "/current-identity/authenticators/other-auth/extend";
    const std::string verify = "/current-identity/authenticators/other-auth/extend-verify";
    FakeHttpServer server([&](const std::string &, const std::string &path) {
        if (path == extend) return json_response("200 OK", R"({"data":{"clientCert":"new-cert","ca":"the-cas"}})");
        if (path == verify) return json_response("200 OK", R"({"data":{}})");
        return not_found();
    });
    fixture f(server.url());

    char *authenticator = strdup("other-auth");   // the caller's: gone before the first request
    f.open(authenticator);
    memset(authenticator, 'x', strlen(authenticator));
    free(authenticator);

    result ext;
    cert_ext_client_extend(f.id, "the-csr", on_extend, &ext);
    run_loop_until(f.loop, [&] { return ext.called(); });
    CHECK(ext.calls == 1);
    CHECK_FALSE(ext.failed);
    CHECK(ext.got_data);

    result ver;
    cert_ext_client_verify(f.id, "new-cert", on_verify, &ver);
    run_loop_until(f.loop, [&] { return ver.called(); });
    CHECK(ver.calls == 1);
    CHECK_FALSE(ver.failed);

    CHECK(server.count(extend) == 1);
    CHECK(server.count(verify) == 1);
}

// no authenticator, no request to make: the client is not opened (and the TLS context stays with the caller)
TEST_CASE("cert-ext-client-needs-an-authenticator", "[controller][cert_ext_client]") {
    FakeHttpServer server([](const std::string &, const std::string &path) { return good_answer(path); });
    fixture f(server.url());

    for (const char *authenticator: {static_cast<const char *>(nullptr), ""}) {
        tls_context *tls = default_tls_context();
        cert_ext_client_t *id = nullptr;
        CHECK(cert_ext_client_open(&f.ctrl, tls, authenticator, &id) == ZITI_INVALID_CONFIG);
        CHECK(id == nullptr);
        tls->free_ctx(tls);
    }
}
