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

// ziti_json_post (utils.h): a model object as the JSON body of a POST, against a fake server. What the server
// receives is the point, so is what the callback gets for the answer.

// stc/cstr.h declares _cstr_init as plain `extern`, which mangles under C++; common.h first, then cstr.h
// under C linkage, satisfies both (as in posture_tests.cpp), and before the headers that include cstr.h themselves.
#include <stc/common.h>
extern "C" {
#include <stc/cstr.h>
}

#include "fake_controller.h"

#include "catch2_includes.hpp"

#include "internal_model.h"
#include "utils.h"

#include <json-c/json.h>
#include <tlsuv/http.h>

using namespace fake_controller;

namespace {
    struct answer {
        bool called = false;
        int code = 0;
        std::string err;
        bool ok = false;   // the "ok" of the data of the answer
    };

    void on_answer(tlsuv_http_resp_t *resp, const char *err, json_object *content, void *ctx) {
        auto a = static_cast<answer *>(ctx);
        a->called = true;
        a->code = resp->code;
        if (err) a->err = err;
        if (content) {
            json_object *data = json_object_object_get(content, "data");
            a->ok = data != nullptr && json_object_get_boolean(json_object_object_get(data, "ok"));
        }
    }

    // a client of the fake server that is closed with the loop run, as the owners of one do
    struct http_client {
        uv_loop_t *loop = test_loop();
        tlsuv_http_t http{};

        explicit http_client(const std::string &url) {
            REQUIRE(tlsuv_http_init(loop, &http, url.c_str()) == 0);
        }

        ~http_client() {
            tlsuv_http_close(&http, [](tlsuv_http_t *) {});
            uv_run(loop, UV_RUN_DEFAULT);
        }
    };

    std::string member(const std::string &json, const char *name) {
        std::string value;
        json_object *obj = json_tokener_parse(json.c_str());
        if (obj != nullptr) {
            json_object *m = json_object_object_get(obj, name);
            if (m != nullptr) value = json_object_get_string(m);
            json_object_put(obj);
        }
        return value;
    }
}

TEST_CASE("json-post-sends-the-model-as-the-body-and-gives-the-json-answer", "[util][json_post]") {
    std::mutex mu;
    std::string method;
    FakeHttpServer server([&](const std::string &m, const std::string &) {
        std::lock_guard<std::mutex> lock(mu);
        method = m;
        return json_response("200 OK", R"({"data":{"ok":true}})");
    });
    http_client c(server.url());

    ziti_extend_cert_authenticator_req model;
    model.client_cert_csr = "the-csr";
    answer a;
    ziti_json_post_model(&c.http, "/posted", ziti_extend_cert_authenticator_req, &model, on_answer, &a);
    run_loop_until(c.loop, [&] { return a.called; });

    REQUIRE(server.count("/posted") == 1);
    {
        std::lock_guard<std::mutex> lock(mu);
        CHECK(method == "POST");
    }
    CHECK(member(server.last_body("/posted"), "clientCertCsr") == "the-csr");
    CHECK(server.last_header("/posted", "Content-Type") == std::vector<std::string>{"application/json"});
    CHECK(server.last_header("/posted", "Accept") == std::vector<std::string>{"application/json"});

    CHECK(a.called);
    CHECK(a.err.empty());
    CHECK(a.code == 200);
    CHECK(a.ok);
}

// the function behind the macro, with the meta of the model, and a request that the caller still adds to
TEST_CASE("json-post-returns-the-request-for-more-headers", "[util][json_post]") {
    FakeHttpServer server([](const std::string &, const std::string &) {
        return json_response("200 OK", R"({"data":{"ok":true}})");
    });
    http_client c(server.url());

    ziti_verify_extend_cert_authenticator_req model;
    model.client_cert = "the-cert";
    answer a;
    tlsuv_http_req_t *req = ziti_json_post(&c.http, "/posted", &model,
                                           get_ziti_verify_extend_cert_authenticator_req_meta(), on_answer, &a);
    REQUIRE(req != nullptr);
    tlsuv_http_req_header(req, "X-Added", "by-the-caller");
    run_loop_until(c.loop, [&] { return a.called; });

    REQUIRE(server.count("/posted") == 1);
    CHECK(member(server.last_body("/posted"), "clientCert") == "the-cert");
    CHECK(server.last_header("/posted", "X-Added") == std::vector<std::string>{"by-the-caller"});
    CHECK(server.last_header("/posted", "Content-Type") == std::vector<std::string>{"application/json"});
    CHECK(a.ok);
}
