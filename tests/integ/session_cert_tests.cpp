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

// An identity without a cert of its own (it logs in with an external JWT) presents a session cert, which the controller
// signs for it, on its channel to the edge router: a router takes no channel without a cert, so no service could be
// reached. pytest runs it in both login modes (test_session_cert.py): the legacy method asks for the cert itself.

#include <catch2/catch_all.hpp>

#include <cstring>
#include <string>

#include <ziti/ziti.h>
#include <ziti/ziti_log.h>

#include "fixtures.h"

namespace {

struct dial_state {
    std::string token;
    std::string signer;
    std::string service;
    ziti_connection conn{};
    bool authenticated{false};
    bool dialed{false};
    bool connected{false};
    std::string received;
    std::string error;
    bool done{false};
    bool timed_out{false};
};

// the connection is the app's: it is closed, and the context shut down once it is gone
void finish(ziti_context ztx, dial_state *state) {
    if (state->done) return;
    state->done = true;
    if (state->conn == nullptr || ziti_close(state->conn, [](ziti_connection conn) {
            ziti_shutdown(ziti_conn_context(conn));
        }) != ZITI_OK) {
        ziti_shutdown(ztx);
    }
}

void fail(ziti_context ztx, dial_state *state, const std::string &what) {
    if (state->error.empty()) state->error = what;
    finish(ztx, state);
}

ssize_t on_data(ziti_connection conn, const uint8_t *data, ssize_t len) {
    auto *state = static_cast<dial_state *>(ziti_conn_data(conn));
    if (len < 0) {
        fail(ziti_conn_context(conn), state, std::string("read: ") + ziti_errorstr((int) len));
        return 0;
    }
    state->received.append(reinterpret_cast<const char *>(data), (size_t) len);
    if (state->received.size() >= 5) {
        finish(ziti_conn_context(conn), state);
    }
    return len;
}

void on_connect(ziti_connection conn, int status) {
    auto *state = static_cast<dial_state *>(ziti_conn_data(conn));
    if (status != ZITI_OK) {
        fail(ziti_conn_context(conn), state, std::string("dial: ") + ziti_errorstr(status));
        return;
    }
    state->connected = true;
    int rc = ziti_write(conn, (uint8_t *) "hello", 5, nullptr, nullptr);
    if (rc != ZITI_OK) {
        fail(ziti_conn_context(conn), state, std::string("write: ") + ziti_errorstr(rc));
    }
}

void dial(ziti_context ztx, dial_state *state) {
    if (state->dialed) return;
    state->dialed = true;
    int rc = ziti_conn_init(ztx, &state->conn, state);
    if (rc == ZITI_OK) {
        rc = ziti_dial(state->conn, state->service.c_str(), on_connect, on_data);
    }
    if (rc != ZITI_OK) {
        fail(ztx, state, std::string("dial: ") + ziti_errorstr(rc));
    }
}

void on_event(ziti_context ztx, const ziti_event_t *ev) {
    auto *state = static_cast<dial_state *>(ziti_app_ctx(ztx));
    if (state->done) return;

    switch (ev->type) {
    case ZitiAuthEvent:
        if (ev->auth.action == ziti_auth_select_external) {
            ziti_use_ext_jwt_signer(ztx, state->signer.c_str());
            ziti_ext_auth(ztx, nullptr, nullptr);
        } else if (ev->auth.action == ziti_auth_login_external) {
            int rc = ziti_ext_auth_token(ztx, state->token.c_str());
            if (rc != ZITI_OK) fail(ztx, state, std::string("token: ") + ziti_errorstr(rc));
        } else if (ev->auth.action == ziti_auth_cannot_continue) {
            fail(ztx, state, std::string("login: ") + (ev->auth.error ? ev->auth.error : "cannot continue"));
        }
        break;
    case ZitiContextEvent:
        if (ev->ctx.ctrl_status == ZITI_OK) {
            state->authenticated = true;
        } else if (ev->ctx.ctrl_status != ZITI_PARTIALLY_AUTHENTICATED) {
            fail(ztx, state, std::string("context: ") + (ev->ctx.err ? ev->ctx.err : "error"));
        }
        break;
    case ZitiServiceEvent:
        // the service has to be known before it is dialed
        for (int i = 0; ev->service.added && ev->service.added[i]; i++) {
            if (state->service == ev->service.added[i]->name) {
                dial(ztx, state);
            }
        }
        break;
    default:
        break;
    }
}

} // namespace

TEST_CASE_METHOD(LoopTestCase, "ext-jwt-identity-without-cert-connects", "[integ][session-cert]") {
    dial_state state{};
    state.token = checkENV("IDP_TOKEN");
    state.signer = checkENV("IDP_SIGNER");
    state.service = checkENV("test_service");

    // the controller's address and CA only, as a bootstrap config: no key, no cert
    ziti_config client{};
    REQUIRE(ziti_load_config(&client, checkENV("test_client")) == ZITI_OK);
    ziti_config cfg{};
    cfg.id.ca = strdup(client.id.ca);
    model_list_append(&cfg.controllers, strdup(client.controller_url));

    ziti_context ztx = nullptr;
    REQUIRE(ziti_context_init(&ztx, &cfg) == ZITI_OK);
    ziti_options opts{};
    opts.app_ctx = &state;
    opts.events = ZitiContextEvent | ZitiAuthEvent | ZitiServiceEvent;
    opts.event_cb = on_event;
    REQUIRE(ziti_context_set_options(ztx, &opts) == ZITI_OK);
    REQUIRE(ziti_context_run(ztx, loop()) == ZITI_OK);

    // a router that refuses the channel is retried with a backoff and never reported: the wait has to be bounded
    uv_timer_t timer;
    uv_timer_init(loop(), &timer);
    struct timer_ctx {
        ziti_context ztx;
        dial_state *state;
    } tctx{ztx, &state};
    timer.data = &tctx;
    uv_timer_start(&timer, [](uv_timer_t *t) {
        auto *c = static_cast<timer_ctx *>(t->data);
        if (c->state->done) {
            uv_stop(t->loop); // the shutdown is not finishing: the case fails, it does not hang
            return;
        }
        c->state->timed_out = true;
        finish(c->ztx, c->state);
        uv_timer_start(t, [](uv_timer_t *t) { uv_stop(t->loop); }, 5000, 0);
    }, 30000, 0);
    uv_unref((uv_handle_t *) &timer); // the loop ends when the context is gone

    uv_run(loop(), UV_RUN_DEFAULT);
    uv_timer_stop(&timer);
    uv_close((uv_handle_t *) &timer, nullptr);
    uv_run(loop(), UV_RUN_NOWAIT);

    free((void *) cfg.id.ca);
    model_list_clear(&cfg.controllers, free);
    free_ziti_config(&client);

    INFO("error: " << state.error);
    CHECK_FALSE(state.timed_out);
    CHECK(state.authenticated);
    CHECK(state.connected);
    CHECK(state.received == "hello");
}
