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

#include "enroll_test_helpers.h"
#include "auth_method.h"


// === Happy Path Tests ===

TEST_CASE_METHOD(LoopTestCase, "enroll-cert-then-list-services", "[integ][enroll-mode]") {
    ctrl_setup cs;
    cs.init(loop());

    // generate keypair + CSR
    tlsuv_private_key_t pk = nullptr;
    DEFER { if (pk) pk->free(pk); };
    REQUIRE(cs.tls->generate_key(&pk) == 0);

    char *csr = nullptr;
    DEFER { free(csr); };
    size_t csr_len = 0;
    REQUIRE(cs.tls->generate_csr_to_pem(pk, &csr, &csr_len,
                                         "O", "OpenZiti",
                                         "CN", "test-cert-svc",
                                         nullptr) == 0);

    auto sub = unique_subject("cert-svc");
    auto jwt = sign_test_jwt(cs.tls, TEST_JWT_SIGNER_KEY,
                             TEST_JWT_SIGNER_ISSUER, sub.c_str(),
                             TEST_JWT_SIGNER_AUDIENCE, 300);

    // enroll with CSR
    enroll_token_ctx ctx;
    ziti_ctrl_enroll_token(&cs.ctrl, jwt.c_str(), csr, enroll_token_cb, &ctx);
    uv_run(loop(), UV_RUN_DEFAULT);

    REQUIRE(ctx.called);
    REQUIRE(ctx.error.err == 0);
    REQUIRE(ctx.resp != nullptr);
    REQUIRE(ctx.resp->client_cert_pem != nullptr);

    // build mTLS context with enrolled cert
    const char *ca = ctx.resp->cas_pem ? ctx.resp->cas_pem : cs.cfg.id.ca;
    auto mtls_tls = default_tls_context();
    DEFER { if (mtls_tls) mtls_tls->free_ctx(mtls_tls); };
    REQUIRE(mtls_tls != nullptr);
    REQUIRE(mtls_tls->set_ca_bundle(mtls_tls, ca, strlen(ca)) == 0);

    // set_own_cert() takes its own references: pk and cert stay ours to free
    tlsuv_certificate_t cert = nullptr;
    DEFER { if (cert) cert->free(cert); };
    REQUIRE(mtls_tls->load_cert(&cert, ctx.resp->client_cert_pem,
                                strlen(ctx.resp->client_cert_pem)) == 0);
    REQUIRE(mtls_tls->set_own_cert(mtls_tls, pk, cert) == 0);

    // connect and authenticate with the new cert
    ziti_controller mtls_ctrl{};
    REQUIRE(ziti_ctrl_init(loop(), &mtls_ctrl, &cs.cfg.controllers, mtls_tls) == ZITI_OK);
    DEFER { ziti_ctrl_close(&mtls_ctrl); };

    zt_x509 mtls_id{pk, cert}; // lent to the method: the identity it logs in with
    auto *auth = legacy_auth_for(loop(), cs.cfg.controller_url, ca, &mtls_id);
    DEFER {
        auth->stop(auth);
        auth->free(auth);
    };
    auto token = auth_login(auth, loop());
    REQUIRE(!token.empty());
    ziti_ctrl_set_token(&mtls_ctrl, token.c_str());

    // list services - verify the identity is functional
    auto services = ctrl_get(mtls_ctrl, ziti_ctrl_get_services);
    // services may be empty (no role attributes on auto-created identity) but should not error

    if (services) {
        free_ziti_service_array(&services);
    }
}


TEST_CASE_METHOD(LoopTestCase, "enroll-token-then-list-services", "[integ][enroll-mode]") {
    ctrl_setup cs;
    cs.init(loop());

    auto sub = unique_subject("token-svc");
    auto jwt = sign_test_jwt(cs.tls, TEST_JWT_SIGNER_KEY,
                             TEST_JWT_TOKEN_SIGNER_ISSUER, sub.c_str(),
                             TEST_JWT_SIGNER_AUDIENCE, 300);

    // enroll without CSR (enrollToToken)
    enroll_token_ctx ctx;
    ziti_ctrl_enroll_token(&cs.ctrl, jwt.c_str(), nullptr, enroll_token_cb, &ctx);
    uv_run(loop(), UV_RUN_DEFAULT);

    REQUIRE(ctx.called);
    REQUIRE(ctx.error.err == 0);
    // no cert returned for token enrollment
    if (ctx.resp) {
        CHECK(ctx.resp->client_cert_pem == nullptr);
    }

    // authenticate with JWT bearer token
    zt_jwt token{};
    REQUIRE(zt_jwt_parse(jwt.c_str(), &token) == ZITI_OK);
    ziti_ctrl_set_ext_token(&cs.ctrl, &token);
    zt_jwt_drop(&token);

    // verify identity exists
    auto identity = ctrl_get(cs.ctrl, ziti_ctrl_current_identity);
    REQUIRE(identity != nullptr);
    free_ziti_identity_data_ptr(identity);

    // list services
    auto services = ctrl_get(cs.ctrl, ziti_ctrl_get_services);
    if (services) {
        free_ziti_service_array(&services);
    }
}


TEST_CASE_METHOD(LoopTestCase, "enroll-none-precreated-list-services", "[integ][enroll-mode]") {
    ctrl_setup cs;
    cs.init(loop());

    // sign JWT with subject matching the pre-created identity
    // the pre-created identity uses external ID matching, so subject = identity name
    auto jwt = sign_test_jwt(cs.tls, TEST_JWT_SIGNER_KEY,
                             TEST_JWT_SIGNER_ISSUER, "test-precreated",
                             TEST_JWT_SIGNER_AUDIENCE, 300);

    // no enrollment call - just set JWT as bearer
    zt_jwt token{};
    REQUIRE(zt_jwt_parse(jwt.c_str(), &token) == ZITI_OK);
    ziti_ctrl_set_ext_token(&cs.ctrl, &token);
    zt_jwt_drop(&token);

    // verify identity
    auto identity = ctrl_get(cs.ctrl, ziti_ctrl_current_identity);
    REQUIRE(identity != nullptr);
    CHECK(std::string(identity->name) == "test-precreated");
    free_ziti_identity_data_ptr(identity);

    // list services - should include test-service (identity has client attribute)
    auto services = ctrl_get(cs.ctrl, ziti_ctrl_get_services);
    REQUIRE(services != nullptr);

    bool found_service = false;
    for (int i = 0; services[i] != nullptr; i++) {
        if (std::string(services[i]->name) == TEST_SERVICE) {
            found_service = true;
        }
    }
    CHECK(found_service);

    free_ziti_service_array(&services);
}


// === Non-Happy Path Tests ===

TEST_CASE_METHOD(LoopTestCase, "enroll-token-already-enrolled", "[integ][enroll-mode]") {
    ctrl_setup cs;
    cs.init(loop());

    auto sub = unique_subject("token-dup");
    auto jwt1 = sign_test_jwt(cs.tls, TEST_JWT_SIGNER_KEY,
                              TEST_JWT_TOKEN_SIGNER_ISSUER, sub.c_str(),
                              TEST_JWT_SIGNER_AUDIENCE, 300);

    // first enrollment should succeed
    enroll_token_ctx ctx1;
    ziti_ctrl_enroll_token(&cs.ctrl, jwt1.c_str(), nullptr, enroll_token_cb, &ctx1);
    uv_run(loop(), UV_RUN_DEFAULT);
    REQUIRE(ctx1.called);
    REQUIRE(ctx1.error.err == 0);

    // second enrollment with same sub should fail
    auto jwt2 = sign_test_jwt(cs.tls, TEST_JWT_SIGNER_KEY,
                              TEST_JWT_TOKEN_SIGNER_ISSUER, sub.c_str(),
                              TEST_JWT_SIGNER_AUDIENCE, 300);

    enroll_token_ctx ctx2;
    ziti_ctrl_enroll_token(&cs.ctrl, jwt2.c_str(), nullptr, enroll_token_cb, &ctx2);
    uv_run(loop(), UV_RUN_DEFAULT);

    REQUIRE(ctx2.called);
    CHECK(ctx2.error.err != 0);
}


TEST_CASE_METHOD(LoopTestCase, "enroll-cert-with-token-only-signer", "[integ][enroll-mode]") {
    ctrl_setup cs;
    cs.init(loop());

    // generate CSR
    tlsuv_private_key_t pk = nullptr;
    DEFER { if (pk) pk->free(pk); };
    REQUIRE(cs.tls->generate_key(&pk) == 0);

    char *csr = nullptr;
    DEFER { free(csr); };
    size_t csr_len = 0;
    REQUIRE(cs.tls->generate_csr_to_pem(pk, &csr, &csr_len,
                                         "O", "OpenZiti",
                                         "CN", "test-wrong-signer",
                                         nullptr) == 0);

    auto sub = unique_subject("cert-wrong");
    // use the token-only signer issuer with a CSR - should be rejected
    auto jwt = sign_test_jwt(cs.tls, TEST_JWT_SIGNER_KEY,
                             TEST_JWT_TOKEN_SIGNER_ISSUER, sub.c_str(),
                             TEST_JWT_SIGNER_AUDIENCE, 300);

    enroll_token_ctx ctx;
    ziti_ctrl_enroll_token(&cs.ctrl, jwt.c_str(), csr, enroll_token_cb, &ctx);
    uv_run(loop(), UV_RUN_DEFAULT);

    REQUIRE(ctx.called);
    CHECK(ctx.error.err != 0);
}


TEST_CASE_METHOD(LoopTestCase, "enroll-token-expired-jwt", "[integ][enroll-mode]") {
    ctrl_setup cs;
    cs.init(loop());

    auto sub = unique_subject("token-expired");
    auto jwt = sign_test_jwt(cs.tls, TEST_JWT_SIGNER_KEY,
                             TEST_JWT_TOKEN_SIGNER_ISSUER, sub.c_str(),
                             TEST_JWT_SIGNER_AUDIENCE, -60); // expired

    enroll_token_ctx ctx;
    ziti_ctrl_enroll_token(&cs.ctrl, jwt.c_str(), nullptr, enroll_token_cb, &ctx);
    uv_run(loop(), UV_RUN_DEFAULT);

    REQUIRE(ctx.called);
    CHECK(ctx.error.err != 0);
}


// === Lifecycle Tests (full ziti_context, OIDC login with a token from an external IdP) ===
//
// The ext-jwt-signer that trusts the IdP and a user's token come from the environment
// (IDP_SIGNER, IDP_TOKEN), which test_ext_jwt.py sets up. Without them the tests skip.

// The test client's CA and controller as a bootstrap config: what an identity has before it enrolls.
// Cleans up after itself, also when a REQUIRE fails halfway.
struct bootstrap_config {
    ziti_config client{};
    ziti_config cfg{};

    void init(const char *client_path) {
        REQUIRE(ziti_load_config(&client, client_path) == ZITI_OK);
        cfg.id.ca = strdup(client.id.ca);
        model_list_append(&cfg.controllers, strdup(client.controller_url));
    }

    ~bootstrap_config() {
        free((void *) cfg.id.ca);
        model_list_clear(&cfg.controllers, free);
        free_ziti_config(&client);
    }
};

// State for lifecycle test event handling
struct lifecycle_state {
    uv_loop_t *loop;
    std::string token;           // pre-obtained IdP token
    std::string signer_name;     // OIDC signer to select
    bool direct{false};          // the app holds the token: no signer is selected, the token goes in when it is asked for
    bool config_received{false};
    bool cert_received{false};   // the config event had a client cert and its key
    bool auth_ok{false};
    bool auth_failed{false};
    bool done{false};            // we shut the context down: events after that are the shutdown, not a result
    std::string error_msg;
    int token_rc{ZITI_OK};       // what ziti_ext_auth_token() returned

    std::string enroll_key;      // what enroll_key_cb returns, when the test sets it
    int enroll_key_calls{0};
    bool key_is_cb_string{false}; // the config event's id.key is exactly what enroll_key_cb returned

    ziti_context ztx{nullptr};
    bool until_router{false};     // keep the context running past the config and the controller login, until a router answers
    bool router_connected{false}; // an edge router accepted the channel's Hello
    bool timed_out{false};
};

// hands the SDK the key string in lifecycle_state::enroll_key; the SDK owns the copy
static int lifecycle_enroll_key_cb(ziti_context ztx, char **key, void *ctx) {
    auto *state = static_cast<lifecycle_state *>(ctx);
    state->enroll_key_calls++;
    *key = strdup(state->enroll_key.c_str());
    return ZITI_OK;
}

static void lifecycle_done(ziti_context ztx, lifecycle_state *state) {
    state->done = true;
    ziti_shutdown(ztx);
}

// hands the SDK the pre-obtained token
static void lifecycle_feed_token(ziti_context ztx, lifecycle_state *state) {
    state->token_rc = ziti_ext_auth_token(ztx, state->token.c_str());
    if (state->token_rc != ZITI_OK) {
        // nothing more is coming: no point in waiting for the timeout
        state->error_msg = ziti_errorstr(state->token_rc);
        lifecycle_done(ztx, state);
    }
}

static void lifecycle_event_cb(ziti_context ztx, const ziti_event_t *ev) {
    auto *state = static_cast<lifecycle_state *>(ziti_app_ctx(ztx));

    if (state->done && ev->type != ZitiConfigEvent) {
        return;
    }

    if (ev->type == ZitiAuthEvent) {
        if (ev->auth.action == ziti_auth_select_external) {
            if (state->direct) {
                // no signer to select, no login to start: the controller decides if it takes the token
                lifecycle_feed_token(ztx, state);
            } else {
                // select the OIDC signer - token is fed after login_external event
                ziti_use_ext_jwt_signer(ztx, state->signer_name.c_str());
                ziti_ext_auth(ztx, nullptr, nullptr);
            }
        } else if (ev->auth.action == ziti_auth_login_external) {
            // signer is configured and ready - feed the pre-obtained token
            lifecycle_feed_token(ztx, state);
        } else if (ev->auth.action == ziti_auth_cannot_continue) {
            state->auth_failed = true;
            state->error_msg = ev->auth.error ? ev->auth.error : "unknown";
            lifecycle_done(ztx, state);
        }
    } else if (ev->type == ZitiContextEvent) {
        if (ev->ctx.ctrl_status == ZITI_OK) {
            state->auth_ok = true;
            if (!state->until_router) {
                lifecycle_done(ztx, state);
            }
        } else if (ev->ctx.ctrl_status != ZITI_PARTIALLY_AUTHENTICATED) {
            state->auth_failed = true;
            state->error_msg = ev->ctx.err ? ev->ctx.err : "unknown";
            lifecycle_done(ztx, state);
        }
    } else if (ev->type == ZitiConfigEvent) {
        // the config belongs to the context: read what the test checks now, not after the shutdown
        state->config_received = true;
        state->cert_received = ev->cfg.config->id.cert && ev->cfg.config->id.key;
        state->key_is_cb_string = ev->cfg.config->id.key && state->enroll_key == ev->cfg.config->id.key;
        if (ev->cfg.config->id.cert && !state->until_router) {
            // cert mode: got the cert, we're done
            lifecycle_done(ztx, state);
        }
    } else if (ev->type == ZitiRouterEvent) {
        if (ev->router.status == EdgeRouterConnected) {
            state->router_connected = true;
            lifecycle_done(ztx, state);
        }
    }
}

// Runs the loop until the context is gone. With lifecycle_state::until_router (and state.ztx set) that is when an
// edge router accepts a channel, or after 30 s: a router that drops the Hello is retried with a backoff and
// never reported, so the wait has to be bounded. The case checks state.router_connected.
static void run_until_router(lifecycle_state &state) {
    uv_timer_t timer;
    uv_timer_init(state.loop, &timer);
    timer.data = &state;
    uv_timer_start(&timer, [](uv_timer_t *t) {
        auto *s = static_cast<lifecycle_state *>(t->data);
        if (s->done) {
            // the shutdown was asked for long ago and is not finishing: stop the run, so the case fails, not hangs
            uv_stop(t->loop);
            return;
        }
        s->timed_out = true;
        lifecycle_done(s->ztx, s);
        // the shutdown gets a moment to end the loop itself, and then the run is stopped
        uv_timer_start(t, [](uv_timer_t *t) { uv_stop(t->loop); }, 5000, 0);
    }, 30000, 0);
    uv_unref((uv_handle_t *)&timer); // the loop ends when the context is gone, the timer only bounds a hang

    uv_run(state.loop, UV_RUN_DEFAULT);
    uv_timer_stop(&timer);
    uv_close((uv_handle_t *)&timer, nullptr);
    uv_run(state.loop, UV_RUN_NOWAIT);
}

TEST_CASE_METHOD(LoopTestCase, "ztx-enroll-cert-lifecycle", "[integ][enroll-mode][lifecycle]") {
    std::string idp_token = checkENV("IDP_TOKEN");
    std::string idp_signer = checkENV("IDP_SIGNER");

    // CA + controller URL only, no cert/key
    bootstrap_config bootstrap;
    bootstrap.init(TEST_CLIENT);

    ziti_context ztx = nullptr;
    REQUIRE(ziti_context_init(&ztx, &bootstrap.cfg) == ZITI_OK);

    lifecycle_state state{};
    state.loop = loop();
    state.ztx = ztx;
    state.token = idp_token;
    state.signer_name = idp_signer;
    // the enrolled certificate is the identity's only credential: the context that enrolled has to reach an
    // edge router with it, without a restart, so the case ends when a router accepts the channel
    state.until_router = true;

    ziti_options opts{};
    opts.app_ctx = &state;
    opts.events = ZitiContextEvent | ZitiAuthEvent | ZitiConfigEvent | ZitiRouterEvent;
    opts.event_cb = lifecycle_event_cb;
    opts.enroll_mode = ziti_enroll_cert;
    ziti_context_set_options(ztx, &opts);

    ziti_context_run(ztx, loop());

    run_until_router(state);

    INFO("error: " << state.error_msg);
    CHECK_FALSE(state.auth_failed);
    CHECK(state.config_received);
    CHECK(state.cert_received);
    INFO("timed out waiting for an edge router to accept the channel: " << state.timed_out);
    CHECK(state.router_connected);
}


// enroll_key_cb returns a reference to a key in the platform keychain, which the SDK cannot read out:
// it has to load it by name, sign the CSR with it, and the config has to keep the reference, not a PEM.
TEST_CASE_METHOD(LoopTestCase, "ztx-enroll-cert-key-cb-lifecycle", "[integ][enroll-mode][lifecycle]") {
    std::string idp_token = checkENV("IDP_TOKEN");
    std::string idp_signer = checkENV("IDP_SIGNER");

    auto tls = default_tls_context();
    DEFER { tls->free_ctx(tls); };
    if (tls->generate_keychain_key == nullptr || tls->remove_keychain_key == nullptr) {
        SKIP("no keychain: " << tls->version());
    }

    // the callback creates the key, the SDK loads it by name
    auto key_name = unique_subject("enroll-key-cb");
    {
        tlsuv_private_key_t pk = nullptr;
        REQUIRE(tls->generate_keychain_key(&pk, key_name.c_str()) == 0);
        pk->free(pk);
    }
    DEFER { tls->remove_keychain_key(key_name.c_str()); };

    lifecycle_state state{};
    state.enroll_key = "keychain:" + key_name;

    bootstrap_config bootstrap;
    bootstrap.init(TEST_CLIENT);

    ziti_context ztx = nullptr;
    REQUIRE(ziti_context_init(&ztx, &bootstrap.cfg) == ZITI_OK);

    state.loop = loop();
    state.token = idp_token;
    state.signer_name = idp_signer;

    ziti_options opts{};
    opts.app_ctx = &state;
    opts.events = ZitiContextEvent | ZitiAuthEvent | ZitiConfigEvent;
    opts.event_cb = lifecycle_event_cb;
    opts.enroll_mode = ziti_enroll_cert;
    ziti_context_set_options(ztx, &opts);
    ziti_set_enroll_key_cb(ztx, lifecycle_enroll_key_cb, &state);

    ziti_context_run(ztx, loop());

    uv_timer_t timer;
    uv_timer_init(loop(), &timer);
    timer.data = loop();
    uv_timer_start(&timer, [](uv_timer_t *t) {
        uv_stop((uv_loop_t *)t->data);
    }, 30000, 0);
    uv_unref((uv_handle_t *)&timer); // the loop ends when the context is gone, the timer only bounds a hang

    uv_run(loop(), UV_RUN_DEFAULT);
    uv_timer_stop(&timer);
    uv_close((uv_handle_t *)&timer, nullptr);
    uv_run(loop(), UV_RUN_NOWAIT);

    INFO("error: " << state.error_msg);
    CHECK(state.token_rc == ZITI_OK);
    CHECK(state.enroll_key_calls == 1);
    CHECK_FALSE(state.auth_failed);
    CHECK(state.config_received);
    CHECK(state.cert_received);
    CHECK(state.key_is_cb_string);
}


TEST_CASE_METHOD(LoopTestCase, "ztx-enroll-token-lifecycle", "[integ][enroll-mode][lifecycle]") {
    std::string idp_token = checkENV("IDP_TOKEN");
    std::string idp_signer = checkENV("IDP_SIGNER");

    // CA + controller URL only, no cert/key
    bootstrap_config bootstrap;
    bootstrap.init(TEST_CLIENT);

    ziti_context ztx = nullptr;
    REQUIRE(ziti_context_init(&ztx, &bootstrap.cfg) == ZITI_OK);

    lifecycle_state state{};
    state.loop = loop();
    state.ztx = ztx;
    state.token = idp_token;
    state.signer_name = idp_signer;
    state.until_router = true;

    ziti_options opts2{};
    opts2.app_ctx = &state;
    opts2.events = ZitiContextEvent | ZitiAuthEvent | ZitiConfigEvent | ZitiRouterEvent;
    opts2.event_cb = lifecycle_event_cb;
    opts2.enroll_mode = ziti_enroll_token;
    ziti_context_set_options(ztx, &opts2);

    ziti_context_run(ztx, loop());

    run_until_router(state);

    INFO("error: " << state.error_msg);
    CHECK_FALSE(state.auth_failed);
    CHECK(state.auth_ok);
    CHECK(state.config_received);
    INFO("timed out waiting for an edge router to accept the channel: " << state.timed_out);
    CHECK(state.router_connected);
}


// Like ztx-enroll-token-lifecycle, for an app that holds the token already (a CI job with the token of its
// workflow): it gives it to the SDK when asked to log in, and selects no signer. Only IDP_TOKEN is needed;
// the signer that trusts the token's issuer need not have an IdP url or a client id.
TEST_CASE_METHOD(LoopTestCase, "ztx-enroll-token-direct-lifecycle", "[integ][enroll-mode][lifecycle]") {
    std::string idp_token = checkENV("IDP_TOKEN");

    // CA + controller URL only, no cert/key
    bootstrap_config bootstrap;
    bootstrap.init(TEST_CLIENT);

    ziti_context ztx = nullptr;
    REQUIRE(ziti_context_init(&ztx, &bootstrap.cfg) == ZITI_OK);

    lifecycle_state state{};
    state.loop = loop();
    state.token = idp_token;
    state.direct = true;
    state.ztx = ztx;
    state.until_router = true;

    ziti_options opts2{};
    opts2.app_ctx = &state;
    opts2.events = ZitiContextEvent | ZitiAuthEvent | ZitiConfigEvent | ZitiRouterEvent;
    opts2.event_cb = lifecycle_event_cb;
    opts2.enroll_mode = ziti_enroll_token;
    ziti_context_set_options(ztx, &opts2);

    ziti_context_run(ztx, loop());

    run_until_router(state);

    INFO("error: " << state.error_msg);
    CHECK_FALSE(state.auth_failed);
    CHECK(state.auth_ok);
    CHECK(state.config_received);
    INFO("timed out waiting for an edge router to accept the channel: " << state.timed_out);
    CHECK(state.router_connected);
}


TEST_CASE_METHOD(LoopTestCase, "ztx-enroll-none-lifecycle", "[integ][enroll-mode][lifecycle]") {
    std::string idp_token = checkENV("IDP_TOKEN");
    std::string idp_signer = checkENV("IDP_SIGNER");

    // CA + controller URL only, no cert/key
    bootstrap_config bootstrap;
    bootstrap.init(TEST_CLIENT);

    ziti_context ztx = nullptr;
    REQUIRE(ziti_context_init(&ztx, &bootstrap.cfg) == ZITI_OK);

    lifecycle_state state{};
    state.loop = loop();
    state.token = idp_token;
    state.signer_name = idp_signer;

    ziti_options opts3{};
    opts3.app_ctx = &state;
    opts3.events = ZitiContextEvent | ZitiAuthEvent | ZitiConfigEvent;
    opts3.event_cb = lifecycle_event_cb;
    opts3.enroll_mode = ziti_enroll_none;
    ziti_context_set_options(ztx, &opts3);

    ziti_context_run(ztx, loop());

    uv_timer_t timer;
    uv_timer_init(loop(), &timer);
    timer.data = loop();
    uv_timer_start(&timer, [](uv_timer_t *t) {
        uv_stop((uv_loop_t *)t->data);
    }, 30000, 0);
    uv_unref((uv_handle_t *)&timer); // the loop ends when the context is gone, the timer only bounds a hang

    uv_run(loop(), UV_RUN_DEFAULT);
    uv_timer_stop(&timer);
    uv_close((uv_handle_t *)&timer, nullptr);
    uv_run(loop(), UV_RUN_NOWAIT);

    INFO("error: " << state.error_msg);
    CHECK_FALSE(state.auth_failed);
    CHECK(state.auth_ok);
}
