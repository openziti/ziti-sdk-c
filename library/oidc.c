// Copyright (c) 2023-2026.  NetFoundry Inc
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

#include <assert.h>
#include <ctype.h>

#include <json-c/json.h>
#include <sodium.h>
#include <stc/cstr.h>

#ifndef _WIN32
#include <unistd.h>
#endif

#include "auth_method.h"
#include "credentials.h"
#include "internal_model.h"
#include "oidc.h"
#include "session_cert_req.h"
#include "utils.h"
#include "zt_internal.h"
#include "ziti/errors.h"

#define state_len 30
#define state_code_len sodium_base64_ENCODED_LEN(code_len, sodium_base64_VARIANT_URLSAFE_NO_PADDING)

#define code_len 40
#define code_verifier_len sodium_base64_ENCODED_LEN(code_len, sodium_base64_VARIANT_URLSAFE_NO_PADDING)
#define code_challenge_len sodium_base64_ENCODED_LEN(crypto_hash_sha256_BYTES, sodium_base64_VARIANT_URLSAFE_NO_PADDING)

#define _str(x) #x
#define auth_cb_port 20314 /* 'OZ' */
#define auth_url_path "/auth/callback"
#define cb_url(host,port,path) "http://" host ":" _str(port) path
#define default_cb_url cb_url("localhost",auth_cb_port,auth_url_path)
#define default_scope "openid"

#define AUTH_EP "authorization_endpoint"
#define TOKEN_EP "token_endpoint"
#define OIDC_CONFIG ".well-known/openid-configuration"

#define INTERNAL_CLIENT_ID  "openziti"
#define INTERNAL_TOKEN_TYPE "access_token"
#define INTERNAL_SCOPES     "openid offline_access"

#define LOGIN_CERT "/oidc/login/cert"
#define LOGIN_JWT  "/oidc/login/ext-jwt"
#define LOGIN_TOTP "/oidc/login/totp"
#define LOGIN_TOTP_ENROLL LOGIN_TOTP "/enroll"
#define LOGIN_TOTP_VERIFY LOGIN_TOTP_ENROLL "/verify"

// where the client asks the controller for a session cert itself when the token response had none
#define SESSION_CERTS_PATH "/edge/client/v1/current-api-session/certificates"
// how long that request may take: the token that arrived waits for its answer
#define OIDC_CERT_REQUEST_TIMEOUT_MS (10 * 1000)

#define OIDC_LOG(lvl, fmt, ...) ZITI_LOG(lvl, "oidc[internal] " fmt, ##__VA_ARGS__)

// how long an auth-flow failure keeps being treated as temporary, and the
// full-jitter backoff between attempts inside that window (max ~32s/attempt)
// match external auth timing
#define OIDC_AUTH_RETRY_WINDOW_MS (60 * 1000)
// how many times in a row the controller has to answer with a server error before the client moves to another one
#define OIDC_SERVER_ERRORS_BEFORE_FAILOVER 3
#define AUTH_BACKOFF_MAX  5
#define AUTH_BACKOFF_BASE 1000
#define AUTH_MIN_BACKOFF 10

typedef struct auth_req auth_req;

static void oidc_client_set_tokens(oidc_client_t *clt, json_object *tok_json);

// resp/body are NULL for failures that are not an HTTP status:
// malformed redirect, missing credentials, cancellation
static void failed_auth_req(struct auth_req *req, tlsuv_http_resp_t *resp, json_object *body, const char *error);

static void refresh_time_cb(uv_timer_t *t);

static void oidc_use_login_cert(oidc_client_t *clt);
static int oidc_prepare_csr(oidc_client_t *clt, bool rotate);
static bool oidc_wants_session_cert(const oidc_client_t *clt);
static void oidc_retire_pair(oidc_client_t *clt);
static void oidc_report_failed(oidc_client_t *clt, const void *reason);

static uint64_t oidc_refresh_delay(oidc_client_t *clt);

// =====================================================================
// auth-method facade
//
// Wraps oidc_client_t in the ziti_auth_method_t interface used by ziti.c.
// new_oidc_auth() returns &clt->api; callers use container_of to recover
// the enclosing oidc_client_t.
// =====================================================================

#define OIDC_AUTH_FROM_API(s) container_of((s), oidc_client_t, api)

static void oidc_auth_config_cb(oidc_client_t *clt, int status, const char *err);
static void oidc_auth_token_cb(oidc_client_t *clt, enum oidc_status status, const void *data);
static int oidc_auth_start(ziti_auth_method_t *self, auth_state_cb cb, void *ctx);
static int oidc_auth_mfa(ziti_auth_method_t *self, const char *code, auth_mfa_cb cb);
static int oidc_auth_stop(ziti_auth_method_t *self);
static int oidc_auth_refresh(ziti_auth_method_t *self);
static const struct timeval *oidc_auth_expiration(ziti_auth_method_t *self);
static int oidc_auth_ext_jwt(ziti_auth_method_t *self, const char *token);
static int oidc_auth_set_endpoint(ziti_auth_method_t *self, const api_path *api);
static int oidc_auth_set_ca(ziti_auth_method_t *self, const char *ca);
static int oidc_auth_set_failover(ziti_auth_method_t *self, auth_next_url_cb cb, void *ctx);
static void oidc_auth_free(ziti_auth_method_t *self);
static void oidc_auth_dump(ziti_auth_method_t *self, int (*printer)(void *arg, const char *fmt, ...), void *ctx);
static void oidc_auth_close_cb(oidc_client_t *clt);
static void oidc_apply_auth(oidc_client_t *clt, tlsuv_http_req_t *req);
static int oidc_totp_enroll(
    ziti_auth_method_t *self,
    void (*cb)(ziti_mfa_enrollment *mfa_enrollment, const ziti_error *err, void *ctx), 
    void *ctx);

static int oidc_totp_verify(
    ziti_auth_method_t *self,
    const char *code,
    void (*cb)(void *, const ziti_error *, void *), void *ctx);


struct auth_req {
    oidc_client_t *clt;
    char code_verifier[code_verifier_len];
    char code_challenge[code_challenge_len];
    char state[state_code_len];
    cstr id;
    bool totp;
    bool cert_login; // login leg presented a client cert (not an ext JWT)
};


static void handle_unexpected_resp(oidc_client_t *clt, tlsuv_http_resp_t *resp, json_object *body) {
    OIDC_LOG(WARN, "unexpected OIDC response");
    OIDC_LOG(WARN, "%s %d %s", resp->http_version, resp->code, resp->status);
    tlsuv_http_hdr *h;
    LIST_FOREACH(h, &resp->headers, _next) {
        OIDC_LOG(WARN, "%s: %s", h->name, h->value);
    }
    OIDC_LOG(WARN, "%s", json_object_get_string(body));
}

int oidc_client_init(uv_loop_t *loop, oidc_client_t *clt,
                     const char *provider, tls_context *tls) {
    assert(clt != NULL);
    assert(provider != NULL);

    OIDC_LOG(INFO, "initializing with provider[%s]", provider);
    clt->config = NULL;
    clt->config_cb = NULL;
    clt->token_cb = NULL;
    clt->close_cb = NULL;
    clt->provider_url = cstr_init();
    clt->failover_config = NULL;
    clt->failover_url = cstr_init();

    if (tlsuv_http_init(loop, &clt->http, provider) != 0) {
        OIDC_LOG(ERROR, "ziti_jwt_signer.provider_url[%s] is invalid", provider);
        return ZITI_INVALID_CONFIG;
    }
    int rc = oidc_client_set_cfg(clt, provider);
    if (rc != 0) {
        return rc;
    }
    clt->http.data = clt;
    // keep the context: auth_cb() and refresh_time_cb() both call
    // clt->tls->set_own_cert() whenever clt->x509 is set. new_oidc_auth()
    // assigns the same pointer before calling us; ownership is unchanged - only
    // the facade's close callback frees it.
    clt->tls = tls;
    tlsuv_http_set_ssl(&clt->http, tls);
    tlsuv_http_connect_timeout(&clt->http, 10000);
    tlsuv_http_idle_keepalive(&clt->http, 0);
    tlsuv_http_header(&clt->http, HTTP_ACCEPT, APPLICATION_JSON);

    clt->timer = calloc(1, sizeof(*clt->timer));
    uv_timer_init(loop, clt->timer);
    clt->timer->data = clt;
    uv_unref((uv_handle_t *) clt->timer);

    clt->auth_failures = 0;
    clt->auth_retry_until = 0;
    clt->auth_retry_window = OIDC_AUTH_RETRY_WINDOW_MS;
    clt->primary_ok = false;

    return 0;
}

int oidc_client_set_cfg(oidc_client_t *clt, const char *provider) {
    assert(provider != NULL);
    struct tlsuv_url_s url = {0};
    if (tlsuv_parse_url(&url, provider) != 0 || url.scheme_len == 0 || url.hostname_len == 0) {
        OIDC_LOG(ERROR, "invalid provider URL[%s]", provider);
        return ZITI_INVALID_CONFIG;
    }

    cstr_assign(&clt->provider_url, provider);
    if (!cstr_contains(&clt->provider_url, "/oidc")) {
        cstr_append(&clt->provider_url, "/oidc");
    }

    return 0;
}

static void internal_config_cb(tlsuv_http_resp_t *r, const char * err, json_object *resp, void *ctx) {
    oidc_client_t *clt = ctx;
    int status = 0;

    if (r->code < 0) {
        status = r->code;
        err = err ? err : uv_strerror((int) r->code);
    } else if (ziti_http_error_is_temporary(r, resp)) {
        // a server that is not up to answering (or the proxy in front of it) is the same as one that is not there: the
        // caller waits and asks again, it does not take this for a configuration that cannot be used
        OIDC_LOG(WARN, "OIDC configuration is not available: %d %s", r->code, r->status);
        status = ZITI_CONTROLLER_UNAVAILABLE;
        err = r->status;
    } else if (r->code != 200 && resp == NULL) {
        OIDC_LOG(ERROR, "unexpected response code[%d] body=%s", r->code, json_object_get_string(resp));
        status = UV_EINVAL;
        err = r->status;
    } else {
        // check expected configuration values are present and valid
        // to avoid surprises later
        if (json_object_get_type(resp) != json_type_object) {
            status = UV_EINVAL;
        } else if (json_object_object_get(resp, AUTH_EP) == NULL ||
                   json_object_object_get(resp, TOKEN_EP) == NULL) {
            OIDC_LOG(ERROR, "invalid OIDC config: %s and %s are required", AUTH_EP, TOKEN_EP);
            OIDC_LOG(DEBUG, "response body: %s", json_object_get_string(resp));
            status = UV_EINVAL;
        }
    }

    clt->configuring = false;

    if (status == 0) {
        json_object_put(clt->config);
        clt->config = json_object_get(resp);
        // config has full URLs, so we can drop the prefix now
        tlsuv_http_set_path_prefix(&clt->http, "");

        if (clt->need_refresh) {
            clt->need_refresh = false;
            uv_timer_start(clt->timer, refresh_time_cb, 0, 0);
            OIDC_LOG(DEBUG, "continuing pending token refresh");
        } else if (clt->token_cb != NULL) {
            oidc_client_start(clt, clt->token_cb);
        }
    }

    oidc_config_cb cb = clt->config_cb;
    if (cb) {
        clt->config_cb = NULL;
        cb(clt, status, err);
    }
}

int oidc_client_configure(oidc_client_t *clt, oidc_config_cb cb) {
    if (clt->request) {
        OIDC_LOG(ERROR, "cannot configure while another request is in progress");
        return UV_EALREADY;
    }
    if (clt->refresh_req) {
        OIDC_LOG(DEBUG, "cancelling pending refresh request");
        tlsuv_http_req_cancel(&clt->http, clt->refresh_req);
        clt->refresh_req = NULL;
        clt->need_refresh = true;
    }

    uv_timer_stop(clt->timer);
    clt->configuring = true;
    clt->config_cb = cb;
    json_object_put(clt->config);
    clt->config = NULL;

    OIDC_LOG(DEBUG, "configuring provider[%s]", cstr_str(&clt->provider_url));
    tlsuv_http_set_url(&clt->http, cstr_str(&clt->provider_url));
    if (ziti_json_request(&clt->http, "GET", OIDC_CONFIG, internal_config_cb, clt) == NULL) {
        // the client is closed: the configuration fails as one whose request the close cancelled
        clt->configuring = false;
        clt->config_cb = NULL;
        if (cb) cb(clt, UV_ECANCELED, uv_strerror(UV_ECANCELED));
    }
    return 0;
}

static auth_req *new_auth_req(oidc_client_t *clt) {
    auth_req *req = calloc(1, sizeof(*req));
    req->clt = clt;

    uint8_t code[code_len];
    uv_random(NULL, NULL, code, sizeof(code), 0, NULL);
    sodium_bin2base64(req->code_verifier, sizeof(req->code_verifier),
                      code, sizeof(code), sodium_base64_VARIANT_URLSAFE_NO_PADDING);
    uint8_t hash[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(hash, (const uint8_t *) req->code_verifier, strlen(req->code_verifier));
    sodium_bin2base64(req->code_challenge, sizeof(req->code_challenge),
                      hash, sizeof(hash), sodium_base64_VARIANT_URLSAFE_NO_PADDING);

    uint8_t state[state_len];
    uv_random(NULL, NULL, state, sizeof(state), 0, NULL);
    sodium_bin2base64(req->state, sizeof(req->state),
                      state, sizeof(state), sodium_base64_VARIANT_URLSAFE_NO_PADDING);

    return req;
}

static void free_auth_req(auth_req *req) {
    if (req == NULL) return;

    cstr_drop(&req->id);
    free(req);
}

// ziti_http_error_is_temporary() covers the shapes that are transient wherever
// they turn up: transport errors, 5xx, and zitadel's generic 400/server_error.
// This adds the auth-flow-specific cases on top.
//
// cert_login says the failed request was the client-cert login leg. That
// distinction matters for 401/403/404, which all mean "we do not know this
// identity":
//   - on the cert login, right after enrollment, that is the controller node we
//     reached not having the new identity yet - worth waiting out, and the whole
//     reason this retry exists;
//   - on the ext-jwt login it means the token maps to no identity, which no
//     amount of waiting changes (openziti/ziti-tunnel-sdk-c
//     TestExternalAuthSingleSigner/enrollToNoneRejectsUnknownControllerIdentity
//     depends on that being reported promptly);
//   - on the authorize leg no credentials have been presented yet, so it is not
//     a replication symptom either.
//
// 429 is deliberately not here: rate limiting is transient for every caller, so
// it lives in ziti_http_error_is_temporary() and needs no leg-specific gate.
static bool auth_error_is_temporary(tlsuv_http_resp_t *resp, json_object *body, bool cert_login) {
    if (resp == NULL) return false; // not an HTTP status: bad redirect, no credentials, cancel
    if (ziti_http_error_is_temporary(resp, body)) return true;

    if (!cert_login) return false;

    switch (resp->code) {
        case HTTP_STATUS_UNAUTHORIZED:
        case HTTP_STATUS_FORBIDDEN:
        case HTTP_STATUS_NOT_FOUND:
            return true;
        default:
            return false;
    }
}

// A 429 may carry Retry-After (RFC 9110 10.2.3) telling us how long to stay
// away; honour it instead of our own jitter, since the server knows better when
// it is rate limiting. Only the delay-seconds form is parsed - the HTTP-date
// form would need strptime(), which MSVC does not have, and the controller and
// zitadel both send seconds. Returns 0 when the header is absent or unusable,
// meaning "fall back to normal backoff".
static uint64_t auth_retry_after_ms(tlsuv_http_resp_t *resp) {
    if (resp == NULL || resp->code != HTTP_STATUS_TOO_MANY_REQUESTS) return 0;

    const char *val = tlsuv_http_resp_header(resp, HTTP_RETRY_AFTER);
    if (val == NULL) return 0;

    char *end = NULL;
    unsigned long long secs = strtoull(val, &end, 10);
    if (end == val) {
        // no leading digits at all: an HTTP-date, or garbage
        OIDC_LOG(DEBUG, "ignoring un-parsable " HTTP_RETRY_AFTER "[%s], using backoff", val);
        return 0;
    }
    while (*end == ' ' || *end == '\t') end++;
    if (*end != '\0') {
        OIDC_LOG(DEBUG, "ignoring malformed " HTTP_RETRY_AFTER "[%s], using backoff", val);
        return 0;
    }

    // cap well above the retry window so the multiply below cannot overflow;
    // schedule_auth_retry() decides what to do with a delay this long
    if (secs > 24 * 60 * 60) secs = 24 * 60 * 60;
    return (uint64_t) secs * 1000;
}

// forget the retry window: called on a successful auth and whenever the app
// deliberately restarts the flow, so the next failure gets a fresh window
// rather than an already-exhausted one
static void reset_auth_retry(oidc_client_t *clt) {
    clt->auth_failures = 0;
    clt->auth_retry_until = 0;
}

// the configuration of the controller the client moved to arrived (or the client is going away, or the context
// points it somewhere itself): what worked before is not needed any more
static void failover_forget(oidc_client_t *clt) {
    json_object_put((json_object *) clt->failover_config);
    clt->failover_config = NULL;
    cstr_clear(&clt->failover_url);
}

// Moves the client to the controller the failover selector offers, when it offers one. The configuration of the new
// controller is fetched, and what was going on (a refresh with the refresh token the client has, or a login when it
// has none) goes on there. The configuration and the provider URL that worked are kept until the new one arrives, so
// that the client can go back to them when no controller answers (see oidc_auth_config_cb). False, and nothing
// changed, when there is nowhere to go: no selector, nothing offered, the client's own controller offered, or the
// client is closing or in the middle of a request.
static bool oidc_failover(oidc_client_t *clt) {
    if (clt->next_url == NULL || clt->close_cb != NULL || clt->request != NULL ||
        clt->timer == NULL || uv_is_closing((const uv_handle_t *) clt->timer)) {
        return false;
    }

    const char *next = clt->next_url(clt->next_url_ctx, cstr_str(&clt->provider_url));
    if (next == NULL) {
        return false;
    }

    cstr url = ziti_api_url(next, "/oidc");
    bool moved = false;
    if (!cstr_equals(&clt->provider_url, cstr_str(&url))) {
        cstr previous = cstr_from(cstr_str(&clt->provider_url));
        // configure() drops the configuration: keep one, it is what worked
        json_object *previous_config = json_object_get((json_object *) clt->config);
        const bool need_refresh = clt->need_refresh;

        if (oidc_client_set_cfg(clt, cstr_str(&url)) == 0) {
            clt->need_refresh = true;
            if (oidc_client_configure(clt, oidc_auth_config_cb) == 0) {
                // a second move before the first one got its configuration keeps what worked before both
                if (clt->failover_config == NULL && previous_config != NULL) {
                    clt->failover_config = previous_config;
                    previous_config = NULL;
                    cstr_assign(&clt->failover_url, cstr_str(&previous));
                }
                reset_auth_retry(clt);
                clt->refresh_failures = 0;
                clt->server_error_answers = 0;
                OIDC_LOG(INFO, "switching OIDC provider to [%s]", cstr_str(&url));
                moved = true;
            } else {
                clt->need_refresh = need_refresh;
                oidc_client_set_cfg(clt, cstr_str(&previous));
            }
        }
        json_object_put(previous_config);
        cstr_drop(&previous);
    }
    cstr_drop(&url);
    return moved;
}

// A controller that answers with a server error (5xx) is alive, and is given time to recover: a busy one that sent its
// clients away would overload the others. One that keeps doing so is not serving its clients though: it may be cut off
// from its cluster, and the others, connected to it, may serve. After OIDC_SERVER_ERRORS_BEFORE_FAILOVER answers in a row
// the client moves, as it does when the controller cannot be reached. Any other answer ends the run: a 429 is the
// controller pacing its clients, and says nothing about whether it can serve. A client that has nowhere to go starts the
// count again, so the selector is asked once per run and not at every answer.
// True when the client moved, and the caller has nothing more to do.
static bool server_error_failover(oidc_client_t *clt, const tlsuv_http_resp_t *resp) {
    if (resp->code / 100 != 5) {
        clt->server_error_answers = 0;
        return false;
    }

    if (++clt->server_error_answers < OIDC_SERVER_ERRORS_BEFORE_FAILOVER) {
        return false;
    }
    OIDC_LOG(WARN, "controller kept answering with a server error (%d %s): looking for another one",
             resp->code, resp->status);
    clt->server_error_answers = 0;
    return oidc_failover(clt);
}

static void auth_retry_cb(uv_timer_t *t) {
    uv_unref((uv_handle_t *) t);
    oidc_client_t *clt = t->data;
    OIDC_LOG(DEBUG, "retrying auth flow, attempt %d", clt->auth_failures + 1);
    oidc_client_start(clt, clt->token_cb);
}

// Arms a retry of the whole auth flow if this failure looks temporary and the
// retry window has not run out. Returns true when a retry is pending, in which
// case the caller must stay silent: the app keeps whatever auth state it has and
// is not told about an intermediate failure.
//
// A transport error (no HTTP status: the name does not resolve, the connection is refused or times out) is not an
// answer of the controller. It does not say that the identity is unknown or that the login was turned down, only
// that the network or the provider is away, for as long as it is: an app in the background has no network for
// hours. It is retried with a backoff for as long as it lasts, with no window and whatever the leg, like the refresh
// of the token. Giving up would report an authentication failure and leave the context to wait for the app.
static bool schedule_auth_retry(oidc_client_t *clt, tlsuv_http_resp_t *resp, json_object *body,
                                bool cert_login) {
    if (clt->token_cb == NULL) return false;
    if (!auth_error_is_temporary(resp, body, cert_login)) return false;

    // resp is not NULL: auth_error_is_temporary() is false for no response
    const bool transport = resp->code < 0;

    // controller knows about this identity
    if (clt->primary_ok && !transport) return false;

    // same guard as oidc_client_refresh(): nothing to arm during/after teardown
    if (clt->timer == NULL || uv_is_closing((const uv_handle_t *) clt->timer)) {
        OIDC_LOG(DEBUG, "not retrying auth: timer is %s", clt->timer ? "closing" : "null");
        return false;
    }

    if (transport) {
        // another controller may be reachable: the login goes on there
        if (oidc_failover(clt)) return true;

        // the time of an outage does not count against the window of the failures that are not transport errors: the
        // first of those after it is retried like the first one before it
        clt->auth_retry_until = 0;

        // no MAX(): it would evaluate next_backoff() twice, and every call counts a failure
        uint64_t delay = next_backoff(&clt->auth_failures, AUTH_BACKOFF_MAX, AUTH_BACKOFF_BASE);
        if (delay < AUTH_BACKOFF_BASE) delay = AUTH_BACKOFF_BASE;

        OIDC_LOG(WARN, "OIDC auth failed (%d %s), attempt %d; retrying in %" PRIu64 ".%03" PRIu64 " s",
                 resp->code, resp->status, clt->auth_failures, delay / 1000, delay % 1000);
        uv_ref((uv_handle_t *) clt->timer);
        uv_timer_start(clt->timer, auth_retry_cb, delay, 0);
        return true;
    }

    // a controller that keeps answering with a server error is not serving: another one may
    if (server_error_failover(clt, resp)) {
        return true;
    }

    uint64_t now = uv_now(clt->timer->loop);
    if (clt->auth_retry_until == 0) {
        uint64_t window = clt->auth_retry_window ? clt->auth_retry_window : OIDC_AUTH_RETRY_WINDOW_MS;
        clt->auth_retry_until = now + window;
        OIDC_LOG(DEBUG, "treating auth failures as temporary for the next %" PRIu64 " ms", window);
    }

    if (now >= clt->auth_retry_until) {
        OIDC_LOG(WARN, "OIDC auth kept failing for the whole retry window, giving up after %d attempts",
                 clt->auth_failures);
        clt->auth_failures = 0;
        clt->auth_retry_until = 0;
        return false;
    }

    uint64_t remaining = clt->auth_retry_until - now;
    // always advance the attempt counter, even when the delay comes from the
    // server, so the log and the eventual give-up still count attempts
    uint64_t delay = next_backoff(&clt->auth_failures, AUTH_BACKOFF_MAX, AUTH_BACKOFF_BASE);

    uint64_t retry_after = auth_retry_after_ms(resp);
    if (retry_after > 0) {
        // Coming back before the server said to would defeat the point of
        // handling the header, so if the requested wait does not fit in what is
        // left of the window, give up now instead of clamping it down.
        if (retry_after > remaining) {
            OIDC_LOG(WARN, "OIDC auth rate limited for %" PRIu64 " s, longer than the %" PRIu64
                           " s left in the retry window; giving up after %d attempts",
                     retry_after / 1000, remaining / 1000, clt->auth_failures);
            clt->auth_failures = 0;
            clt->auth_retry_until = 0;
            return false;
        }
        OIDC_LOG(DEBUG, "honouring " HTTP_RETRY_AFTER " of %" PRIu64 " s over computed backoff of %"
                        PRIu64 " ms", retry_after / 1000, delay);
        delay = retry_after;
    } else if (delay > remaining) {
        delay = remaining; // don't sleep past the window
    }
    if (delay < AUTH_MIN_BACKOFF) delay = AUTH_MIN_BACKOFF;

    OIDC_LOG(WARN, "OIDC auth failed (%d %s), attempt %d; retrying in %" PRIu64 ".%03" PRIu64
                   " s (%" PRIu64 " s left in window)",
             resp->code, resp->status, clt->auth_failures, delay / 1000, delay % 1000, remaining / 1000);

    uv_ref((uv_handle_t *) clt->timer);
    uv_timer_start(clt->timer, auth_retry_cb, delay, 0);
    return true;
}

static void failed_auth_req(auth_req *req, tlsuv_http_resp_t *resp, json_object *body, const char *error) {
    oidc_client_t *clt = req->clt;
    // read off the request before it is freed below
    const bool cert_login = req->cert_login;

    // clear and free before arming a retry: the retry re-enters
    // oidc_client_start(), which allocates a fresh auth_req
    if (clt != NULL && clt->request == req) {
        clt->request = NULL;
    }
    free_auth_req(req);
    if (clt == NULL) return;

    if (schedule_auth_retry(clt, resp, body, cert_login)) return; // stay silent, retry pending

    if (clt->token_cb) {
        OIDC_LOG(WARN, "OIDC authorization failed: %s", error);
        oidc_report_failed(clt, error);
    }
}

// the controller signs the CSR of a login when the code is exchanged, and rejects the exchange (400 invalid_request)
// when it cannot: whatever the reason, its signer is the one that signs every enrollment, and the request for a session
// cert over HTTP would meet the same refusal. a client that has an identity cert to log in with does not give up on
// that login: it logs in again, once, without a CSR, as the clients that never sent one do, and asks for no session
// cert until a login of its own starts. one that has no identity cert fails as before, since a session cert is all it
// could connect with. true when the login was started again, and `req` is gone
static bool oidc_retry_without_csr(auth_req *req, tlsuv_http_resp_t *resp, json_object *body) {
    oidc_client_t *clt = req->clt;
    if (!req->cert_login || clt->csr_pem == NULL || clt->close_cb != NULL || clt->token_cb == NULL ||
        resp->code != HTTP_STATUS_BAD_REQUEST) {
        return false;
    }
    json_object *error = json_object_object_get(body, "error");
    if (!json_object_is_type(error, json_type_string) ||
        strcmp(json_object_get_string(error), "invalid_request") != 0) {
        return false;
    }

    json_object *description = json_object_object_get(body, "error_description");
    OIDC_LOG(WARN, "the controller rejected the CSR of the login (%s): logging in again without a session certificate",
             json_object_is_type(description, json_type_string) ? json_object_get_string(description) : "no reason given");

    // nothing will come for this key
    oidc_client_set_csr(clt, NULL, false);
    if (clt->pending_key != NULL) {
        clt->pending_key->free(clt->pending_key);
        clt->pending_key = NULL;
    }
    clt->csr_rejected = true;

    if (clt->request == req) {
        clt->request = NULL;
    }
    free_auth_req(req);

    clt->csr_retry_login = true;
    int rc = oidc_client_start(clt, clt->token_cb);
    clt->csr_retry_login = false;
    if (rc != 0) {
        OIDC_LOG(WARN, "the login cannot be started again: %d", rc);
        oidc_report_failed(clt, "the login cannot be started again without a CSR");
    }
    return true;
}

static void token_cb(tlsuv_http_resp_t *http_resp, const char *err, json_object *resp, void *ctx) {
    auth_req *req = ctx;
    oidc_client_t *clt = req->clt;
    OIDC_LOG(DEBUG, "%d %s err[%s]", http_resp->code, http_resp->status, err);
    if (http_resp->code == 200) {
        oidc_client_set_tokens(clt, resp);
        clt->request = NULL;
        free_auth_req(req);
    } else {
        // log before failing the request: failed_auth_req may arm a retry that
        // re-enters the auth flow and retargets clt->http
        handle_unexpected_resp(clt, http_resp, resp);
        http_resp->req->data = NULL;
        if (oidc_retry_without_csr(req, http_resp, resp)) {
            return;
        }
        failed_auth_req(req, http_resp, resp, http_resp->status);
    }
}

static void request_token(auth_req *req, const char *auth_code) {
    oidc_client_t *clt = req->clt;
    json_object *token_ep = json_object_object_get(clt->config, TOKEN_EP);
    const char *token_url = json_object_get_string(token_ep);
    OIDC_LOG(INFO, "requesting token path[%s] auth[%s]", token_url, auth_code);
    tlsuv_http_set_url(&clt->http, token_url);
    tlsuv_http_req_t *token_req = ziti_json_request(&clt->http, "POST", NULL, token_cb, req);
    if (token_req == NULL) {
        failed_auth_req(req, NULL, NULL, strerror(ECANCELED));
        return;
    }
    tlsuv_http_pair form[] = {
            {"state",         req->state},
            {"code",          auth_code},
            {"grant_type",    "authorization_code"},
            {"code_verifier", req->code_verifier},
            {"client_id",     INTERNAL_CLIENT_ID},
            {"redirect_uri",  default_cb_url},
    };
    tlsuv_http_req_form(token_req, sizeof(form) / sizeof(form[0]), form);
}

static void code_cb(tlsuv_http_resp_t *http_resp, void *ctx) {
    auth_req *req = ctx;
    if (http_resp->code / 100 == 3) {
        const char *redirect = tlsuv_http_resp_header(http_resp, HTTP_LOCATION);
        struct tlsuv_url_s uri;
        if (redirect == NULL || tlsuv_parse_url(&uri, redirect) != 0) { // guard against missing/invalid Location header
            failed_auth_req(req, NULL, NULL, "missing or invalid redirect");
            return;
        }
        char *code = uri.query ? strstr(uri.query, "code=") : NULL; // guard against missing query string
        if (code == NULL) { // guard against missing code= parameter
            failed_auth_req(req, NULL, NULL, "missing auth code in redirect");
            return;
        }
        code += strlen("code=");
        char *end = strchr(code, '&'); // the code ends at the next query param (the redirect carries state after it)
        cstr auth_code = end ? cstr_with_n(code, end - code) : cstr_from(code);

        request_token(req, cstr_str(&auth_code));
        cstr_drop(&auth_code);
    } else {
        // raw resp_cb: no parsed JSON body to classify against
        failed_auth_req(req, http_resp, NULL, http_resp->status);
    }
}

static void login_cb(tlsuv_http_resp_t *http_resp, const char *err, json_object *body, void *ctx) {
    auth_req *req = ctx;
    oidc_client_t *clt = req->clt;

    OIDC_LOG(DEBUG, "%d login[%s] body = %s", http_resp->code, err, json_object_to_json_string(body));
    json_object *auth_queries = json_object_object_get(body, "authQueries");
    model_list queries = {};
    if (auth_queries) {
        ziti_auth_query_mfa_list_from_json(&queries, auth_queries);
    }

    if (model_list_size(&queries) > 0) {
        clt->primary_ok = true;
        ziti_auth_query_mfa *q;
        MODEL_LIST_FOREACH(q, queries) {
            switch (q->type_id) {
                case ziti_auth_query_type_MFA:
                case ziti_auth_query_type_TOTP:
                    req->totp = true;
                    clt->request = req;
                    clt->token_cb(req->clt, OIDC_TOTP_NEEDED, q);
                    break;
                case ziti_auth_query_type_EXT_JWT:
                    clt->request = req;
                    clt->token_cb(req->clt, OIDC_EXT_JWT_NEEDED, q);
                    break;
                default:
                    OIDC_LOG(ERROR, "unknown auth query type[%d]", q->type_id);
            }
        }
        model_list_clear(&queries, (_free_f)free_ziti_auth_query_mfa_ptr);
        return;
    }

    if (http_resp->code / 100 == 2) {
        clt->primary_ok = true;
        const char *totp = tlsuv_http_resp_header(http_resp, "totp-required");
        if (totp && tolower(totp[0]) == 't') {
            req->totp = true;
            req->clt->request = req;
            req->clt->token_cb(req->clt, OIDC_TOTP_NEEDED, NULL);
        }
    } else if (http_resp->code / 100 == 3) {
        clt->primary_ok = true;
        const char *redirect = tlsuv_http_resp_header(http_resp, HTTP_LOCATION);
        struct tlsuv_url_s uri;
        tlsuv_parse_url(&uri, redirect);
        tlsuv_http_set_path_prefix(&req->clt->http, NULL);
        if (tlsuv_http_req(&req->clt->http, "GET", uri.path, code_cb, req) == NULL) {
            failed_auth_req(req, NULL, NULL, strerror(ECANCELED));
        }
    } else {
        failed_auth_req(req, http_resp, body, http_resp->status);
    }
}

static void free_body_cb(tlsuv_http_req_t * UNUSED(req), char *body, ssize_t UNUSED(len)) {
    free(body);
}

// builds the POST to /oidc/login/{cert,ext-jwt}: auth request id in the query
// string, bearer credentials from clt->ext_tokens, and the ziti_auth_req body
// that carries sdkInfo/envInfo to the controller. both legs of the login flow
// (auth_cb, and oidc_auth_ext_jwt for a token that arrives while a request is
// already pending) go through here - the controller only learns the SDK and
// environment info from this body.
static tlsuv_http_req_t *start_login_req(oidc_client_t *clt, auth_req *req, const char *path) {
    tlsuv_http_set_path_prefix(&clt->http, NULL);
    tlsuv_http_req_t *login_req = ziti_json_request(&clt->http, "POST", path, login_cb, req);
    if (login_req == NULL) {
        failed_auth_req(req, NULL, NULL, strerror(ECANCELED));
        return NULL;
    }
    HTTP_REQ_QUERY(login_req, { "id", cstr_str(&req->id) });
    oidc_apply_auth(clt, login_req);
    tlsuv_http_req_header(login_req, HTTP_CONTENT_TYPE, APPLICATION_JSON);

    ziti_auth_req authreq = {
            .sdk_info = {
                    .type = "ziti-sdk-c",
                    .version = ziti_get_build_version(0),
                    .revision = ziti_git_commit(),
                    .branch = ziti_git_branch(),
                    .app_id = APP_ID,
                    .app_version = APP_VERSION,
            },
            .env_info = (ziti_env_info *)get_env_info(),
            .csr_pem = clt->csr_pem,
    };

    size_t body_len;
    char *body = ziti_auth_req_to_json(&authreq, 0, &body_len);
    tlsuv_http_req_data(login_req, body, body_len, free_body_cb);
    return login_req;
}

static void auth_cb(tlsuv_http_resp_t *http_resp, const char *err, json_object *resp, void *ctx) {
    auth_req *req = ctx;
    oidc_client_t *clt = req->clt;
    OIDC_LOG(DEBUG, "%d %s err[%s] body=%s", http_resp->code, http_resp->status, err, json_object_to_json_string(resp));
    if (http_resp->code / 100 == 3) {
        const char *redirect = tlsuv_http_resp_header(http_resp, HTTP_LOCATION);
        struct tlsuv_url_s uri;
        if (redirect == NULL || tlsuv_parse_url(&uri, redirect) != 0) { // guard against missing/invalid Location header
            failed_auth_req(req, NULL, NULL, "missing or invalid redirect");
            return;
        }
        char *p = uri.query ? strstr(uri.query, "authRequestID=") : NULL; // guard against missing query string
        if (p == NULL) { // guard against missing authRequestID parameter
            failed_auth_req(req, NULL, NULL, "missing authRequestID in redirect");
            return;
        }
        p += strlen("authRequestID=");
        char *end = strchr(p, '&'); // stop at next query param to avoid capturing trailing params
        req->id = end ? cstr_with_n(p, end - p) : cstr_from(p);

        const char *path = NULL;
        if (clt->x509 && clt->x509->cert != NULL) {
            clt->tls->set_own_cert(clt->tls, clt->x509->key, clt->x509->cert);
            path = LOGIN_CERT;
            req->cert_login = true;
        } else if (model_map_size(&clt->ext_tokens) > 0) {
            path = LOGIN_JWT;
        } else {
            failed_auth_req(req, NULL, NULL, "no credentials provided");
            return;
        }

        OIDC_LOG(DEBUG, "login with path[%s] ", path);
        start_login_req(clt, req, path);
    } else {
        failed_auth_req(req, http_resp, resp, http_resp->status);
    }
}

int oidc_client_start(oidc_client_t *clt, oidc_token_cb cb) {
    assert(cb != NULL);
    clt->token_cb = cb;
    if (clt->config == NULL) {
        OIDC_LOG(DEBUG, "deferring auth flow until configuration is complete");
        return 0;
    }
    if (clt->request) {
        OIDC_LOG(DEBUG, "auth request in progress");
        return 0;
    }

    OIDC_LOG(DEBUG, "starting auth flow");
    if (!clt->csr_retry_login) {
        // a login of its own asks for a session cert again: the controller may have been fixed. the login that
        // oidc_retry_without_csr() starts keeps the rejection
        clt->csr_rejected = false;
    }
    if (clt->cert_req != NULL) {
        // a token that was waiting for its session cert is abandoned: this login delivers its own
        tlsuv_http_req_cancel(&clt->http, clt->cert_req);
        clt->cert_req = NULL;
    }
    // a new flow has its own credentials to prove: clear here rather than in
    // reset_auth_retry() so every restart is covered, including oidc_refresh_cb's
    // give-up path, which restarts the flow without going through it. placed
    // after the guards above so a flow already past login (TOTP pending) keeps
    // its primary_ok.
    clt->primary_ok = false;

    json_object *cfg = (json_object *) clt->config;
    json_object *auth_ep = json_object_object_get(cfg, AUTH_EP);
    if (auth_ep  == NULL) {
        OIDC_LOG(ERROR, "OIDC configuration is missing `%s'", AUTH_EP);
        return ZITI_INVALID_CONFIG;
    }
    const char *auth_url = json_object_get_string(auth_ep);

    OIDC_LOG(DEBUG, "requesting authentication code from auth_url[%s]", auth_url);
    auth_req *req = new_auth_req(clt);
    clt->request = req;

    // a login presents the identity cert, or none, whatever the last refresh presented. set before the URL: setting
    // the URL makes the client rebuild its TLS engine for the next connection, and the engine is what captures the
    // cert. the session pair we presented is abandoned: it waits in retired_pair, because the receiver of the last
    // callback may still present it until the callback of this login has returned
    oidc_use_login_cert(clt);
    oidc_retire_pair(clt);
    clt->session_cert_rotate_at = 0;
    if (oidc_wants_session_cert(clt) && oidc_prepare_csr(clt, false) != 0) {
        OIDC_LOG(WARN, "logging in without a session certificate");
    }

    int rc = tlsuv_http_set_url(&clt->http, auth_url);
    if (rc == 0) {
        tlsuv_http_req_t *http_req = ziti_json_request(&clt->http, "POST", NULL, auth_cb, req);
        if (http_req == NULL) {
            failed_auth_req(req, NULL, NULL, strerror(ECANCELED));
            return 0;
        }
        rc = HTTP_REQ_QUERY(http_req,
                            {"client_id",             INTERNAL_CLIENT_ID},
                            {"scope",                 INTERNAL_SCOPES},
                            {"response_type",         "code"},
                            {"redirect_uri",          default_cb_url},
                            {"code_challenge",        req->code_challenge},
                            {"code_challenge_method", "S256"},
                            {"state",                 req->state},
                            {"audience",              "openziti"},
        );
    } else if (clt->close_cb) {
        // a closed client takes no URL and starts no request: the flow fails as one whose request the close cancelled
        failed_auth_req(req, NULL, NULL, strerror(ECANCELED));
        return 0;
    } else {
        OIDC_LOG(ERROR, AUTH_EP "[%s] is an invalid URL", auth_url);
    }

    return rc;
}

static void http_close_cb(tlsuv_http_t *h) {
    oidc_client_t *clt = container_of(h, struct oidc_client_s, http);

    oidc_close_cb cb = clt->close_cb;
    json_object_put(clt->config);
    if (cb) {
        cb(clt);
    }
}

static void on_totp(tlsuv_http_resp_t *resp, void *ctx) {
    auth_req *req = ctx;
    oidc_client_t *clt = req->clt;
    OIDC_LOG(VERBOSE, "TOTP result[%d:%s]", resp->code, resp->status);

    int code = resp->code / 100;
    if (code == 3) {
        clt->token_cb(req->clt, OIDC_TOTP_SUCCESS, NULL);
        // a client closed by the callback has failed and freed the request
        if (clt->close_cb) return;
        req->totp = false;
        const char *redirect = tlsuv_http_resp_header(resp, HTTP_LOCATION);
        struct tlsuv_url_s uri;
        tlsuv_parse_url(&uri, redirect);
        if (tlsuv_http_req(&clt->http, "GET", uri.path, code_cb, req) == NULL) {
            failed_auth_req(req, NULL, NULL, strerror(ECANCELED));
        }
    } else if (code == 4) {
        OIDC_LOG(WARN, "totp failed: %s", resp->status);
        clt->token_cb(clt, OIDC_TOTP_FAILED, NULL);
    } else {
        OIDC_LOG(WARN, "totp request failed: %s", resp->status);
        clt->token_cb(clt, OIDC_TOTP_FAILED, NULL);
    }
}

static void oidc_apply_auth(oidc_client_t *clt, tlsuv_http_req_t *req) {
    model_map_iter it = model_map_iterator(&clt->ext_tokens);
    uv_timeval64_t now;
    uv_gettimeofday(&now);
    while (it != NULL) {
        zt_jwt *jwt = model_map_it_value(it);
        if (jwt->expiration < now.tv_sec) {
            OIDC_LOG(WARN, "dropping expired token iss[%s]", cstr_str(&jwt->issuer));
            it = model_map_it_remove(it);
            zt_jwt_free(jwt);
            continue;
        }

        cstr auth = cstr_from_fmt("Bearer %s", cstr_str(&jwt->encoded));
        tlsuv_http_req_header(req, HTTP_AUTHORIZATION, cstr_str(&auth));
        cstr_drop(&auth);
        it = model_map_it_next(it);
    }
}

static int oidc_auth_ext_jwt(ziti_auth_method_t *self, const char *token) {
    oidc_client_t *clt = OIDC_AUTH_FROM_API(self);

    NEWP(jwt, zt_jwt);
    if (jwt == NULL) return ZITI_ALLOC_FAILED;
    if (zt_jwt_parse(token, jwt) != ZITI_OK) {
        zt_jwt_free(jwt);
        return ZITI_JWT_INVALID;
    }

    OIDC_LOG(DEBUG, "adding token iss[%s]", cstr_str(&jwt->issuer));

    zt_jwt *prev = model_map_set(&clt->ext_tokens, cstr_str(&jwt->issuer), jwt);
    zt_jwt_drop(prev);
    free(prev);

    if (clt->request) {
        const char *path = LOGIN_JWT;
        if (clt->x509 && clt->x509->cert) {
            path = LOGIN_CERT;
        }
        start_login_req(clt, clt->request, path);
    }
    return 0;
}

int oidc_client_mfa(oidc_client_t *clt, const char *code) {
    struct auth_req *req = clt->request;
    if (req == NULL || !req->totp) {
        OIDC_LOG(ERROR, "TOTP is not required or completed");
        return -1;
    }

    tlsuv_http_set_path_prefix(&clt->http, NULL);
    tlsuv_http_req_t *r = tlsuv_http_req(&clt->http, "POST", LOGIN_TOTP, on_totp, req);
    if (r == NULL) {
        OIDC_LOG(ERROR, "client is closed");
        return UV_ECANCELED;
    }
    tlsuv_http_req_form(r, 2, (tlsuv_http_pair[]){
            {"id", cstr_str(&req->id)},
            {"code", code},
    });
    return 0;
}

int oidc_client_refresh(oidc_client_t *clt) {
    if (clt->close_cb) {
        OIDC_LOG(ERROR, "already closed");
        return UV_EINVAL;
    }

    if (clt->token_cb == NULL) {
        OIDC_LOG(ERROR, "token callback is not set");
        return UV_EINVAL;
    }

    if (clt->timer == NULL || uv_is_closing((const uv_handle_t *) clt->timer)) {
        OIDC_LOG(ERROR, "invalid state: refresh timer is %s", clt->timer ? "closing" : "null");
        return UV_EINVAL;
    }

    if (clt->refresh_req) {
        // a forced refresh means the caller suspects the client is wedged
        // (e.g. connectivity just came back after an outage) - a refresh_req
        // that is still outstanding at this point may belong to a connection
        // that died silently (no FIN/RST) and will never call back on its
        // own, which would otherwise leave every future refresh attempt
        // (including this one) permanently no-op'ing on this same check.
        // Cancel it so the fresh attempt below is guaranteed to start.
        OIDC_LOG(WARN, "canceling stale in-flight token refresh to force a new attempt");
        tlsuv_http_req_cancel(&clt->http, clt->refresh_req);
        clt->refresh_req = NULL;
    }

    if (clt->cert_req) {
        // the same goes for the request for a session cert, which makes the refresh timer wait for its answer: it is
        // not left to time out. the token that waits for it is abandoned, the refresh below delivers its own
        OIDC_LOG(WARN, "canceling stale in-flight session certificate request to force a new attempt");
        tlsuv_http_req_cancel(&clt->http, clt->cert_req);
        clt->cert_req = NULL;
    }

    if (clt->configuring) {
        OIDC_LOG(DEBUG, "configuration is in progress, deferring refresh");
        clt->need_refresh = true;
        return 0;
    }

    uv_ref((uv_handle_t *) clt->timer);
    return uv_timer_start(clt->timer, refresh_time_cb, 0, 0);
}

int oidc_client_close(oidc_client_t *clt, oidc_close_cb cb) {
    if (clt->close_cb) {
        return UV_EALREADY;
    }

    OIDC_LOG(DEBUG, "closing");
    clt->token_cb = NULL;
    clt->close_cb = cb;
    if (clt->cert_req != NULL) {
        tlsuv_http_req_cancel(&clt->http, clt->cert_req);
        clt->cert_req = NULL;
    }
    tlsuv_http_close(&clt->http, http_close_cb);
    uv_close((uv_handle_t *) clt->timer, (uv_close_cb) free);
    clt->timer = NULL;
    cstr_drop(&clt->provider_url);
    failover_forget(clt);
    cstr_drop(&clt->failover_url);
    FREE(clt->csr_pem);
    if (clt->pending_key) {
        clt->pending_key->free(clt->pending_key);
        clt->pending_key = NULL;
    }
    // the pairs go with the client, which owns them: its TLS context only borrows the one it presents, so it lets go
    // of it before the pair is freed. whoever got the pairs in a callback has reset its contexts before closing us.
    // nothing of the identity cert is read: it was lent for the logins, and the lender may have let it go already
    if (clt->tls && (clt->session_pair.cert != NULL || clt->retired_pair.cert != NULL)) {
        clt->tls->set_own_cert(clt->tls, NULL, NULL);
    }
    zt_x509_drop(&clt->session_pair);
    zt_x509_drop(&clt->retired_pair);
    model_map_clear(&clt->ext_tokens, (_free_f)zt_jwt_free);
    zt_jwt_drop(&clt->current);
    zt_jwt_drop(&clt->refresh_token);

    if (clt->request) {
        failed_auth_req(clt->request, NULL, NULL, strerror(ECANCELED));
    }

    return 0;
}

int oidc_client_set_csr(oidc_client_t *clt, const char *csr_pem, bool rotate) {
    free(clt->csr_pem);
    clt->csr_pem = csr_pem ? strdup(csr_pem) : NULL;
    clt->csr_rotate = clt->csr_pem != NULL && rotate;
    return 0;
}

// the login legs, and a refresh while no session cert is active, present the identity cert (a cert login
// authenticates with it), or no cert
static void oidc_use_login_cert(oidc_client_t *clt) {
    if (clt->x509 && clt->x509->cert != NULL) {
        clt->tls->set_own_cert(clt->tls, clt->x509->key, clt->x509->cert);
    } else {
        clt->tls->set_own_cert(clt->tls, NULL, NULL);
    }
}

// the cert this client presents outside of a login: the session pair it holds, else the identity cert
static void oidc_use_current_cert(oidc_client_t *clt) {
    if (clt->session_pair.cert != NULL) {
        clt->tls->set_own_cert(clt->tls, clt->session_pair.key, clt->session_pair.cert);
    } else {
        oidc_use_login_cert(clt);
    }
}

// the pair in use is replaced or abandoned. the receiver of an earlier callback may still present it, so it is not
// freed here: it waits in retired_pair until the next callback has returned (or until the client is closed). at most
// one pair waits: a pair is only held after a delivery, and a delivery frees what waited
static void oidc_retire_pair(oidc_client_t *clt) {
    if (clt->session_pair.cert == NULL && clt->session_pair.key == NULL) {
        return;
    }
    zt_x509_drop(&clt->retired_pair);
    clt->retired_pair = clt->session_pair;
    memset(&clt->session_pair, 0, sizeof(clt->session_pair));
    clt->session_pair_src = OIDC_PAIR_NONE;
}

// the client wants a session cert when it was asked to, and when it has no cert of its own to present. not while the
// controller refuses the CSRs of its logins, see oidc_retry_without_csr()
static bool oidc_wants_session_cert(const oidc_client_t *clt) {
    return !clt->csr_rejected && (clt->session_cert_enabled || clt->x509 == NULL || clt->x509->cert == NULL);
}

// reports a failed login or refresh. the receiver resets its contexts to the identity cert in this callback, so what
// the client had retired is presented by nobody once it has returned
static void oidc_report_failed(oidc_client_t *clt, const void *reason) {
    clt->token_cb(clt, OIDC_TOKEN_FAILED, reason);
    zt_x509_drop(&clt->retired_pair);
}

// a CSR for *key, which is generated first when it is NULL: CN ziti-sdk-<seconds>. the caller frees the CSR
static int oidc_csr_for(oidc_client_t *clt, tlsuv_private_key_t *key, char **csr) {
    uv_timeval64_t now;
    uv_gettimeofday(&now);
    char common_name[65]; // X509.CN has a limit of 64 chars
    snprintf(common_name, sizeof(common_name), "ziti-sdk-%" PRId64, (int64_t) now.tv_sec);

    OIDC_LOG(DEBUG, "creating session CSR with CN=%s", common_name);
    if (zt_session_cert_csr(clt->tls, key, common_name, csr) != 0) {
        OIDC_LOG(ERROR, "failed to generate the key or the CSR for the session certificate");
        return -1;
    }
    return 0;
}

// the CSR that the next login (or, with rotate, the next refresh) submits. the key is generated here and kept until
// the cert issued for it arrives; a key and CSR that are still waiting are reused
static int oidc_prepare_csr(oidc_client_t *clt, bool rotate) {
    if (clt->close_cb != NULL) {
        // the close freed the key and the CSR, and a closed client starts no request that would carry a new pair:
        // nothing would ever free it
        return -1;
    }

    if (clt->pending_key == NULL) {
        oidc_client_set_csr(clt, NULL, false); // a CSR is only good for the key it was made for
    }

    if (clt->csr_pem != NULL) {
        clt->csr_rotate = rotate;
        return 0;
    }

    char *csr = NULL;
    if (oidc_csr_for(clt, &clt->pending_key, &csr) != 0) {
        return -1;
    }
    oidc_client_set_csr(clt, csr, rotate);
    free(csr);
    return 0;
}

// a refresh that starts when a session cert that came with a login is due carries a CSR for a new key. a cert the
// client asked for itself is renewed by asking again, see oidc_needs_cert_request()
static void oidc_prepare_rotation(oidc_client_t *clt) {
    if (clt->session_pair_src != OIDC_PAIR_LOGIN || clt->session_cert_rotate_at == 0) {
        return;
    }
    uv_timeval64_t now;
    uv_gettimeofday(&now);
    if (now.tv_sec < clt->session_cert_rotate_at) {
        return;
    }
    OIDC_LOG(DEBUG, "rotating the session certificate");
    if (oidc_prepare_csr(clt, true) != 0) {
        OIDC_LOG(WARN, "cannot build a CSR, the session certificate is not rotated");
    }
}

// the controller issued `cert` for the CSR we submitted: pair it with the key the CSR was made for and present the
// pair on this client's TLS context, which is what the next refresh uses. the pair is the client's from here on; the
// one it replaces waits in retired_pair until the callback that delivers this one has returned. `cert` is taken: it
// is freed here when it cannot be paired
static bool oidc_pair_cert(oidc_client_t *clt, tlsuv_certificate_t cert, enum oidc_pair_src src) {
    // the key of the CSR: the one that waited for its first cert, or, when a cert that was asked for over HTTP is
    // renewed, the key that cert already has
    const bool renewal = clt->pending_key == NULL && src == OIDC_PAIR_HTTP &&
                         clt->session_pair_src == OIDC_PAIR_HTTP && clt->session_pair.key != NULL;
    tlsuv_private_key_t key = renewal ? clt->session_pair.key : clt->pending_key;
    if (key == NULL) {
        OIDC_LOG(WARN, "the controller returned a session certificate, but this client holds no key for it: ignoring it");
        cert->free(cert);
        return false;
    }

    if (clt->tls->set_own_cert(clt->tls, key, cert) != 0) {
        OIDC_LOG(ERROR, "the session certificate returned by the controller does not match the key of the CSR");
        cert->free(cert);
        oidc_use_current_cert(clt); // the failed attempt may have left the context without a cert
        return false;
    }

    // for the expiration only: a borrowed credential owns nothing
    ziti_credential_t view;
    zt_credential_from_x509(key, cert, &view);

    if (renewal) {
        // the key stays, and the cert it replaces is the only thing that is retired
        zt_x509_drop(&clt->retired_pair);
        clt->retired_pair = (zt_x509){.cert = clt->session_pair.cert};
        clt->session_pair.cert = cert;
    } else {
        oidc_retire_pair(clt);
        clt->session_pair = (zt_x509){.key = key, .cert = cert};
        clt->pending_key = NULL;
    }
    clt->session_pair_src = src;
    FREE(clt->csr_pem); // a CSR is only good for its key
    clt->csr_rotate = false;
    clt->session_cert_rotate_at = zt_session_cert_due_at(view.expiration);
    if (clt->session_cert_rotate_at == 0) {
        OIDC_LOG(WARN, "cannot tell when the session certificate expires: it will not be rotated");
    }
    return true;
}

// hands the receiver what this response authenticated us with, in one chain of credentials: the token and the cert to
// present with it, the session pair the token is bound to or else the identity cert. delivered together, so the
// receiver has the cert before it puts the token to use. all of it is borrowed for the duration of the call: the
// token credential shares the client's token, the cert credential the key and cert of the pair (the client's) or of
// the identity (the lender's), and none of it is dropped. then it schedules the next refresh
static void oidc_deliver(oidc_client_t *clt) {
    uv_timeval64_t now;
    uv_gettimeofday(&now);

    ziti_credential_t token_cred;
    memset(&token_cred, 0, sizeof(token_cred));
    token_cred.type = ZITI_CRED_TYPE_JWT;
    token_cred.expiration = clt->current.expiration;
    token_cred.jwt = clt->current; // shallow copy, never dropped: the client keeps owning the token

    ziti_credential_t cert_cred;
    if (clt->session_pair.cert != NULL) {
        zt_credential_from_x509(clt->session_pair.key, clt->session_pair.cert, &cert_cred);
        token_cred.next = &cert_cred;
    } else if (clt->x509 && clt->x509->key != NULL && clt->x509->cert != NULL) {
        zt_credential_from_x509(clt->x509->key, clt->x509->cert, &cert_cred);
        token_cred.next = &cert_cred;
    }

    if (clt->token_cb) {
        clt->token_cb(clt, OIDC_TOKEN_OK, &token_cred);
    }
    // the receiver presents what this callback carried now: a pair this one replaced is presented by nobody
    zt_x509_drop(&clt->retired_pair);
    clt->csr_rotate = false; // a successful token response settles a pending rotation

    uint64_t delay = oidc_refresh_delay(clt);
    if (clt->session_cert_rotate_at != 0) {
        // the refresh that rotates the session cert is the token refresh: wake up for whichever comes first. never
        // at once: a cert that is due and was not renewed (its request failed) is tried again later, not in a loop
        int64_t until = clt->session_cert_rotate_at - now.tv_sec;
        uint64_t until_ms = until > 30 ? (uint64_t) until * 1000 : 30 * 1000;
        if (until_ms < delay) delay = until_ms;
    }
    assert(clt->timer && !uv_is_closing((uv_handle_t*)clt->timer));
    OIDC_LOG(DEBUG, "scheduling token refresh in %" PRIu64 ".%03" PRIu64 " s", delay/1000, delay%1000);
    uv_timer_start(clt->timer, refresh_time_cb, delay, 0);
}

// a renewal or a rotation that failed is tried again later, not at once: two thirds of what is left of the cert in use
static void oidc_rotate_later(oidc_client_t *clt) {
    if (clt->session_pair.cert == NULL) {
        return;
    }
    ziti_credential_t view;
    zt_credential_from_x509(clt->session_pair.key, clt->session_pair.cert, &view);
    clt->session_cert_rotate_at = zt_session_cert_due_at(view.expiration);
}

// the answer to the client's own request for a session cert. whatever it is, the token that waited for it is delivered
// now: with the pair when there is one, else with what the client held before (the identity cert, or nothing), and
// the next delivery asks again
static void oidc_cert_cb(tlsuv_http_resp_t *http_resp, const char *err, json_object *resp, void *ctx) {
    oidc_client_t *clt = ctx;
    if (clt->cert_req == http_resp->req) {
        clt->cert_req = NULL;
    }

    if (http_resp->code == UV_ECANCELED) {
        OIDC_LOG(DEBUG, "the request for a session certificate was canceled");
        return;
    }

    bool paired = false;
    tlsuv_certificate_t cert = NULL;
    if (http_resp->code / 100 == 2 && resp != NULL &&
        zt_session_cert_from_response(clt->tls, resp, &cert) == 0) {
        paired = oidc_pair_cert(clt, cert, OIDC_PAIR_HTTP);
    } else {
        OIDC_LOG(WARN, "the request for a session certificate failed: %d %s [%s]",
                 http_resp->code, http_resp->status, err ? err : "");
    }
    if (!paired) {
        OIDC_LOG(WARN, "the token is delivered without a new session certificate, the next delivery asks again");
        oidc_rotate_later(clt);
    }
    oidc_deliver(clt);
}

// scheme://host[:port] of a URL
static cstr oidc_origin(const char *url) {
    struct tlsuv_url_s parsed = {};
    tlsuv_parse_url(&parsed, url);
    cstr origin = cstr_from_fmt("%.*s://%.*s",
                                (int) parsed.scheme_len, parsed.scheme,
                                (int) parsed.hostname_len, parsed.hostname);
    if (parsed.port) {
        cstr_append_fmt(&origin, ":%d", parsed.port);
    }
    return origin;
}

// asks the controller for a session cert: a CSR for the key that waits for its cert (or, for a cert that is renewed,
// for the key the pair has), POSTed with the access token and the ext tokens, which the controller reads from the
// request to tell whether it is fully authenticated. the token that arrived is delivered when the answer has, or when
// the request has timed out. false if the request cannot be made: the token is delivered without waiting
static bool oidc_start_cert_request(oidc_client_t *clt) {
    if (clt->session_pair.cert != NULL) {
        // a renewal keeps the key: a CSR for it, unless one is still waiting from an attempt that failed
        if (clt->csr_pem == NULL) {
            tlsuv_private_key_t key = clt->session_pair.key;
            char *csr = NULL;
            if (oidc_csr_for(clt, &key, &csr) != 0) {
                return false;
            }
            oidc_client_set_csr(clt, csr, false);
            free(csr);
        }
    } else if (oidc_prepare_csr(clt, false) != 0) {
        return false;
    }

    size_t body_len = 0;
    char *body = zt_session_cert_request_body(clt->csr_pem, &body_len);
    if (body == NULL) {
        OIDC_LOG(ERROR, "failed to build the request for a session certificate");
        return false;
    }

    // the controller's API is at the origin of the provider's URL. the cert this client presents is set before the
    // URL: setting the URL makes the client rebuild its TLS engine, and the engine is what captures the cert
    cstr origin = oidc_origin(cstr_str(&clt->provider_url));
    oidc_use_current_cert(clt);
    int rc = tlsuv_http_set_url(&clt->http, cstr_str(&origin));
    cstr_drop(&origin);
    if (rc != 0) {
        OIDC_LOG(ERROR, "cannot build the URL of the request for a session certificate");
        free(body);
        return false;
    }
    tlsuv_http_set_path_prefix(&clt->http, NULL);

    OIDC_LOG(DEBUG, "requesting a session certificate");
    tlsuv_http_req_t *req = ziti_json_request(&clt->http, "POST", SESSION_CERTS_PATH, oidc_cert_cb, clt);
    cstr bearer = cstr_from_fmt("Bearer %s", cstr_str(&clt->current.encoded));
    tlsuv_http_req_header(req, HTTP_AUTHORIZATION, cstr_str(&bearer));
    cstr_drop(&bearer);
    oidc_apply_auth(clt, req);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    tlsuv_http_req_data(req, body, body_len, free_body_cb);
    tlsuv_http_req_timeout(req, clt->cert_request_timeout ? clt->cert_request_timeout : OIDC_CERT_REQUEST_TIMEOUT_MS);
    clt->cert_req = req;
    return true;
}

// whether the token that arrived has to wait for a request for a session cert: the client wants one and has none, or
// has one that it asked for itself and is due for renewal. one that came with a login is rotated by a refresh
static bool oidc_needs_cert_request(const oidc_client_t *clt) {
    if (!oidc_wants_session_cert(clt)) {
        return false;
    }
    if (clt->session_pair.cert == NULL) {
        return true;
    }
    if (clt->session_pair_src != OIDC_PAIR_HTTP || clt->session_cert_rotate_at == 0) {
        return false;
    }
    uv_timeval64_t now;
    uv_gettimeofday(&now);
    return now.tv_sec >= clt->session_cert_rotate_at;
}

static void oidc_client_set_tokens(oidc_client_t *clt, json_object *tok_json) {
    if (clt->close_cb) {
        OIDC_LOG(WARN, "already closed");
        return;
    }
    struct json_object *jt = json_object_object_get(tok_json, INTERNAL_TOKEN_TYPE);
    if (!jt) {
        OIDC_LOG(ERROR, INTERNAL_TOKEN_TYPE " was not provided by Ziti Controller");
        oidc_report_failed(clt, NULL);
        return;
    }

    const char *token_str = json_object_get_string(jt);
    if (zt_jwt_parse(token_str, &clt->current)) {
        OIDC_LOG(ERROR, "failed to parse " INTERNAL_TOKEN_TYPE " as JWT");
        oidc_report_failed(clt, NULL);
        return;
    }
    uv_timeval64_t now;
    uv_gettimeofday(&now);
    OIDC_LOG(DEBUG, "using " INTERNAL_TOKEN_TYPE "=%s", json_object_get_string(clt->current.claims));
    OIDC_LOG(DEBUG, "token expires in %" PRIi64 " seconds", clt->current.expiration - now.tv_sec);

    reset_auth_retry(clt);
    clt->server_error_answers = 0;

    const bool rotation_asked = clt->csr_rotate;
    bool paired = false;
    bool cert_returned = false;
    json_object *session_cert_json = json_object_object_get(tok_json, "session_cert");
    const char *session_cert_pem = session_cert_json ? json_object_get_string(session_cert_json) : NULL;
    if (session_cert_pem != NULL && session_cert_pem[0] != '\0') {
        cert_returned = true;
        tlsuv_certificate_t cert = NULL;
        if (clt->tls->load_cert(&cert, session_cert_pem, strlen(session_cert_pem)) != 0) {
            OIDC_LOG(ERROR, "failed to parse the session_cert returned by the controller");
        } else {
            paired = oidc_pair_cert(clt, cert, OIDC_PAIR_LOGIN);
        }
    }
    if (!paired && rotation_asked) {
        if (cert_returned) {
            // the cert in use stays, and the rotation is tried again later with the same key
            OIDC_LOG(WARN, "the session certificate returned for the rotation cannot be used: it is tried again later");
            oidc_rotate_later(clt);
        } else {
            // the controller ignored the CSR (a session that is not cert-bound): the cert in use stays, and is not rotated
            OIDC_LOG(WARN, "the controller issued no session certificate for the rotation");
            clt->session_cert_rotate_at = 0;
        }
    }

    json_object *refresh_tok = json_object_object_get(tok_json, "refresh_token");
    if (zt_jwt_parse(json_object_get_string(refresh_tok), &clt->refresh_token)) {
        OIDC_LOG(ERROR, "failed to parse refresh_token as JWT");
    } else {
        OIDC_LOG(DEBUG, "refresh token expires in %" PRIi64 " seconds",
                 clt->refresh_token.expiration - now.tv_sec);
    }

    // no cert came with the token, and the client wants one (or one that it asked for is due): ask for it, and
    // deliver when the answer is in
    if (!paired && oidc_needs_cert_request(clt) && oidc_start_cert_request(clt)) {
        OIDC_LOG(DEBUG, "the token is delivered when the session certificate request is done");
        return;
    }
    oidc_deliver(clt);
}

static void oidc_refresh_cb(tlsuv_http_resp_t *http_resp, const char *err, json_object *resp, void *ctx) {
    oidc_client_t *clt = ctx;
    assert(clt->refresh_req == http_resp->req);
    clt->refresh_req = NULL;

    if (http_resp->code == 200 && json_object_is_type(resp, json_type_object)) {
        OIDC_LOG(DEBUG,  "token refresh success");
        clt->refresh_failures = 0;
        oidc_client_set_tokens(clt, resp);
        return;
    }

    if (http_resp->code == UV_ECANCELED) {
        OIDC_LOG(DEBUG, "OIDC token refresh was canceled");
        return;
    }

    // the controller cannot be reached: another one may be, and takes the same refresh token
    if (http_resp->code < 0 && oidc_failover(clt)) {
        return;
    }

    // a controller that keeps answering with a server error is not serving: another one may
    if (server_error_failover(clt, http_resp)) {
        return;
    }

    clt->refresh_failures++;
    uint64_t delay = oidc_refresh_delay(clt);
    // a success status without tokens to read (the body is not a JSON object) is no rejection of the refresh token
    const bool no_tokens = http_resp->code / 100 == 2;
    if ((no_tokens || ziti_http_error_is_temporary(http_resp, resp)) && delay > 0) {
        OIDC_LOG(WARN, "OIDC token refresh failed (%d/%s), attempt %d",
                 http_resp->code, err, clt->refresh_failures);

        OIDC_LOG(DEBUG, "scheduling token refresh retry in %" PRIu64 ".%03" PRIu64 " s", delay/1000, delay%1000);
        uv_timer_start(clt->timer, refresh_time_cb, delay, 0);
        return;
    }

    // token expired, or was rejected
    // restart full auth
    OIDC_LOG(WARN, "OIDC token refresh failed: %d %s [%s] %s",
             http_resp->code, http_resp->status, err, json_object_get_string(resp));
    clt->refresh_failures = 0;
    zt_jwt_drop(&clt->current);
    zt_jwt_drop(&clt->refresh_token);

    oidc_client_start(clt, clt->token_cb);
}

static const char* get_basic_auth_header(const char *client_id) {
    static char header[256];
    char auth[128];
    char auth64[sodium_base64_ENCODED_LEN(sizeof(auth), sodium_base64_VARIANT_URLSAFE)];
    size_t auth_len = snprintf(auth, sizeof(auth), "%s:", client_id);
    sodium_bin2base64(auth64, sizeof(auth64), (uint8_t*)auth, auth_len, sodium_base64_VARIANT_URLSAFE);
    snprintf(header, sizeof(header), "Basic %s", auth64);
    return header;
}

static void refresh_time_cb(uv_timer_t *t) {
    uv_unref((uv_handle_t *) t);
    oidc_client_t *clt = t->data;
    if (clt->configuring) {
        OIDC_LOG(DEBUG, "configuration is in progress, deferring refresh");
        clt->need_refresh = true;
        return;
    }

    struct json_object *token_ep = json_object_object_get(clt->config, TOKEN_EP);
    const char *token_url = json_object_get_string(token_ep);
    if (token_url == NULL) {
        OIDC_LOG(DEBUG, "must restart authentication flow: no configuration or token_endpoint");
        oidc_client_start(clt, clt->token_cb);
        return;
    }

    if (clt->refresh_req) {
        OIDC_LOG(DEBUG, "refresh is already in progress");
        return;
    }

    if (clt->cert_req) {
        // the token of the last response is waiting for its session cert, and delivering it schedules the next refresh
        OIDC_LOG(DEBUG, "waiting for the session certificate request, deferring refresh");
        return;
    }

    if (cstr_is_empty(&clt->refresh_token.encoded)) {
        OIDC_LOG(DEBUG, "refresh token is missing");
        oidc_client_start(clt, clt->token_cb);
        return;
    }

    // a refresh presents what the TLS context holds: the session pair, applied when it was issued and kept there until
    // a new login abandons it, otherwise the identity cert, set again here because it can be replaced in the meantime
    if (clt->session_pair.cert != NULL) {
        OIDC_LOG(DEBUG, "refresh presents the session certificate");
    } else {
        oidc_use_login_cert(clt);
    }
    // a session cert that is due is rotated with this refresh
    oidc_prepare_rotation(clt);

    OIDC_LOG(DEBUG, "refreshing OIDC token using refresh_token[%s]",
             json_object_get_string(clt->refresh_token.claims));
    tlsuv_http_set_url(&clt->http, token_url);
    tlsuv_http_req_t *req = ziti_json_request(&clt->http, "POST", NULL, oidc_refresh_cb, clt);
    if (req == NULL) {
        OIDC_LOG(DEBUG, "OIDC token refresh was canceled: the client is closed");
        clt->refresh_req = NULL;
        return;
    }
    tlsuv_http_req_header(req, HTTP_AUTHORIZATION, get_basic_auth_header(INTERNAL_CLIENT_ID));
    tlsuv_http_pair form[] = {
        {"client_id",     INTERNAL_CLIENT_ID},
        {"grant_type",    "refresh_token"},
        {"refresh_token", cstr_str(&clt->refresh_token.encoded)},
        {"csr_pem",       clt->csr_pem}, // only counted below when a rotation is flagged
    };
    size_t form_len = 3;
    if (clt->csr_rotate && clt->csr_pem != NULL) {
        form_len++;
    }
    tlsuv_http_req_form(req, form_len, form);

    clt->refresh_req = req;
}

// calculate delay until next token refresh attempt:
// - if token is valid, schedule before expiration
// - if token is expired, schedule with exponential backoff, giving up when refresh token expires
static uint64_t oidc_refresh_delay(oidc_client_t *clt) {
    uv_timeval64_t now;
    uv_gettimeofday(&now);

    // access_token is still valid, schedule refresh before it expires
    if (clt->current.expiration > now.tv_sec + 15) {
        uint64_t delay = (clt->current.expiration - now.tv_sec) * 1000;
        // add some jitter and time buffer
        // renew some time between 1/2 and 5/6 of remaining time
        uint64_t rando = randombytes_random();
        rando = rando % (delay / 3);
        delay = (uint64_t)delay / 2 + rando;

        return delay;
    }

    if (clt->refresh_token.expiration == 0) {
        OIDC_LOG(WARN, "access token is expired and refresh token is missing, restarting auth flow");
        return 0;
    }

    // if we failed to refresh access_token something (this app or controller) may be offline
    // do exponential backoff until refresh_token expires
    int failures = clt->refresh_failures > 10 ? 10 : clt->refresh_failures;
    uint64_t backoff = 1 << failures; // max backoff is 1024 seconds (~17 min)
    if (clt->refresh_token.expiration > now.tv_sec) {
        // if backoff would exceed refresh token expiration, give up and restart auth
        if (now.tv_sec + backoff < clt->refresh_token.expiration) {
            backoff *= 1000; // convert to ms
            uint64_t rando = (uint64_t)randombytes_random();
            backoff = backoff / 2 + rando % (backoff / 2);
            return backoff;
        }
    }
    return 0;
}


ziti_auth_method_t *new_oidc_auth(uv_loop_t *l, const api_path *api, const char *ca, zt_x509 *x509) {
    tls_context *tls = default_tls_context();
    if (tls->set_ca_bundle(tls, ca, strlen(ca)) != 0) {
        // the client would trust the system CA store instead of the identity's CA
        OIDC_LOG(ERROR, "failed to load CA bundle");
        tls->free_ctx(tls);
        return NULL;
    }

    oidc_client_t *clt = calloc(1, sizeof(*clt));

    clt->api = (ziti_auth_method_t){
        .kind = OIDC,
        .start = oidc_auth_start,
        .set_endpoint = oidc_auth_set_endpoint,
        .set_failover = oidc_auth_set_failover,
        .set_ca = oidc_auth_set_ca,
        .stop = oidc_auth_stop,
        .force_refresh = oidc_auth_refresh,
        .expiration = oidc_auth_expiration,
        .submit_mfa = oidc_auth_mfa,
        .free = oidc_auth_free,
        .set_ext_jwt = oidc_auth_ext_jwt,
        .enroll_mfa = oidc_totp_enroll,
        .verify_mfa = oidc_totp_verify,
        .dump = oidc_auth_dump,
    };

    const char *u;
    FOR(u, api->base_urls) {
        model_list_append(&clt->urls, strdup(u));
    }
    clt->cur_url = model_list_iterator(&clt->urls);
    u = model_list_it_element(clt->cur_url);

    clt->loop = l;
    clt->tls = tls;
    clt->x509 = x509;
    if (clt->x509 && clt->x509->cert != NULL) {
        clt->tls->set_own_cert(clt->tls, clt->x509->key, clt->x509->cert);
    }
    cstr oidc_url = ziti_api_url(u, api->path);
    oidc_client_init(l, clt, cstr_str(&oidc_url), clt->tls);
    cstr_drop(&oidc_url);
    // the SDK always asks for a session cert; a client that is used directly asks only if its field is set
    clt->session_cert_enabled = true;
    return &clt->api;
}


static int oidc_auth_set_ca(ziti_auth_method_t *self, const char *ca) {
    oidc_client_t *clt = OIDC_AUTH_FROM_API(self);
    return clt->tls->set_ca_bundle(clt->tls, ca, strlen(ca));
}

static int oidc_auth_set_failover(ziti_auth_method_t *self, auth_next_url_cb cb, void *ctx) {
    oidc_client_t *clt = OIDC_AUTH_FROM_API(self);
    clt->next_url = cb;
    clt->next_url_ctx = ctx;
    return 0;
}

static int oidc_auth_set_endpoint(ziti_auth_method_t *self, const api_path *api) {
    oidc_client_t *clt = OIDC_AUTH_FROM_API(self);
    reset_auth_retry(clt);
    clt->server_error_answers = 0;
    // the context says where the client goes: a move of its own in progress is over
    failover_forget(clt);

    model_list_clear(&clt->urls, free);
    const char *u;
    FOR(u, api->base_urls) {
        model_list_append(&clt->urls, strdup(u));
    }
    clt->cur_url = model_list_iterator(&clt->urls);
    u = model_list_it_element(clt->cur_url);

    cstr oidc_url = ziti_api_url(u, api->path);
    oidc_client_set_cfg(clt, cstr_str(&oidc_url));
    cstr_drop(&oidc_url);

    return oidc_client_configure(clt, oidc_auth_config_cb);
}

static void oidc_auth_close_cb(oidc_client_t *clt) {
    model_list_clear(&clt->urls, free);
    if (clt->tls) {
        clt->tls->free_ctx(clt->tls);
    }
    free(clt);
}

static void oidc_auth_free(ziti_auth_method_t *self) {
    oidc_client_t *clt = OIDC_AUTH_FROM_API(self);
    oidc_client_close(clt, oidc_auth_close_cb);
}

static void oidc_auth_dump(ziti_auth_method_t *self, int (*printer)(void *arg, const char *fmt, ...), void *ctx) {
    oidc_client_t *clt = OIDC_AUTH_FROM_API(self);

    printer(ctx, "\tOIDC provider[%s]\n", cstr_str(&clt->provider_url));
    if (!cstr_is_empty(&clt->current.issuer)) {
        printer(ctx, "\taccess_token: issuer[%s] expiration[%" PRId64 "]\n",
                cstr_str(&clt->current.issuer), clt->current.expiration);
    }
    if (!cstr_is_empty(&clt->refresh_token.issuer)) {
        printer(ctx, "\trefresh_token: issuer[%s] expiration[%" PRId64 "]\n",
                cstr_str(&clt->refresh_token.issuer), clt->refresh_token.expiration);
    }

    printer(ctx, "\tstarted[%s] configuring[%s] need_refresh[%s] refresh_failures[%d]\n",
            clt->started ? "true" : "false",
            clt->configuring ? "true" : "false",
            clt->need_refresh ? "true" : "false",
            clt->refresh_failures);

    printer(ctx, "\tsession cert requested[%s] presented[%s] csr[%s] rotation[%s] source[%s]%s\n",
            oidc_wants_session_cert(clt) ? "true" : "false",
            clt->session_pair.cert != NULL ? "true" : "false",
            clt->csr_pem ? "set" : "none",
            clt->csr_rotate ? "pending" : "none",
            clt->session_pair_src == OIDC_PAIR_LOGIN ? "login" : clt->session_pair_src == OIDC_PAIR_HTTP ? "http" : "none",
            clt->cert_req ? " request[in flight]" : "");

    if (clt->auth_retry_until != 0 && clt->timer) {
        uint64_t now = uv_now(clt->timer->loop);
        printer(ctx, "\tauth_failures[%d] retry window %" PRIi64 "s remaining\n",
                clt->auth_failures,
                now < clt->auth_retry_until ? (int64_t) ((clt->auth_retry_until - now) / 1000) : (int64_t) 0);
    }

    if (clt->timer && uv_is_active((uv_handle_t*)clt->timer)) {
        printer(ctx, "\trefresh in %" PRIi64 "s\n", uv_timer_get_due_in(clt->timer) / 1000);
    }
}

// The access token was parsed into clt->current before it was reported. Its exp is 64 bits wide, a struct timeval
// may not be: where tv_sec is a 32 bit long the best that can be said about a token valid beyond 2038 is LONG_MAX.
static void set_expiration(oidc_client_t *clt) {
    int64_t exp = clt->current.expiration;
    clt->expiration.tv_sec = (long) (exp > LONG_MAX ? LONG_MAX : exp);
    clt->expiration.tv_usec = 0;
}

struct totp_ctx_s {
    oidc_client_t *clt;
    void (*cb)(ziti_mfa_enrollment *mfa_enrollment, const ziti_error *err, void *ctx);
    void *ctx;
};

static void oidc_totp_enroll_cb(tlsuv_http_resp_t *resp, const char *err, json_object *body, void *ctx) {
    struct totp_ctx_s *er = ctx;
    oidc_client_t *clt = er->clt;

    if (err) {
        OIDC_LOG(ERROR, "TOTP enroll request failed: %s", err);
        er->cb(NULL, &(ziti_error){
            .err = ZITI_MFA_NOT_ENROLLED,
            .message = err,
        }, er->ctx);
        free(er);
        return;
    }

    ziti_mfa_enrollment *enrollment = NULL;
    if (ziti_mfa_enrollment_ptr_from_json(&enrollment, body) == ZITI_OK) {
        er->cb(enrollment, NULL, er->ctx);
    } else {
        OIDC_LOG(ERROR, "failed to parse TOTP enroll response: %s", json_object_get_string(body));
        er->cb(NULL, &(ziti_error){
            .err = ZITI_MFA_NOT_ENROLLED,
            .message = "invalid response from server",
        }, er->ctx);
    }
    free(er);
}

static void on_totp_delete(tlsuv_http_resp_t *resp, const char *err, json_object *body, void *ctx) {
    OIDC_LOG(VERBOSE, "TOTP delete response: %d %s err(%s)", resp->code, resp->status, err);
}

static int oidc_totp_enroll(ziti_auth_method_t *self, 
                            void (*cb)(ziti_mfa_enrollment *mfa_enrollment, const ziti_error *err, void *ctx), 
                            void *ctx) {
    oidc_client_t *clt = OIDC_AUTH_FROM_API(self);
    if (clt->request == NULL) {
        OIDC_LOG(DEBUG, "no auth request in progress");
        return ZITI_INVALID_STATE;
    }
    
    tlsuv_http_pair form[] = {
        {"id", cstr_str(&clt->request->id)},
    };

    tlsuv_http_req_t *del = ziti_json_request(&clt->http, "DELETE", LOGIN_TOTP_ENROLL, on_totp_delete, NULL);
    tlsuv_http_req_header(del, HTTP_CONTENT_TYPE, "application/x-www-form-urlencoded");
    tlsuv_http_req_header(del, HTTP_CONTENT_LENGTH, "0");
    tlsuv_http_req_query(del, 1, form);

    NEWP(er, struct totp_ctx_s);
    er->clt = clt;
    er->cb = cb;
    er->ctx = ctx;
    
    tlsuv_http_req_t *totp_enroll_req = ziti_json_request(&clt->http, "POST", LOGIN_TOTP_ENROLL, oidc_totp_enroll_cb, er);
    if (totp_enroll_req == NULL) {
        OIDC_LOG(ERROR, "client is closed");
        free(er);
        return ZITI_DISABLED;
    }
    tlsuv_http_req_form(totp_enroll_req, 1, form);
    return 0;
}

static void oidc_totp_verify_cb(tlsuv_http_resp_t *resp, const char *err, json_object *body, void *ctx) {
    struct totp_ctx_s *vr = ctx;
    oidc_client_t *clt = vr->clt;

    if (resp->code / 100 == 3) {
        OIDC_LOG(DEBUG, "TOTP verify success");
        vr->cb(NULL, NULL, vr->ctx);
    } else {
        OIDC_LOG(WARN, "TOTP verify failed: %d %s [%s] %s",
                 resp->code, resp->status, err, json_object_get_string(body));
        vr->cb(NULL, &(ziti_error){
            .err = ZITI_MFA_INVALID_TOKEN,
            .message = json_object_get_string(body),
        }, vr->ctx);
    }
    free(vr);

    on_totp(resp, clt->request);
}

static int oidc_totp_verify(ziti_auth_method_t *self, const char *code, void (*cb)(void *, const ziti_error *err, void *ctx), void *ctx) {
    oidc_client_t *clt = OIDC_AUTH_FROM_API(self);
    if (clt->request == NULL) {
        OIDC_LOG(WARN, "no auth request in progress");
        return ZITI_INVALID_STATE;
    }

    tlsuv_http_pair form[] = {
        {"id", cstr_str(&clt->request->id)},
        {"code", code},
    };
    NEWP(vr, struct totp_ctx_s);
    vr->clt = clt;
    vr->cb = (void (*)(ziti_mfa_enrollment *, const ziti_error *, void *))cb;
    vr->ctx = ctx;

    tlsuv_http_req_t *req = ziti_json_request(&clt->http, "POST", LOGIN_TOTP_VERIFY, oidc_totp_verify_cb, vr);
    if (req == NULL) {
        OIDC_LOG(ERROR, "client is closed");
        free(vr);
        return ZITI_DISABLED;
    }
    tlsuv_http_req_form(req, 2, form);

    return 0;
}

static void oidc_auth_token_cb(oidc_client_t *clt, enum oidc_status status, const void *data) {
    char err[128];

    clt->expiration = (struct timeval){};
    if (clt->auth_cb) {
        switch (status) {
            case OIDC_TOKEN_OK:
                set_expiration(clt);
                clt->auth_cb(clt->auth_cb_ctx, ZitiAuthStateFullyAuthenticated, data);
                break;
            case OIDC_EXT_JWT_NEEDED:
                clt->auth_cb(clt->auth_cb_ctx, ZitiAuthStatePartiallyAuthenticated, data);
                break;
            case OIDC_TOTP_NEEDED:
                clt->auth_cb(clt->auth_cb_ctx, ZitiAuthStatePartiallyAuthenticated, data ? data : (void *) &ZITI_MFA);
                break;
            case OIDC_TOTP_FAILED:
                if (clt->mfa_cb != NULL) {
                    clt->mfa_cb(clt->auth_cb_ctx, ZITI_MFA_INVALID_TOKEN);
                    clt->mfa_cb = NULL;
                }
                break;
            case OIDC_TOTP_SUCCESS:
                if (clt->mfa_cb != NULL) {
                    clt->mfa_cb(clt->auth_cb_ctx, ZITI_OK);
                    clt->mfa_cb = NULL;
                }
                break;
            case OIDC_TOKEN_FAILED: {
                const char *reason = data ? (const char *) data : "unknown";
                snprintf(err, sizeof(err), "%s", reason);
                clt->auth_cb(clt->auth_cb_ctx, ZitiAuthStateUnauthenticated, &(ziti_error){
                        .err = ZITI_AUTHENTICATION_FAILED,
                        .message = err});
                break;
            }
            case OIDC_RESTART:
                ZITI_LOG(DEBUG, "restarting internal OIDC flow");
                oidc_client_start(clt, oidc_auth_token_cb);
                break;
        }
    }
}

static void oidc_auth_config_cb(oidc_client_t *clt, int status, const char *err) {
    ZITI_LOG(DEBUG, "oidc config callback: %d/%s", status, err);
    if (status == 0) {
        failover_forget(clt);
        if (clt->started) {
            oidc_client_refresh(clt);
        } else {
            clt->started = true;
            oidc_client_start(clt, oidc_auth_token_cb);
        }
        return;
    }

    if (status == UV_ECANCELED) {
        // oidc client was canceled
        OIDC_LOG(DEBUG, "oidc client was canceled");
        return;
    }

    // this controller cannot give its configuration: another one may, before the URLs of the one it advertises
    // are tried, and before the client gives up. A controller that answered with something the client cannot use
    // (UV_EINVAL) is not one that cannot be reached: the selector takes what it is asked about out of the rotation
    // of the REST requests, so it is not asked.
    if (status != UV_EINVAL && oidc_failover(clt)) {
        return;
    }

    // The client moved, and nothing answers. Giving up here would refuse every dial of a context whose access token
    // is still good, where before the move the client just retried: go back to what worked, and retry the way a failed
    // refresh does. (A client that has not had a configuration yet, at startup, gives up as it always did.)
    if (clt->failover_config != NULL) {
        json_object_put((json_object *) clt->config);
        clt->config = clt->failover_config;
        clt->failover_config = NULL;
        oidc_client_set_cfg(clt, cstr_str(&clt->failover_url));
        cstr_clear(&clt->failover_url);
        clt->need_refresh = false;

        clt->refresh_failures++;
        uint64_t delay = oidc_refresh_delay(clt);
        if (delay == 0) {
            // the access token is gone: log in again (or refresh, and be told to) after a short wait
            delay = AUTH_BACKOFF_BASE;
        }
        OIDC_LOG(WARN, "no controller could be reached (%d/%s), retrying provider[%s] in %" PRIu64 ".%03" PRIu64 " s",
                 status, err, cstr_str(&clt->provider_url), delay / 1000, delay % 1000);
        uv_timer_start(clt->timer, refresh_time_cb, delay, 0);
        return;
    }

    const char *prev_url = model_list_it_element(clt->cur_url);
    clt->cur_url = model_list_it_next(clt->cur_url);
    if (clt->cur_url == NULL) {
        ZITI_LOG(ERROR, "failed to configure OIDC[%s] (no more URLs to try): %d/%s",
                 prev_url, status, err);
        if (clt->auth_cb) {
            ziti_error error = {
                .err = status,
                .message = err,
            };
            clt->auth_cb(clt->auth_cb_ctx, ZitiAuthImpossibleToAuthenticate, &error);
        }
        return;
    }

    ZITI_LOG(DEBUG, "failed to configure OIDC[%s] client: %d/%s",
             prev_url, status, err);

    const char *u = model_list_it_element(clt->cur_url);
    cstr oidc_url = ziti_api_url(u, "/oidc");
    ZITI_LOG(DEBUG, "trying next url[%s]", cstr_str(&oidc_url));
    oidc_client_set_cfg(clt, cstr_str(&oidc_url));
    oidc_client_configure(clt, oidc_auth_config_cb);
    cstr_drop(&oidc_url);
}

static int oidc_auth_start(ziti_auth_method_t *self, auth_state_cb cb, void *ctx) {
    oidc_client_t *clt = OIDC_AUTH_FROM_API(self);
    clt->auth_cb = cb;
    clt->auth_cb_ctx = ctx;

    return oidc_client_configure(clt, oidc_auth_config_cb);
}

static int oidc_auth_mfa(ziti_auth_method_t *self, const char *code, auth_mfa_cb cb) {
    oidc_client_t *clt = OIDC_AUTH_FROM_API(self);
    clt->mfa_cb = cb;
    if (oidc_client_mfa(clt, code) != 0) {
        // not a problem of the code or of the enrollment: no login is waiting for one
        ZITI_LOG(WARN, "failed to submit MFA code: no login is waiting for it");
        clt->mfa_cb = NULL;
        return ZITI_INVALID_STATE;
    }
    return ZITI_OK;
}

static int oidc_auth_stop(ziti_auth_method_t *self) {
    oidc_client_t *clt = OIDC_AUTH_FROM_API(self);
    clt->auth_cb = NULL;
    clt->auth_cb_ctx = NULL;

    // don't keep dialing the controller for a method nobody is listening to
    if (clt->timer && !uv_is_closing((const uv_handle_t *) clt->timer)) {
        uv_timer_stop(clt->timer);
    }
    reset_auth_retry(clt);
    return 0;
}

static int oidc_auth_refresh(ziti_auth_method_t *self) {
    oidc_client_t *clt = OIDC_AUTH_FROM_API(self);
    // not started (the identity has no key, and the external login has not come yet): nothing to refresh
    if (clt->auth_cb == NULL) {
        OIDC_LOG(DEBUG, "not started: nothing to refresh");
        return UV_EAGAIN;
    }
    // started, but the first login has not: the configuration of the client (oidc_auth_start, set_endpoint, or the
    // retry of the context) starts it when it completes
    if (!clt->started) {
        OIDC_LOG(DEBUG, "first login not started yet: nothing to refresh");
        return UV_EAGAIN;
    }
    reset_auth_retry(clt);
    if (clt->request) {
        OIDC_LOG(DEBUG, "skipping refresh while auth request is in progress");
        return ZITI_OK;
    }
    return oidc_client_refresh(clt);
}

static const struct timeval *oidc_auth_expiration(ziti_auth_method_t *self) {
    oidc_client_t *clt = OIDC_AUTH_FROM_API(self);
    if (clt->expiration.tv_sec > 0) return &clt->expiration;
    return NULL;
}
