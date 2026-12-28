// Copyright (c) 2022-2026.  NetFoundry Inc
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
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <uv.h>
#include <ext_oidc.h>

#include "deadline.h"
#include "cert_ext_client.h"
#include "oidc.h"
#include "utils.h"
#include "zt_internal.h"
#include "auth_queries.h"
#include "connect.h"
#include "posture.h"


#if _WIN32

#include <windows.h>

#endif

#ifndef MAXPATHLEN
#ifdef _MAX_PATH
#define MAXPATHLEN _MAX_PATH
#elif _WIN32
#define MAXPATHLEN 260
#else
#define MAXPATHLEN 4096
#endif
#endif

#define ONE_DAY (60 * 60 * 24)

// wait between the attempts to authenticate while the controller or its auth provider is not reachable:
// at least the base, at most about 2^max times that
#define AUTH_RETRY_BASE_MS 1000
#define AUTH_RETRY_MAX_BACKOFF 5

// a config may list its controllers without a single URL: ziti_context_init() leaves the list non-empty
#define ztx_controller(ztx) \
(!cstr_is_empty(&(ztx)->ctrl.url) ? cstr_str(&(ztx)->ctrl.url) :          \
 (ztx)->config.controller_url ? (ztx)->config.controller_url :            \
 (const char *) model_list_head(&(ztx)->config.controllers))

int code_to_error(const char *code);

static void version_pre_auth_cb(const ziti_ctrl_version *version, const ziti_error *err, void *ctx);
static void update_ctrl_status(ziti_context ztx, int code, const char *msg);

static void edge_routers_cb(ziti_edge_router_array ers, const ziti_error *err, void *ctx);

static void ziti_init_async(ziti_context ztx, void *data);

static void ziti_re_auth(ziti_context ztx);
static void pre_auth_retry(void *data);
static void ztx_set_auth_failover(ziti_context ztx);

static void ztx_prepare(uv_prepare_t *prep);
static void grim_reaper(ziti_context ztx);

static void ztx_work_async(ziti_context ztx);

static void ztx_process_deadlines(uv_timer_t *t);

static void ziti_stop_internal(ziti_context ztx, void *data);

static void ziti_start_internal(ziti_context ztx, void *init_req);

static void set_service_posture_policy_map(ziti_service *service);

static void shutdown_and_free(ziti_context ztx);

static void ca_bundle_cb(char *pkcs7, const ziti_error *err, void *ctx);

static void update_identity_data(ziti_identity_data *data, const ziti_error *err, void *ctx);

static int ztx_init_controller(ziti_context ztx);

static void api_session_cb(ziti_api_session *, const ziti_error *, void *);

static void ztx_close_cert_ext_client(ziti_context ztx);

static volatile uint32_t ztx_seq;

struct ztx_req_s {
    struct ziti_ctx *ztx;
    void  (*cb)();
    void *cb_ctx;
};

static const char *all_configs[] = { "all", NULL };

static ziti_options default_ziti_options = {
    .disabled = false,
    .config_types = all_configs,
    .e2ee_mode = ziti_crypto_libsodium,
    .refresh_interval = 0,
    .api_page_size = 25,
};

static size_t parse_ref(const char *val, const char **res) {
    size_t len = 0;
    *res = NULL;
    if (val != NULL) {
        if (strncmp("file:", val, 5) == 0) {
            // load file
            struct tlsuv_url_s url;
            tlsuv_parse_url(&url, val);
            *res = url.path;
            len = url.path_len;
        } else if (strncmp("pem:", val, 4) == 0) {
            // load inline PEM
            *res = val + 4;
            len = strlen(val + 4) + 1;
        } else {
            *res = val;
            len = strlen(val) + 1;
        }
    }
    return len;
}

ziti_controller* ztx_get_controller(ziti_context ztx) {
    return &ztx->ctrl;
}

static int init_tls_from_config(tls_context *tls, ziti_config *cfg, struct tls_credentials *creds) {
    PREP(ziti);

    if (cfg->id.key == NULL) {
        return 0;
    }
    tlsuv_private_key_t pk = NULL;
    tlsuv_certificate_t c = NULL;

    TRY(ziti, load_key_internal(tls, &pk, cfg->id.key));

    if (cfg->id.cert) {
        const char *cert;
        size_t cert_len = parse_ref(cfg->id.cert, &cert);
        TRY(ziti, tls->load_cert(&c, cert, cert_len));
    }
    // tlsuv returns -1, which would read as ZITI_CONFIG_NOT_FOUND
    TRY(ziti, tls->set_own_cert(tls, pk, c) == 0 ? ZITI_OK : ZITI_INVALID_CERT_KEY_PAIR);

    CATCH(ziti) {
        if (c) c->free(c);
        if (pk) pk->free(pk);
        return ERR(ziti);
    }
    if (creds) {
        if (creds->key) {
            creds->key->free(creds->key);
        }
        if (creds->cert) {
            creds->cert->free(creds->cert);
        }

        creds->key = pk;
        creds->cert = c;
    }
    return ZITI_OK;
}

int load_tls(ziti_config *cfg, tls_context **ctx, struct tls_credentials *creds) {

    // load ca from ziti config if present
    const char *ca;
    size_t ca_len = parse_ref(cfg->id.ca, &ca);
    tls_context *tls = default_tls_context();
    // an empty CA (ziti_context_init() stores one for a config without a CA) means the system CA store
    if (ca != NULL && *ca != '\0' && tls->set_ca_bundle(tls, ca, ca_len) != 0) {
        // the context would keep trusting the system CA store instead of the identity's CA
        ZITI_LOG(ERROR, "failed to load identity CA bundle");
        tls->free_ctx(tls);
        if (ctx) {
            *ctx = NULL;
        }
        return ZITI_INVALID_CONFIG;
    }
    if (tls->allow_partial_chain) {
        tls->allow_partial_chain(tls, true);
    }

    int rc = ZITI_OK;
    if (creds && cfg->id.key != NULL) {
        rc = init_tls_from_config(tls, cfg, creds);
    }

    if (rc == ZITI_OK) {
        if (ctx != NULL) {
            *ctx = tls;
        } else {
            tls->free_ctx(tls);
        }
    } else {
        tls->free_ctx(tls);
        if (ctx) {
            *ctx = NULL;
        }
    }
    return rc;
}

extern void ziti_set_enroll_key_cb(ziti_context ztx, ziti_enroll_key_cb cb, void *ctx) {
    ztx->enroll_key_cb = cb;
    ztx->enroll_key_ctx = ctx;
}

extern bool ziti_is_enabled(ziti_context ztx) {
    return ztx->enabled;
}

extern void ziti_set_enabled(ziti_context ztx, bool enabled) {
    uv_prepare_start(&ztx->prepper, ztx_prepare);
    if (enabled) {
        ziti_queue_work(ztx, ziti_start_internal, NULL);
    } else {
        ziti_queue_work(ztx, ziti_stop_internal, NULL);
    }
}

static void ztx_set_auth_started(ziti_context ztx) {
    ZTX_LOG(DEBUG, "setting api_session_state[%d] to %d", ztx->auth_state, ZitiAuthStateAuthStarted);
    ztx->auth_state = ZitiAuthStateAuthStarted;
    cstr_clear(&ztx->session_token);
}

static void ztx_set_unauthenticated(ziti_context ztx, const ziti_error *err) {
    if (err) {
        ZTX_LOG(WARN, "auth error: %s", err->message);
    }

    ZTX_LOG(DEBUG, "setting auth_state[%d] to %d", ztx->auth_state, ZitiAuthStateUnauthenticated);
    ztx->auth_state = ZitiAuthStateUnauthenticated;
    ztx->awaiting_secondary = false;
    // a login that ended here has no api session to buy a TOTP token for, and the code it took is no code of the next one
    ztx_mfa_drop_code(ztx);
    ztx_posture_mfa_code_forget(ztx);
    cstr_clear(&ztx->session_token);
    free_ziti_api_session_ptr(ztx->session);
    ztx->session = NULL;

    // a session cert went with the session: the auth method's, and one the context asked for itself
    ztx_clear_creds(ztx);

    model_map_clear(&ztx->sessions, (void (*)(void *)) free_ziti_session_ptr);

    ziti_ctrl_clear_auth(ztx_get_controller(ztx));

    // disconnect all channels since ER may not enforce session expiration
    const char *k;
    ziti_channel_t *ch;
    MODEL_MAP_FOREACH(k, ch, &ztx->channels) {
        ziti_channel_disconnect(ch, ZITI_NOT_AUTHORIZED);
    }

    if (err && !ztx->closing) {
        update_ctrl_status(ztx, (int)err->err, err->message);
    }
}

// Authenticate again after a wait that grows with every failure in a row. The version of the controller is
// cached, so nothing in a failing re-authentication has to wait for the network: without this wait it
// runs as fast as the failures come back, and does not leave room for the recovery.
static void ztx_retry_auth_later(ziti_context ztx) {
    // MAX() evaluates its arguments twice, and every call of next_backoff() is another failure
    uint64_t delay = next_backoff(&ztx->auth_retries, AUTH_RETRY_MAX_BACKOFF, AUTH_RETRY_BASE_MS);
    delay = MAX(delay, AUTH_RETRY_BASE_MS);
    ZTX_LOG(INFO, "authenticating again in %" PRIu64 " ms", delay);
    ztx_set_deadline(ztx, delay, &ztx->refresh_deadline, pre_auth_retry, ztx);
}

// The errors of a transport that has no network to go over, or no provider at the end of it, and the provider that
// answers with an error of its own that is temporary (ZITI_CONTROLLER_UNAVAILABLE, from the fetch of the OIDC
// configuration): waiting mends them. A list, not every error of libuv: the fetch reports UV_EINVAL for an answer
// that is not the configuration and is not temporary either (a wrong URL), and that is reported as a failure to
// authenticate.
static bool auth_provider_is_away(int err) {
    switch (err) {
        case ZITI_CONTROLLER_UNAVAILABLE:
        case UV_ECONNREFUSED:
        case UV_EAI_NONAME:
        case UV_EAI_AGAIN:
        case UV_ETIMEDOUT:
        case UV_ENETUNREACH:
        case UV_ENETDOWN:
        case UV_EHOSTUNREACH:
            return true;
        default:
            return false;
    }
}

static void ztx_set_impossible_to_authenticate(ziti_context ztx, const ziti_error *err) {
    ziti_controller *ctrl = ztx_get_controller(ztx);
    ztx->auth_state = ZitiAuthImpossibleToAuthenticate;
    ztx->awaiting_secondary = false;
    if (auth_provider_is_away(err->err)) {
        // not uv_strerror(): the code may be a ziti one
        ZTX_LOG(ERROR, "auth provider is not available: %s", err->message ? err->message : uv_strerror(err->err));
        // current controller became unavailable
        // re-auth will find another controller if possible
        ztx_retry_auth_later(ztx);
        return;
    }

    ZTX_LOG(DEBUG, "setting api_session_state[%d] to %d", ztx->auth_state, ZitiAuthImpossibleToAuthenticate);
    ztx_mfa_drop_code(ztx);
    ztx_posture_mfa_code_forget(ztx);
    cstr_clear(&ztx->session_token);
    free_ziti_api_session_ptr(ztx->session);
    ztx->session = NULL;

    // the session cert was the auth method's, for the session that is gone: the method frees it once this callback
    // has returned (the legacy method reports a failed login this way)
    ztx_clear_creds(ztx);

    ziti_ctrl_clear_auth(ctrl);
    ziti_send_event(ztx, &(ziti_event_t){
        .type = ZitiContextEvent,
        .ctx = (struct ziti_context_event){
                .ctrl_status = ZITI_AUTHENTICATION_FAILED,
                .err = err->message,
        }
    });
}

static void ztx_set_partially_authenticated(ziti_context ztx, const ziti_auth_query_mfa *mfa_q) {
    ZTX_LOG(DEBUG, "setting api_session_state[%d] to %d", ztx->auth_state, ZitiAuthStatePartiallyAuthenticated);
    ztx->auth_state = ZitiAuthStatePartiallyAuthenticated;
    update_ctrl_status(ztx, ZITI_PARTIALLY_AUTHENTICATED, NULL);

    ziti_event_t ev = {
            .type = ZitiAuthEvent,
            .auth = {
                    .type = ziti_auth_query_types.name(mfa_q->type_id),
            }
    };
    // the event is sent after the switch
    ziti_jwt_signer *providers[2] = {0};
    switch (mfa_q->type_id) {
        case ziti_auth_query_type_MFA:
        case ziti_auth_query_type_TOTP:
            ztx->auth_info.totp_enrolled = mfa_q->enrolled;
            ztx->auth_info.totp_required = true;
            ev.auth.action = mfa_q->enrolled ? ziti_auth_prompt_totp : ziti_auth_enroll_totp;
            ev.auth.detail = mfa_q->provider;
            break;
        case ziti_auth_query_type_EXT_JWT: {
            const char *name;
            ziti_jwt_signer *signer;
            MODEL_MAP_FOREACH(name, signer, &ztx->ext_signers) {
                if (strcmp(mfa_q->id, signer->id) == 0) {
                    break;
                }
            }
            if (signer == NULL) {
                ZTX_LOG(ERROR, "cannot continue auth: signer with id[%s] not found", mfa_q->id);
                ev.auth.action = ziti_auth_cannot_continue;
                ev.auth.detail = "signer not found";
            } else {
                cstr_assign(&ztx->auth_info.secondary_issuer, signer->provider_url);
                ztx_init_external_auth(ztx, signer, true);
                ev.auth.action = ziti_auth_login_external;
                ev.auth.detail = signer->name;
                // apps offer the login by its provider
                providers[0] = signer;
                ev.auth.providers = providers;
            }
            break;
        }
        case ziti_auth_query_type_Unknown:
        default:
            ev.auth.action = ziti_auth_cannot_continue;
            ev.auth.detail = "unsupported secondary auth method";
            break;
    }

    // the app can answer the event that asks for the external login from inside it (ztx_init_external_auth
    // sends it), which completes the authentication: after that it is not asked for a login any more
    if (ztx->auth_state == ZitiAuthStatePartiallyAuthenticated) {
        ziti_send_event(ztx, &ev);
    }
}

static void ctrl_list_cb(ziti_controller_detail_array ctrls, const ziti_error *err, void *ctx) {
    ziti_context ztx = ctx;
    if (err) {
        ZTX_LOG(WARN, "failed to list HA controllers %s/%s", err->code, err->message);
        return;
    }

    if (ctrls == NULL || ctrls[0] == NULL) {
        ZTX_LOG(INFO, "not processing empty controller list");
        free(ctrls);
        return;
    }
    
    const char *url;
    model_map diff = {};
    MODEL_LIST_FOREACH(url, ztx->config.controllers) {
        model_map_set(&diff, url, url);
    }
    model_list_clear(&ztx->config.controllers, NULL);

    model_map old_details = ztx->ctrl_details;
    ztx->ctrl_details = (model_map){};

    bool changed = false;
    for (int i = 0; ctrls[i] != NULL; i++) {
        ziti_controller_detail *detail = ctrls[i];
        const api_address *edge_api = model_list_head(&detail->apis.edge);

        if (edge_api && edge_api->url) {
            ZTX_LOG(INFO, "controller[%s/%s] url[%s]", detail->name, detail->id, edge_api->url);

            model_map_set(&ztx->ctrl_details, detail->id, detail);

            char *old_url = model_map_remove(&diff, edge_api->url);
            if (old_url == NULL) {
                changed = true;
            } else {
                free(old_url);
            }

            model_list_append(&ztx->config.controllers, strdup(edge_api->url));
        } else {
            ZTX_LOG(INFO, "controller[%s/%s]: no Edge API", detail->name, detail->id);
            free_ziti_controller_detail_ptr(detail);
        }
    }
    changed = changed || (model_map_size(&diff) > 0);

    if (changed) {
        ztx_config_update(ztx);
    }

    model_map_clear(&diff, free);
    model_map_clear(&old_details, (void (*)(void *)) free_ziti_controller_detail_ptr);
    free(ctrls);
}

// A secondary external signer was asked for (its auth query set up ext_auth2), and the context has a token of
// it, and that token has expired. The controller checks that token on every request, so it turns all of them down.
//
// This acts only on that evidence. The signer is known to the SDK by where its IdP is, not by the issuer the
// controller has for it, so when no token matches, the context goes on as before.
static bool secondary_token_expired(ziti_context ztx) {
    ext_oidc_client_t *signer = ztx->ext_auth2;
    if (signer == NULL) {
        return false;
    }

    uv_timeval64_t now;
    uv_gettimeofday(&now);
    zt_jwt *jwt = model_map_get(&ztx->ext_jwt_tokens, cstr_str(&signer->issuer));

    return jwt && zt_jwt_expired(jwt, now);
 }

// the secondary external login the controller asks for, if it does
static ziti_auth_query_mfa *ext_jwt_query(ziti_api_session *api_sess) {
    ziti_auth_query_mfa *q;
    MODEL_LIST_FOREACH(q, api_sess->auth_queries) {
        if (q->type_id == ziti_auth_query_type_EXT_JWT) {
            return q;
        }
    }
    return NULL;
}

// The api session is there but the secondary external signer has no token the controller takes: it has expired,
// or the controller turned it down. Declaring success would only have every request turned down, and the
// re-authentications that follow succeed without a new token (the controller does not ask for it on a token
// refresh): a loop that never asks for the login. Ask for it instead, and finish when the token comes
// (ztx_ext_token_received).
static void ztx_wait_for_secondary(ziti_context ztx, const char *session_token, const char *signer_id) {
    ZTX_LOG(WARN, "waiting for the external login of signer[%s]", signer_id);
    if (session_token != cstr_str(&ztx->session_token)) {  // the context may ask again with its own token
        cstr_assign(&ztx->session_token, session_token);
    }
    ztx->awaiting_secondary = true;
    ziti_ctrl_clear_auth(ztx_get_controller(ztx));

    ziti_auth_query_mfa query = {
            .type_id = ziti_auth_query_type_EXT_JWT,
            .id = signer_id,
    };
    ztx_set_partially_authenticated(ztx, &query);
}

// what the controller client sends from now on: the api session token and the tokens of the external signers
static void ztx_set_ctrl_auth(ziti_context ztx, const char *session_token) {
    ziti_controller *ctrl = ztx_get_controller(ztx);
    ziti_ctrl_clear_auth(ctrl);
    const char *iss;
    zt_jwt *jwt;
    uv_timeval64_t now;
    uv_gettimeofday(&now);
    MODEL_MAP_FOREACH(iss, jwt, &ztx->ext_jwt_tokens) {
        if (zt_jwt_expired(jwt, now)) {
            ZTX_LOG(WARN, "external JWT[%s] is expired: skipped", iss);
            continue;
        }
        ziti_ctrl_set_ext_token(ctrl, jwt);
    }
    // last: it can start requests, which need the external tokens
    ziti_ctrl_set_token(ctrl, session_token);
}

static void ztx_set_fully_authenticated(ziti_context ztx, const char *session_token) {
    assert(session_token);
    ztx->awaiting_secondary = false;

    ZTX_LOG(DEBUG, "setting auth_state[%d] to %d", ztx->auth_state, ZitiAuthStateFullyAuthenticated);
    ztx->auth_state = ZitiAuthStateFullyAuthenticated;
    const struct timeval *exp = ztx->auth_method->expiration(ztx->auth_method);
    assert(exp);
    if (ztx->auth_method->kind == OIDC) {
        ZTX_LOG(VERBOSE, "token%s exp[%lu]", jwt_payload(session_token), (unsigned long)exp->tv_sec);
    } else {
        ZTX_LOG(VERBOSE, "legacy token exp[%lu]", (unsigned long)exp->tv_sec);
    }

    cstr_assign(&ztx->session_token, session_token);
    ziti_controller *ctrl = ztx_get_controller(ztx);
    ztx_set_ctrl_auth(ztx, session_token);
    if (ztx->auth_method->kind == OIDC) {
        if (ziti_ctrl_has_capability(&ztx->ctrl, ziti_ctrl_cap_HA_CONTROLLER)) {
            ziti_ctrl_list_controllers(ctrl, ctrl_list_cb, ztx);
        }
        // the controller may have been upgraded to HA since the client was created
        ztx_set_auth_failover(ztx);

        const char* er_name;
        ziti_channel_t *ch;
        MODEL_MAP_FOREACH(er_name, ch, &ztx->channels) {
            ziti_channel_update_token(ch, session_token);
        }
    }
    ziti_ctrl_get_well_known_certs(ctrl, ca_bundle_cb, ztx);
    ziti_ctrl_current_identity(ctrl, update_identity_data, ztx);
    ziti_ctrl_current_api_session(ctrl, api_session_cb, ztx);

    ziti_posture_init(ztx, 20);

    // a login that took a TOTP code has created this api session: the routers need the token of the code for it
    ztx_mfa_token_for_login(ztx);

    ziti_event_t auth_ev = {
        .type = ZitiAuthEvent,
        .auth = {
            .action = ziti_auth_success,
        },
    };
    ziti_send_event(ztx, &auth_ev);
}

static void ztx_secondary_completed(ziti_context ztx) {
    ztx_set_fully_authenticated(ztx, cstr_str(&ztx->session_token));
    ext_oidc_client_finalize(ztx->ext_auth2, true, NULL);
}

// The answer to the question that a token of an issuer not known to be the signer's raised: does the controller,
// with that token on the request, still want the external login?
static void secondary_probe_cb(ziti_api_session *api_sess, const ziti_error *err, void *ctx) {
    ziti_context ztx = ctx;

    // the context is going away, or the wait is over by now: a token that matched, or a login that started over
    if ((err && err->err == ZITI_DISABLED) ||
        !ztx->awaiting_secondary || ztx->auth_state != ZitiAuthStatePartiallyAuthenticated) {
        goto done;
    }

    if (api_sess && ext_jwt_query(api_sess) == NULL) {
        ZTX_LOG(DEBUG, "the controller takes the token: completing the authentication");
        ztx_secondary_completed(ztx);
    } else {
        // it is not the token that is waited for, or the controller could not say: the wait goes on
        ZTX_LOG(DEBUG, "the controller still wants the external login%s", err ? " (or could not say)" : "");
        ziti_ctrl_clear_auth(ztx_get_controller(ztx));
        if (api_sess) {
            // the controller said so: nothing else tells the browser that waits for the verdict on the token
            ext_oidc_client_finalize(ztx->ext_auth2, false, "the controller does not accept the token");
        }
    }

done:
    free_ziti_api_session_ptr(api_sess);
}

void ztx_ext_token_received(ziti_context ztx, const zt_jwt *jwt) {
    if (!ztx->awaiting_secondary || ztx->auth_state != ZitiAuthStatePartiallyAuthenticated) {
        return;
    }

    if (ztx->ext_auth2 && strcmp(cstr_str(&jwt->issuer), cstr_str(&ztx->ext_auth2->issuer)) == 0) {
        // an expired token never gets here (ziti_ext_auth_token turns it down)
        ZTX_LOG(DEBUG, "received the secondary external token: completing the authentication");
        ztx_secondary_completed(ztx);
        return;
    }

    // Whose token this is cannot be told here: the SDK knows the signer by where its IdP is and the controller by the
    // issuer of its tokens, and the two can differ. The primary signer's refreshed token comes through here as well.
    // The controller can tell, with the token on a request: it still asks for the login or it does not.
    ZTX_LOG(DEBUG, "received a token of iss[%s] while waiting for the secondary external login: asking the controller",
            cstr_str(&jwt->issuer));
    ztx_set_ctrl_auth(ztx, cstr_str(&ztx->session_token));
    ziti_ctrl_current_api_session(ztx_get_controller(ztx), secondary_probe_cb, ztx);
}

void ziti_force_api_session_refresh(ziti_context ztx) {
    if (ztx->auth_method) {
        ZTX_LOG(DEBUG, "forcing session refresh");
        int rc = ztx->auth_method->force_refresh(ztx->auth_method);
        if (rc != 0) {
            ZTX_LOG(WARN, "forced session refresh did not start: %d/%s", rc, uv_strerror(rc));
        }
    } else {
        ZTX_LOG(WARN, "cannot refresh: auth_method was never set up");
    }
}

// Public API (context.h); also called by ziti_endpoint_state_change() on wake or unlock. A context that is not
// authenticated may be waiting out the backoff between authentication attempts. The backoff paces retries of failures
// that clear on their own; a caller with reason to think the cause has cleared does not wait for it.
void ziti_authenticate_now(ziti_context ztx) {
    if (ztx == NULL || !ztx->enabled) return;

    switch (ztx->auth_state) {
        case ZitiAuthStateUnauthenticated:
        case ZitiAuthImpossibleToAuthenticate:
            break;
        case ZitiAuthStatePartiallyAuthenticated:
            // Waiting for the secondary external login: the api session the wait ends with is kept alive by the refresh
            // timer of the auth method, which can fire late after the device slept (the loop clock does not count the
            // sleep). Refresh it now, so a login finished after the wake completes with a live session. The refresh
            // does not end the wait (ztx_auth_state_cb keeps it on a refreshed session).
            if (ztx->awaiting_secondary && ztx->auth_method) {
                int rc = ztx->auth_method->force_refresh(ztx->auth_method);
                if (rc == 0) {
                    ZTX_LOG(INFO, "waiting for the secondary external login: refreshing the api session");
                } else if (rc != UV_EAGAIN) {
                    ZTX_LOG(WARN, "waiting for the secondary external login: refresh did not start: %d/%s",
                            rc, uv_strerror(rc));
                }
            }
            return;
        default:
            // authenticated, or waiting for the login of the user (MFA code)
            return;
    }

    // The version of the controller was asked for (an earlier call, or a retry that fired): its callback sets up the
    // auth method and starts the login, or refreshes it. A forced refresh now would be a second login.
    if (ztx->pre_auth_pending) {
        ZTX_LOG(DEBUG, "the authentication is starting already");
        return;
    }

    // A retry of the SDK is waiting: the controller could not be reached (its version is not known yet, and there may
    // be no auth method), or the auth provider was not available. What the retry does is done now, and only once: a
    // forced refresh next to it would have it start a second login when it fires.
    if (ztx->refresh_deadline.expire_cb == pre_auth_retry) {
        ZTX_LOG(INFO, "waiting to retry the authentication: authenticating now");
        clear_deadline(&ztx->refresh_deadline);
        ziti_re_auth(ztx);
        return;
    }

    // No auth method: the checks above should cover this (the version of the controller is being asked for, or its
    // retry is waiting), but the pre-auth is what sets one up, so do it rather than nothing
    if (ztx->auth_method == NULL) {
        ZTX_LOG(INFO, "no auth method: authenticating now");
        ziti_re_auth(ztx);
        return;
    }

    if (ztx->auth_state != ZitiAuthStateUnauthenticated) {
        return;
    }

    // UV_EAGAIN: the auth method has nothing to refresh yet. The auth method of an identity without a key is started by
    // the external login; an OIDC auth method that is still being configured starts its first login when that is done.
    int rc = ztx->auth_method->force_refresh(ztx->auth_method);
    if (rc == UV_EAGAIN) {
        ZTX_LOG(DEBUG, "the auth method is not ready: nothing to refresh yet");
    } else if (rc != 0) {
        ZTX_LOG(WARN, "not authenticated: forced session refresh did not start: %d/%s", rc, uv_strerror(rc));
    } else {
        ZTX_LOG(INFO, "not authenticated: authenticating now");
    }
}

const char* ziti_get_api_session_token(ziti_context ztx) {
    if (ztx->auth_state == ZitiAuthStateFullyAuthenticated) {
        return cstr_str(&ztx->session_token);
    }
    return NULL;
}

static void free_tls(tls_context **tls) {
    if (*tls) {
        (*tls)->free_ctx(*tls);
        *tls = NULL;
    }
}

static void free_tls_contexts(ziti_context ztx) {
    free_tls(&ztx->channel_tls);
    free_tls(&ztx->e2ee_host_tls);
    free_tls(&ztx->e2ee_dial_tls);
    free_tls(&ztx->tlsCtx);
}

static void ziti_stop_internal(ziti_context ztx, void *data) {
    if (ztx->enabled) {
        ZTX_LOG(INFO, "disabling Ziti Context");

        metrics_rate_close(&ztx->up_rate);
        metrics_rate_close(&ztx->down_rate);

        if (ztx->auth_method) {
            // the session cert is the auth method's and goes with it: the contexts stop presenting it first
            ztx_clear_creds(ztx);
            ztx->auth_method->stop(ztx->auth_method);
            ztx->auth_method->free(ztx->auth_method);
            ztx->auth_method = NULL;
        }

        // stop updates
        clear_deadline(&ztx->refresh_deadline);
        clear_deadline(&ztx->api_session_deadline);
        clear_deadline(&ztx->ca_bundle_deadline);

        // the failures in a row were of this run: enabling the context starts over
        ztx->auth_retries = 0;
        ztx->pre_auth_pending = false;

        if (ztx->posture_checks) {
            ziti_posture_checks_free(ztx->posture_checks);
            ztx->posture_checks = NULL;
        }

        model_map_clear(&ztx->sessions, (void (*)(void *)) free_ziti_session_ptr);

        // close all channels
        ziti_close_channels(ztx, ZITI_DISABLED);

        FREE(ztx->last_update);
        ziti_event_t ev = {0};
        ev.type = ZitiServiceEvent;
        ev.service.removed = calloc(model_map_size(&ztx->services) + 1, sizeof(ziti_service *));
        int idx = 0;
        model_map_iter it = model_map_iterator(&ztx->services);
        while (it) {
            ev.service.removed[idx++] = model_map_it_value(it);
            it = model_map_it_remove(it);
        }

        if (ztx->auth_method) {
            ztx->auth_method->free(ztx->auth_method);
            ztx->auth_method = NULL;
        }

        if (ztx->ext_auth) {
            ext_oidc_client_close(ztx->ext_auth, (ext_oidc_close_cb) free);
            ztx->ext_auth = NULL;
        }
        if (ztx->ext_auth2) {
            ext_oidc_client_close(ztx->ext_auth2, (ext_oidc_close_cb) free);
            ztx->ext_auth2 = NULL;
        }

        ziti_send_event(ztx, &ev);
        free_ziti_service_array(&ev.service.removed);

        ztx_close_cert_ext_client(ztx);
        ziti_ctrl_cancel(ztx_get_controller(ztx));
        ztx_set_unauthenticated(ztx, NULL);
        update_ctrl_status(ztx, ZITI_DISABLED, ziti_errorstr(ZITI_DISABLED));
        ztx->enabled = false;
        ziti_ctrl_close(ztx_get_controller(ztx));
        free_tls_contexts(ztx);

        if (ztx->closing) {
            shutdown_and_free(ztx);
        }
    } else if (ztx->closing && !uv_is_closing((uv_handle_t *) &ztx->prepper)) {
        // already disabled, for example by a TLS init failure
        shutdown_and_free(ztx);
    }
}

// leaves the context disabled, so a later ziti_set_enabled(ztx, true) retries, and reports rc
static void tls_init_failed(ziti_context ztx, int rc, const char *what) {
    ztx->enabled = false;
    free_tls_contexts(ztx);
    ZTX_LOG(ERROR, "%s: %s", what, ziti_errorstr(rc));
    ziti_event_t ev = {
            .type = ZitiContextEvent,
            .ctx = {
                .ctrl_status = rc,
                .err = ziti_errorstr(rc),
            }
    };
    ziti_send_event(ztx, &ev);
}

static void ziti_start_internal(ziti_context ztx, void *init_req) {
    if (!ztx->enabled) {
        ZTX_LOG(INFO, "enabling Ziti Context");
        ztx->enabled = true;

        int rc = load_tls(&ztx->config, &ztx->tlsCtx, &ztx->id_creds);
        if (rc != 0) {
            tls_init_failed(ztx, rc, "invalid TLS config");
            return;
        }
        rc = load_tls(&ztx->config, &ztx->channel_tls, NULL);
        if (rc != 0) {
            tls_init_failed(ztx, rc, "failed to create channel TLS context");
            return;
        }
        ztx->e2ee_host_tls = default_tls_context();
        e2ee_restrict_tls(ztx->e2ee_host_tls);
        rc = load_tls(&ztx->config, &ztx->e2ee_dial_tls, NULL);
        if (rc != 0) {
            tls_init_failed(ztx, rc, "failed to create e2ee TLS context");
            return;
        }
        e2ee_restrict_tls(ztx->e2ee_dial_tls);
        // on win32crypto this imports the key into CNG again, which can fail
        if (ztx_set_channel_cert(ztx, ztx->id_creds.key, ztx->id_creds.cert) != 0) {
            tls_init_failed(ztx, ZITI_INVALID_CERT_KEY_PAIR, "failed to set channel TLS identity");
            return;
        }

        ZTX_LOG(INFO, "using tlsuv[%s/%s]", tlsuv_version(),
                ztx->tlsCtx->version ? ztx->tlsCtx->version() : "unspecified");

        rc = ztx_init_controller(ztx);
        if (rc != ZITI_OK) {
            ztx->enabled = false;
            ziti_ctrl_close(ztx_get_controller(ztx));
            free_tls_contexts(ztx);
            return;
        }

        ZTX_LOG(DEBUG, "using metrics interval: %d", (int) ztx->opts.metrics_type);
        metrics_rate_init(&ztx->up_rate, ztx->opts.metrics_type);
        metrics_rate_init(&ztx->down_rate, ztx->opts.metrics_type);

        uv_prepare_start(&ztx->prepper, ztx_prepare);
        ztx->start = uv_now(ztx->loop);
        ztx_set_unauthenticated(ztx, NULL);

        ziti_re_auth(ztx);
    }
}

static void on_ctrl_list_change(ziti_context ztx, const model_map *endpoints) {
    if (ztx->opts.event_cb && (ztx->opts.events & ZitiContextEvent)) {
        size_t count = model_map_size(endpoints);
        struct ctrl_detail_s *details = (count > 0) ? calloc(count, sizeof(struct ctrl_detail_s)) : NULL;
        size_t idx = 0;
        const char *url;
        ziti_controller_detail *d;
        MODEL_MAP_FOREACH(url, d, endpoints) {
            details[idx].url = url;
            details[idx].id = d->id;
            details[idx].online = d->is_online;
            idx++;
        }
        ziti_send_event(ztx, &(ziti_event_t){
            .type = ZitiContextEvent,
            .ctx = {
                    .err = NULL,
                    .ctrl_count = count,
                    .ctrl_details = details,
            },
        });

        free(details);
    }
}

static void on_ctrl_redirect(const char *new_addr, void *ctx) {
    ziti_context ztx = ctx;

    model_list_iter it = model_list_iterator(&ztx->config.controllers);
    while(it) {
        char *addr = (char*)model_list_it_element(it);
        if (strcasecmp(addr, ztx->config.controller_url) == 0) {
            it = model_list_it_remove(it);
            free(addr);
        } else {
            it = model_list_it_next(it);
        }
    }
    FREE(ztx->config.controller_url);
    ztx->config.controller_url = strdup(new_addr);
    model_list_append(&ztx->config.controllers, strdup(new_addr));
    
    ztx_config_update(ztx);
}

static int ztx_init_controller(ziti_context ztx) {
    ziti_event_t ev = {
            .type = ZitiContextEvent,
    };

    int rc = ziti_ctrl_init(ztx->loop, &ztx->ctrl, &ztx->config.controllers, ztx->tlsCtx);
    if (rc != 0) {
        ZTX_LOG(ERROR, "no valid controllers found");
        ev.ctx.ctrl_status = rc;
        ziti_send_event(ztx, &ev);
        return ZITI_INVALID_CONFIG;
    }

    ZTX_LOG(INFO, "Loading ziti context with controller[%s]", ztx_controller(ztx));
    ziti_ctrl_set_callbacks(ztx_get_controller(ztx), ztx, on_ctrl_redirect,
                            (ziti_ctrl_change_cb) on_ctrl_list_change);
    if (ztx->opts.api_page_size != 0) {
        ziti_ctrl_set_page_size(ztx_get_controller(ztx), ztx->opts.api_page_size);
    }
    return 0;
}

static void ziti_init_async(ziti_context ztx, void *data) {
    metrics_init(5);

    if (!ztx->opts.disabled) {
        ziti_start_internal(ztx, NULL);
    } else {
        ziti_event_t ev = {
                .type = ZitiContextEvent,
                .ctx = {
                        .ctrl_status = ZITI_DISABLED,
                }
        };
        ziti_send_event(ztx, &ev);
    }
}

static void ext_jwt_singers_cb(ziti_jwt_signer_array signers, const ziti_error *err, void *ctx) {
    struct ztx_req_s *req = ctx;

    struct ziti_ctx *ztx = req->ztx;
    ziti_ext_signers_cb cb = (ziti_ext_signers_cb) req->cb;
    if (err) {
        ZTX_LOG(WARN, "failed to get external auth providers: %s", err->message);
        CALL_CB(cb, ztx, (int)err->err, NULL, req->cb_ctx);
    } else {
        model_map_clear(&ztx->ext_signers, (void (*)(void *)) free_ziti_jwt_signer_ptr);
        ziti_jwt_signer *s;
        FOR(s, signers) {
            if (s->provider_url && s->client_id) {
                model_map_set(&ztx->ext_signers, s->name, s);
            } else {
                ZTX_LOG(INFO, "ext signer[%s] cannot be used: provider_url and client_id are required", s->name);
                free_ziti_jwt_signer_ptr(s);
            }
        }
        int idx = 0;
        const char *n;
        MODEL_MAP_FOREACH(n, s, &ztx->ext_signers) {
            signers[idx++] = s;
        }
        signers[idx] = NULL;

        ZTX_LOG(DEBUG, "%zd external auth providers available", model_map_size(&ztx->ext_signers));
        CALL_CB(cb, ztx, ZITI_OK, signers, req->cb_ctx);
        free(signers);
    }
    free(req);
}

int ziti_get_ext_jwt_signers(ziti_context ztx, ziti_ext_signers_cb cb, void *ctx) {
    NEWP(req, struct ztx_req_s);
    req->ztx = ztx;
    req->cb = (z_typeof(req->cb))cb;
    req->cb_ctx = ctx;

    ziti_ctrl_list_ext_jwt_signers(ztx_get_controller(ztx), ext_jwt_singers_cb, req);
    return ZITI_OK;
}

int ziti_use_ext_jwt_signer(ziti_context ztx, const char *name) {
    if (ztx == NULL || name == NULL) {
        return ZITI_INVALID_STATE;
    }

    const ziti_jwt_signer *signer = model_map_get(&ztx->ext_signers, name);
    if (signer == NULL) {
        return ZITI_NOT_FOUND;
    }

    if (signer->provider_url == NULL) {
        ZTX_LOG(WARN, "OIDC provider[%s] configuration is missing auth URL", name);
        return ZITI_INVALID_CONFIG;
    }

    if (signer->client_id == NULL) {
        ZTX_LOG(WARN, "OIDC provider[%s] configuration is missing client ID", name);
        return ZITI_INVALID_CONFIG;
    }

    // already set up as the secondary signer: leave the primary one alone, and tell the app to log in as usual
    if (ztx->ext_auth2 && strcmp(ztx->ext_auth2->signer_cfg.id, signer->id) == 0) {
        return ztx_init_external_auth(ztx, signer, true);
    }

    if (ztx->ext_auth) {
        ZTX_LOG(INFO, "clearing up previous OIDC provider");
        ext_oidc_client_close(ztx->ext_auth, (ext_oidc_close_cb) free);
        ztx->ext_auth = NULL;
    }

    return ztx_init_external_auth(ztx, signer, false);
}

void *ziti_app_ctx(ziti_context ztx) {
    return ztx->opts.app_ctx;
}

void ziti_set_app_ctx(ziti_context ztx, void *app_ctx) {
    ztx->opts.app_ctx = app_ctx;
}

const char *ziti_get_controller(ziti_context ztx) {
    return cstr_str(&ztx_get_controller(ztx)->url);
}

const ziti_version *ziti_get_controller_version(ziti_context ztx) {
    return (ziti_version*)&ztx_get_controller(ztx)->version;
}

const ziti_identity *ziti_get_identity(ziti_context ztx) {
    if (ztx->identity_data) {
        return (const ziti_identity *) ztx->identity_data;
    }

    return NULL;
}

bool ziti_is_mfa_enrolled(ziti_context ztx) {
    return ztx->identity_data && ztx->identity_data->is_mfa_enabled;
}

int ziti_get_transfer_rates(ziti_context ztx, double *up, double *down) {
    if (!ztx->enabled) return ZITI_DISABLED;

    if (metrics_rate_get(&ztx->up_rate, up) != 0 || metrics_rate_get(&ztx->down_rate, down) != 0) {
        return ZITI_INVALID_STATE;
    }
    return ZITI_OK;
}

static void free_ztx(uv_handle_t *h) {
    ziti_context ztx = h->data;

    sticky_tokens_map_drop(&ztx->sticky_tokens);

    model_map_clear(&ztx->ext_jwt_tokens, (_free_f)zt_jwt_free);
    model_map_clear(&ztx->ext_signers, (_free_f)free_ziti_jwt_signer_ptr);
    model_map_clear(&ztx->ctrl_details, (_free_f) free_ziti_controller_detail_ptr);
    ziti_auth_query_free(ztx->auth_queries);
    ziti_posture_checks_free(ztx->posture_checks);
    model_map_clear(&ztx->services, (_free_f) free_ziti_service_ptr);
    model_map_clear(&ztx->sessions, (_free_f) free_ziti_session_ptr);
    ztx_set_unauthenticated(ztx, NULL);
    FREE(ztx->last_update);
    cstr_drop(&ztx->session_token);
    cstr_drop(&ztx->totp_code);
    cstr_drop(&ztx->mfa_code.session_id);
    free_ziti_api_session_ptr(ztx->session);
    ztx->session = NULL;
    cstr_drop(&ztx->auth_info.secondary_issuer);

    if (ztx->tlsCtx) ztx->tlsCtx->free_ctx(ztx->tlsCtx);
    if (ztx->id_creds.cert) {
        ztx->id_creds.cert->free(ztx->id_creds.cert);
    }
    if (ztx->id_creds.key) {
        ztx->id_creds.key->free(ztx->id_creds.key);
    }

    free_ziti_config(&ztx->config);

    ziti_event_t ev = {0};
    ev.type = ZitiContextEvent;
    ev.ctx.ctrl_status = ZITI_DISABLED;
    ev.ctx.err = ziti_errorstr(ZITI_DISABLED);

    ziti_send_event(ztx, &ev);
    free_ziti_identity_data_ptr(ztx->identity_data);

    ZTX_LOG(INFO, "shutdown is complete\n");
    free(ztx);
}

static void shutdown_and_free(ziti_context ztx) {
    if (model_map_size(&ztx->channels) > 0) {
        ZTX_LOG(INFO, "waiting for %zd channels to disconnect", model_map_size(&ztx->channels));
        return;
    }

    grim_reaper(ztx);

    if (ztx->tlsCtx) {
        ztx->tlsCtx->free_ctx(ztx->tlsCtx);
        ztx->tlsCtx = NULL;
    }

    // N.B.: libuv processes close callbacks in reverse order
    // so we put the free on the first uv_close()
    uv_close((uv_handle_t *) &ztx->prepper, free_ztx);
    uv_close((uv_handle_t *)&ztx->deadline_timer, NULL);
}

int ziti_shutdown(ziti_context ztx) {
    if (ztx == NULL) {
        return ZITI_INVALID_STATE;
    }
    ZTX_LOG(INFO, "Ziti is shutting down");
    ztx->closing = true;

    // a disabled context has stopped the prepper that runs queued work. the 0 timer wakes the loop
    // when nothing else would
    if (ztx->loop && !uv_is_closing((uv_handle_t *) &ztx->prepper)) {
        uv_prepare_start(&ztx->prepper, ztx_prepare);
        uv_timer_start(&ztx->deadline_timer, ztx_process_deadlines, 0, 0);
    }
    ziti_queue_work(ztx, ziti_stop_internal, NULL);

    return ZITI_OK;
}

const char *ziti_get_appdata_raw(ziti_context ztx, const char *key) {
    if (ztx->identity_data == NULL) return NULL;

    return model_map_get(&ztx->identity_data->app_data, key);
}

int ziti_get_appdata(ziti_context ztx, const char *key, void *data,
                     int (*parse_func)(void *, const char *, size_t)) {
    const char *app_data_json = ziti_get_appdata_raw(ztx, key);

    if (app_data_json == NULL) return ZITI_NOT_FOUND;

    if (parse_func(data, app_data_json, strlen(app_data_json)) < 0) {
        return ZITI_INVALID_CONFIG;
    }

    return ZITI_OK;
}


void ziti_dump(ziti_context ztx, int (*printer)(void *arg, const char *fmt, ...), void *ctx) {
    uint64_t now = uv_now(ztx->loop);
    uv_timeval64_t now_ts = {};
    uv_gettimeofday(&now_ts);

    printer(ctx, "\n======= Application Info ==========\n");
    printer(ctx, "Application:\t%s@%s\n", APP_ID ? APP_ID : "<unset>", APP_VERSION ? APP_VERSION : "<unknown>");
    const ziti_version *sdk_ver = ziti_get_version();
    printer(ctx, "ziti-sdk: %s(%s) %s\n", sdk_ver->version, sdk_ver->revision, sdk_ver->build_date);
    printer(ctx, "tlsuv:    %s (%s)\n", tlsuv_version(), ztx->tlsCtx ? ztx->tlsCtx->version() : "<unknown>");
    printer(ctx, "sodium:   %s\n", sodium_version_string());
    printer(ctx, "libuv:    %s\n", uv_version_string());

    printer(ctx, "\n======= Env Info ==========\n");
    const ziti_env_info *info = get_env_info();
    if (info->device_id) {
        printer(ctx, "Device ID: %s\n", info->device_id);
    }
    printer(ctx, "OS/arch:      %s %s (%s/%s)\n", info->os, info->arch, info->os_release, info->os_version);
    printer(ctx, "Hostname:     %s/%s\n", info->hostname, info->domain);
    printer(ctx, "Current time: %s (%" PRIu64 ".%0" PRIu64 ")",
            get_utc_time(), now_ts.tv_sec, now_ts.tv_usec / 1000);

    printer(ctx, "\n=================\nZiti Context:\n");
    printer(ctx, "ID:\t%d\n", ztx->id);
    if (ziti_is_enabled(ztx)) {
        printer(ctx, "enabled[true] uptime[%" PRIu64 "s]\n", (now -  ztx->start)/1000);
    } else {
        printer(ctx, "enabled[false]\n");
    }
    printer(ctx, "Config Source:\t%s\n", ztx->config.cfg_source ? ztx->config.cfg_source : "(none)");
    if (ztx->id_creds.cert) {
        const char *cert_text = ztx->id_creds.cert->get_text(ztx->id_creds.cert);
        printer(ctx, "Identity Cert: ====\n");
        printer(ctx, "%s", cert_text);
        printer(ctx, "====\n");
    }

    bool is_ha = ziti_ctrl_has_capability(&ztx->ctrl, ziti_ctrl_cap_HA_CONTROLLER);
    // a disabled context has no controller version
    printer(ctx, "Controller%s:\t[%s] %s\n", is_ha ? "[HA]" : "",
            ztx->ctrl.version.version ? ztx->ctrl.version.version : "<unknown>", ztx_controller(ztx));
    if (is_ha) {
        const char *url;
        ziti_controller_detail *detail;
        MODEL_MAP_FOREACH(url, detail, &ztx->ctrl.endpoints) {
            printer(ctx, "\t%s: online[%c] %s\n", detail->id, detail->is_online ? 'Y' : 'N', url);
        }
    }
    printer(ctx, "Crypto Method: %s\n", e2ee_method_id(ztx->opts.e2ee_mode));
    printer(ctx, "Config types:\n");
    for (int i = 0; ztx->opts.config_types && ztx->opts.config_types[i]; i++) {
        printer(ctx, "\t%s\n", ztx->opts.config_types[i]);
    }
    printer(ctx, "Identity:\t");
    if (ztx->identity_data) {
        printer(ctx, "%s[%s]\n", ztx->identity_data->name, ztx->identity_data->id);
    } else {
        printer(ctx, "unknown - never logged in\n");
    }
    printer(ctx, "TOTP: enrolled[%c] required[%c]\n",
            ztx->auth_info.totp_enrolled ? 'Y' : 'N',
            ztx->auth_info.totp_required ? 'Y' : 'N');
    printer(ctx, "Secondary JWT: %s\n", cstr_str(&ztx->auth_info.secondary_issuer));

    printer(ctx, "\n=================\nAPI Session:\n");

    if (ztx->auth_method) {
        static const char *auth_state_str[] = {
                "Unauthenticated",
                "AuthStarted",
                "PartiallyAuthenticated",
                "FullyAuthenticated",
                "ImpossibleToAuthenticate",
        };

        printer(ctx, "Session Info:\n");
        printer(ctx, "\tauth_state[%s]\n", auth_state_str[ztx->auth_state]);
        ztx->auth_method->dump(ztx->auth_method, printer, ctx);

        if (ztx->auth_method->kind == OIDC) {
            printer(ctx, "\tSessionToken: %s\n", jwt_payload(cstr_str(&ztx->session_token)));
        }
    } else {
        printer(ctx, "No Session found\n");
    }

    if (ztx->session_creds.cert) {
        const char *cert_text = ztx->session_creds.cert->get_text(ztx->session_creds.cert);
        printer(ctx, "\nSession Cert: ====\n");
        printer(ctx, "%s", cert_text);
        printer(ctx, "====\n");
    }

    if (ztx->session_x509.cert) {
        const char *cert_text = ztx->session_x509.cert->get_text(ztx->session_x509.cert);
        printer(ctx, "\nPresented Cert: ====\n");
        printer(ctx, "%s", cert_text ? cert_text : "(no description)");
        printer(ctx, "====\n");
    }

    printer(ctx, "\n=================\nExternal Signers:\n");
    const char *signer_name;
    ziti_jwt_signer *signer;
    printer(ctx, "ext signers[%zd]:\n", model_map_size(&ztx->ext_signers));
    MODEL_MAP_FOREACH(signer_name, signer, &ztx->ext_signers) {
        printer(ctx, "\t%s: id[%s] provider[%s]\n",
                signer_name, signer->id,
                signer->provider_url ? signer->provider_url : "(none)");
    }

    printer(ctx, "\n=================\nExternal Auth:\n");
    ztx_dump_external_auth(ztx, printer, ctx);

    const char *iss;
    zt_jwt *jwt;
    printer(ctx, "\n=================\nExternal Tokens:\n");
    printer(ctx, "ext jwt tokens[%zd]:\n", model_map_size(&ztx->ext_jwt_tokens));
    MODEL_MAP_FOREACH(iss, jwt, &ztx->ext_jwt_tokens) {
        printer(ctx,
                "\tissuer[%s] expiration[%" PRIu64 "]%s claims%s\n",
                iss, jwt->expiration, (jwt->expiration != 0 && jwt->expiration < now_ts.tv_sec) ? " EXPIRED" : "",
                json_object_get_string(jwt->claims));
    }

    printer(ctx, "\n=================\nServices:\n");
    ziti_service *zs;
    const char *name;
    const char *cfg;
    const char *cfg_json;

    const char *pq_set_id;
    const ziti_posture_query_set *pq_set;
    const ziti_posture_query *pq;

    MODEL_MAP_FOREACH(name, zs, &ztx->services) {

        printer(ctx, "%s: id[%s] perm(dial=%s,bind=%s)\n", zs->name, zs->id,
                (zs->perm_flags & ZITI_CAN_DIAL ? "true" : "false"),
                (zs->perm_flags & ZITI_CAN_BIND ? "true" : "false")
        );

        MODEL_MAP_FOREACH(cfg, cfg_json, &zs->config) {
            printer(ctx, "\tconfig[%s]=%s\n", cfg, cfg_json);
        }

        printer(ctx, "\tposture queries[%d]:", model_map_size(&zs->posture_query_map));
        MODEL_MAP_FOREACH(pq_set_id, pq_set, &zs->posture_query_map) {
            printer(ctx, "\t\tposture query set[%s]\n", pq_set_id);

            for (int idx = 0; pq_set->posture_queries[idx] != NULL; idx++) {
                pq = pq_set->posture_queries[idx];
                printer(ctx, "\t\t\tquery_id[%s] type[%s] is_passing[%s] timeout[%d] timeoutRemaining[%d]\n",
                        pq->id, ziti_posture_query_types.name(pq->query_type),
                        pq->is_passing ? "true" : "false", pq->timeout, *pq->timeoutRemaining);
            }
        }
    }

    printer(ctx, "\n==================\nSessions:\n");
    ziti_session *sess;
    MODEL_MAP_FOREACH(name, sess, &ztx->sessions) {
        printer(ctx, "%s: service_id[%s]\n", sess->id, name);
        const char *token = jwt_payload(sess->token);
        if (token[0] == '{') {
            printer(ctx, "\ttoken: %s\n", token);
        } else {
            printer(ctx, "\ttoken: %s\n", sess->token);
        }
    }

    printer(ctx, "\n==================\nChannels:\n");
    ziti_channel_t *ch;
    const char *er_id;
    MODEL_MAP_FOREACH(er_id, ch, &ztx->channels) {
        zch_dump(ch, printer, ctx);
    }

    printer(ctx, "\n==================\n"
                 "Connections:\n");
    ziti_connection conn;
    const char *id;
    char bridge_info[128];
    MODEL_MAP_FOREACH(id, conn, &ztx->connections) {

        if (conn->type == Transport && conn->parent == NULL) {
            printer(ctx, "conn[%d/%s]: state[%s] service[%s] using ch[%d/%s]\n",
                    conn->conn_id, ziti_conn_circuit_id(conn), ziti_conn_state(conn), cstr_str(&conn->service),
                    conn->channel ? zch_get_id(conn->channel) : -1,
                    conn->channel ? zch_get_name(conn->channel) : "(none)"
            );
            printer(ctx, "\tconnect_time[%" PRIu64 "] idle_time[%" PRIu64 "] "
                         "sent[%" PRIu64 "] recv[%" PRIu64 "] recv_buff[%" PRIu64 "]\n",
                    conn->connect_time, now - conn->last_activity, conn->sent, conn->received,
                    buffer_available(conn->inbound));

            if (conn_bridge_info(conn, bridge_info, sizeof(bridge_info)) == ZITI_OK) {
                printer(ctx, "\tbridge: %s\n", bridge_info);
            }
        }

        if (conn->type == Server) {
            printer(ctx, "conn[%d]: server service[%s] terminators[%ld]\n",
                    conn->conn_id, cstr_str(&conn->service), model_map_size(&conn->server.bindings));
            const char *n;
            void *b;
            MODEL_MAP_FOREACH(n, b, &conn->server.bindings) {
                printer(ctx, "\t binding[%s]\n", n);
            }

            model_map_iter it = model_map_iterator(&conn->server.children);
            while (it != NULL) {
                uint32_t child_id = model_map_it_lkey(it);
                ziti_connection child = model_map_it_value(it);
                printer(ctx, "\tchild[%d/%s]: state[%s] caller_id[%s] ch[%d/%s]\n",
                        child_id, ziti_conn_circuit_id(child), ziti_conn_state(child), ziti_conn_source_identity(child),
                        child->channel ? zch_get_id(child->channel) : -1,
                        child->channel ? zch_get_name(child->channel) : "(none)"
                );
                printer(ctx, "\t\taccept_time[%" PRIu64 "] idle_time[%" PRIu64 "] "
                             "sent[%" PRIu64 "] recv[%" PRIu64 "] recv_buff[%" PRIu64 "]\n",
                        child->connect_time, now - child->last_activity, child->sent, child->received,
                        buffer_available(child->inbound));
                if (conn_bridge_info(child, bridge_info, sizeof(bridge_info)) == ZITI_OK) {
                    printer(ctx, "\t\tbridge: %s\n", bridge_info);
                }
                it = model_map_it_next(it);
            }
        }
    }
    printer(ctx, "\n==================\n\n");
}

// ziti_bind() and ziti_dial() give the connection its own disposer once they accept it: until then
// (and for good if they refuse it) the connection has nothing to release but itself
static int dispose_untyped_conn(ziti_connection conn) {
    assert(conn->type == None);

    if (conn->close_cb) {
        conn->close_cb(conn);
    }
    cstr_drop(&conn->service);
    cstr_drop(&conn->source_identity);
    free(conn);
    return 1;
}

int ziti_conn_init(ziti_context ztx, ziti_connection *conn, void *data) {
    struct ziti_ctx *ctx = ztx;
    NEWP(c, struct ziti_conn);
    c->ziti_ctx = ztx;
    c->disposer = dispose_untyped_conn;
    c->data = data;
    c->conn_id = ztx->conn_seq++;
    c->rt_conn_id = c->conn_id;

    *conn = c;
    model_map_setl(&ctx->connections, (long) c->conn_id, c);
    return ZITI_OK;
}

void *ziti_conn_data(ziti_connection conn) {
    return conn != NULL ? conn->data : NULL;
}

void ziti_conn_set_data(ziti_connection conn, void *data) {
    if (conn != NULL) {
        conn->data = data;
    }
}

const char *ziti_conn_source_identity(ziti_connection conn) {
    return conn ? cstr_str(&conn->source_identity) : NULL;
}

void ziti_send_event(ziti_context ztx, const ziti_event_t *e) {
    if (ztx->opts.events & e->type) {
        CALL_CB(ztx->opts.event_cb, ztx, e);
    }
}

void ztx_config_update(ziti_context ztx) {
    ziti_send_event(ztx, &(ziti_event_t){
            .type = ZitiConfigEvent,
            .cfg = {
                    .config = &ztx->config,
            }
    });
}

static void set_service_flags(ziti_service *s) {
    for (int i = 0; s->permissions[i] != NULL; i++) {
        if (*s->permissions[i] == ziti_session_types.Dial) {
            s->perm_flags |= ZITI_CAN_DIAL;
        }
        if (*s->permissions[i] == ziti_session_types.Bind) {
            s->perm_flags |= ZITI_CAN_BIND;
        }
    }
}

static void service_cb(ziti_service *s, const ziti_error *err, void *ctx) {
    struct ztx_req_s *req = ctx;
    int rc = ZITI_SERVICE_UNAVAILABLE;

    if (s != NULL) {
        set_service_flags(s);
        ziti_service *old = model_map_set(&req->ztx->services, s->name, s);
        free_ziti_service_ptr(old);
        rc = ZITI_OK;
    } else {
        if (err) {
            rc = (int)err->err;
        }
    }

    CALL_CB((ziti_service_cb)req->cb, req->ztx, s, rc, req->cb_ctx);
    free(req);
}

int ziti_service_available(ziti_context ztx, const char *service, ziti_service_cb cb, void *ctx) {
    if (!ztx->enabled) return ZITI_DISABLED;

    ziti_service *s = model_map_get(&ztx->services, service);
    if (s != NULL) {
        cb(ztx, s, ZITI_OK, ctx);
        return ZITI_OK;
    }

    NEWP(req, struct ztx_req_s);
    req->ztx = ztx;
    req->cb = (z_typeof(req->cb))cb;
    req->cb_ctx = ctx;

    ziti_ctrl_get_service(ztx_get_controller(ztx), service, service_cb, req);
    return ZITI_OK;
}

static void term_cb(ziti_terminator_array terminators, const ziti_error *err, void *ctx) {
    struct ztx_req_s *r = ctx;
    CALL_CB((ziti_terminator_cb)r->cb, r->ztx, (const ziti_terminator * const *) terminators,
            err ? err->err : ZITI_OK, r->cb_ctx);
    free_ziti_terminator_array(&terminators);
    free(r);
}

static void term_srv_cb(ziti_context ztx, const ziti_service *s, int err, void *ctx) {
    struct ztx_req_s *req = ctx;
    if (err || s == NULL) {
        CALL_CB((ziti_terminator_cb)req->cb, req->ztx, NULL,
                err ? err : ZITI_SERVICE_UNAVAILABLE , req->cb_ctx);
        free(req);
        return;
    }

    ziti_ctrl_list_terminators(ztx_get_controller(req->ztx), s->id, term_cb, req);
}

int ziti_list_terminators(ziti_context ztx, const char *service, ziti_terminator_cb cb, void *ctx) {
    NEWP(req, struct ztx_req_s);
    req->ztx = ztx;
    req->cb = (z_typeof(req->cb))cb;
    req->cb_ctx = ctx;

    return ziti_service_available(ztx, service, term_srv_cb, req);
}

static int get_service_intercept(const ziti_service *s, ziti_intercept_cfg_v1 *intercept) {
    ziti_client_cfg_v1 clt_cfg = {0};
    *intercept = (ziti_intercept_cfg_v1){0};
    if (s == NULL) {
        return ZITI_SERVICE_UNAVAILABLE;
    }

    int rc = ziti_service_get_config(s, ZITI_INTERCEPT_CFG_V1, intercept,
                                    (parse_service_cfg_f) parse_ziti_intercept_cfg_v1);
    if (rc != ZITI_OK) {
        rc = ziti_service_get_config(s, ZITI_CLIENT_CFG_V1, &clt_cfg,
                                     (parse_service_cfg_f) parse_ziti_client_cfg_v1);
        if (rc == ZITI_OK) {
            rc = ziti_intercept_from_client_cfg(intercept, &clt_cfg);
        }
        free_ziti_client_cfg_v1(&clt_cfg);
    }
    if (rc != ZITI_OK) {
        free_ziti_intercept_cfg_v1(intercept);
    }
    return rc;
}

const ziti_service *ziti_service_for_addr_str(ziti_context ztx, ziti_protocol proto, const char *addr, int port) {
    ziti_address a;
    if (parse_ziti_address_str(&a, addr) != -1) {
        return ziti_service_for_addr(ztx, proto, &a, port);
    }
    ZTX_LOG(WARN, "invalid address host[%s]", addr);
    return NULL;
}

const ziti_service *ziti_service_for_addr(ziti_context ztx, ziti_protocol proto, const ziti_address *addr, int port) {
    int best_score = -1;
    ziti_service *best = NULL;

    ziti_service *srv;
    const char *name;
    MODEL_MAP_FOREACH(name, srv, &ztx->services) {
        ziti_intercept_cfg_v1 intercept = {0};
        if (get_service_intercept(srv, &intercept) == ZITI_OK) {
            int match = ziti_intercept_match2(&intercept, proto, addr, port);

            free_ziti_intercept_cfg_v1(&intercept);

            if (match == -1) { continue; }

            // best possible match
            if (match == 0) { return srv; }

            if (best_score == -1 || best_score > match) {
                best_score = match;
                best = srv;
            }
        }
        free_ziti_intercept_cfg_v1(&intercept);
    }
    return best;
}

const ziti_service *ziti_dial_opts_for_addr(
        ziti_dial_opts *opts, ziti_context ztx, ziti_protocol proto,
        const char *dest_host, int dest_port,
        const char *src_host, int src_port) {
    *opts = (ziti_dial_opts){0};

    const ziti_service *s = ziti_service_for_addr_str(ztx, proto, dest_host, dest_port);
    ziti_intercept_cfg_v1 intercept = {0};
    int rc = get_service_intercept(s, &intercept);
    if (rc != ZITI_OK) return NULL;

    opts->stream = proto == ziti_protocol_tcp;

    // check if dest_host is an ip address,
    // to match tunneler behavior
    struct in6_addr ip_addr;
    cstr dst_ip = cstr_init();
    if (uv_inet_pton(AF_INET, dest_host, &ip_addr) == 0 ||
        uv_inet_pton(AF_INET6, dest_host, &ip_addr) == 0) {
        dst_ip = cstr_from(dest_host);
    }

    cstr dest_port_str = cstr_from_fmt("%d", dest_port);
    tag *t = (tag *) model_map_get(&intercept.dial_options, "identity");
    if (t && t->type == tag_string) {
        cstr terminator = cstr_from(t->string_value);
        cstr_replace(&terminator, "$dst_protocol", ziti_protocols.name(proto));
        cstr_replace(&terminator, "$dst_hostname", dest_host);
        cstr_replace(&terminator, "$dst_ip", cstr_str(&dst_ip));
        cstr_replace(&terminator, "$dst_port", cstr_str(&dest_port_str));
        if (!cstr_is_empty(&terminator)) {
            opts->identity = strdup(cstr_str(&terminator));
        }
        cstr_drop(&terminator);
    }

    // underlay app data
    const ziti_identity *zid = ziti_get_identity(ztx);
    cstr source_addr = cstr_from(intercept.source_ip ? intercept.source_ip : "");
    if (!cstr_is_empty(&source_addr)) {
        cstr src_port_str = cstr_from_fmt("%d", src_port);
        cstr_replace(&source_addr, "$tunneler_id.name", zid->name);
        if (!cstr_is_empty(&dst_ip)) {
            cstr_replace(&source_addr, "$dst_ip", cstr_str(&dst_ip));
        } else {
            cstr_replace(&source_addr, "$dst_ip", dest_host);
        }
        cstr_replace(&source_addr, "$dst_port", cstr_str(&dest_port_str));
        if (src_host) {
            cstr_replace(&source_addr, "$src_ip", src_host);
        }
        cstr_replace(&source_addr, "$src_port", cstr_str(&src_port_str));
        cstr_drop(&src_port_str);
    }

    cstr underlay = cstr_from("{");
    cstr_append_fmt(&underlay, "\"dst_protocol\":\"%s\"", ziti_protocols.name(proto));
    if (!cstr_is_empty(&dst_ip)) {
        cstr_append_fmt(&underlay, ",\"dst_ip\":\"%s\"", cstr_str(&dst_ip));
    } else {
        cstr_append_fmt(&underlay, ",\"dst_hostname\":\"%s\"", dest_host);
    }
    cstr_append_fmt(&underlay, ",\"dst_port\":\"%d\"", dest_port);
    if (src_host) {
        cstr_append_fmt(&underlay, ",\"src_ip\":\"%s\"", src_host);
        cstr_append_fmt(&underlay, ",\"src_port\":\"%d\"", src_port);
    }
    if (!cstr_is_empty(&source_addr)) {
        cstr_append_fmt(&underlay, ",\"source_addr\":\"%s\"", cstr_str(&source_addr));
    }

    cstr_append(&underlay, "}");

    opts->app_data = strdup(cstr_str(&underlay));
    opts->app_data_sz = cstr_size(&underlay);

    free_ziti_intercept_cfg_v1(&intercept);
    cstr_drop(&dst_ip);
    cstr_drop(&underlay);
    cstr_drop(&source_addr);
    cstr_drop(&dest_port_str);
    return s;
}


int ziti_listen(ziti_connection serv_conn, const char *service, ziti_listen_cb lcb, ziti_client_cb cb) {
    return ziti_bind(serv_conn, service, NULL, lcb, cb);
}

int ziti_listen_with_options(ziti_connection serv_conn,
                             const char *service, const ziti_listen_opts *listen_opts,
                             ziti_listen_cb lcb, ziti_client_cb cb) {
    return ziti_bind(serv_conn, service, listen_opts, lcb, cb);
}

/**
 * `ziti_re_auth` attempts to re-authenticate with the controller.
 * First, is makes sure we get the right authentication method.
 *
 * @param ztx
 */
static void ziti_re_auth(ziti_context ztx) {
    // load external signers in case they are needed for auth
    ziti_get_ext_jwt_signers(ztx, NULL, NULL);

    // always get controller version to get the right auth method
    ztx->pre_auth_pending = true;
    ziti_ctrl_get_version(ztx_get_controller(ztx), version_pre_auth_cb, ztx);
}

static void set_posture_query_defaults(const ziti_service *service) {
    // the controller left the array out
    if (service->posture_query_set == NULL) {
        return;
    }

    for (int posture_set_idx = 0; service->posture_query_set[posture_set_idx] != 0; posture_set_idx++) {
        for (int posture_query_idx = 0; service->posture_query_set[posture_set_idx]->posture_queries[posture_query_idx]; posture_query_idx++) {

            //if the controller doesn't support
            if (service->posture_query_set[posture_set_idx]->posture_queries[posture_query_idx]->timeoutRemaining == NULL) {
                //free done by model_free
                model_number *timeoutRemaining = calloc(1, sizeof(*timeoutRemaining));
                *timeoutRemaining = -1;
                service->posture_query_set[posture_set_idx]->posture_queries[posture_query_idx]->timeoutRemaining = timeoutRemaining;
            }
        }
    }
}

static bool service_posture_check_timeouts_changed(ziti_context ztx, const ziti_posture_query_set *new_set, const ziti_posture_query_set *old_set) {
    for (int new_idx = 0; new_set->posture_queries[new_idx] != NULL; new_idx++) {
        for (int old_idx = 0; old_set->posture_queries[old_idx] != NULL; old_idx++) {
            if (strncmp(old_set->posture_queries[old_idx]->id, new_set->posture_queries[new_idx]->id, strlen(old_set->posture_queries[old_idx]->id)) == 0) {
                if (old_set->posture_queries[old_idx]->timeout != new_set->posture_queries[new_idx]->timeout) {
                    return true;
                }

                if (strcmp(old_set->posture_queries[old_idx]->updated_at, new_set->posture_queries[new_idx]->updated_at) != 0) {
                    return true;
                }
            }
        }
    }

    return false;
}

void ziti_force_service_update(ziti_context ztx, const char* service_id) {
    ZTX_LOG(DEBUG, "forcing service[%s] to be reported as updated", service_id);
    model_map_set(&ztx->service_forced_updates, service_id, (void *) (uintptr_t) true);
}

// is_service_updated returns 0 if the direct service properties
// and configurations have not been altered. Will return non-0
// values if they have. This ignores posture query alterations.
static int is_service_updated(ziti_context ztx, const ziti_service *new, const ziti_service *old) {
    if (strcmp(old->id, new->id) != 0) {
        ZTX_LOG(VERBOSE, "service [%s] was re-created, ID changed", new->name);
        return 1;
    }

    //compare updated at, if changed, signal update
    if (strcmp(old->updated_at, new->updated_at) != 0) {
        ZTX_LOG(VERBOSE, "service [%s] is updated, update_at property changes", new->name);
        return 1;
    }

    //check for forced updates
    if (model_map_remove(&ztx->service_forced_updates, new->id) != NULL) {
        return 1;
    }

    // config is a map of encoded json
    if (model_map_compare(&old->config, &new->config, get_json_meta()) != 0) {
        ZTX_LOG(VERBOSE, "service [%s] is updated, config changed", new->name);
        return 1;
    }

    const char *policy_id;
    const ziti_posture_query_set *new_set;
    MODEL_MAP_FOREACH(policy_id, new_set, &new->posture_query_map) {
        ziti_posture_query_set *old_set = model_map_get(&old->posture_query_map, policy_id);

        if (old_set == NULL) {
            ZTX_LOG(VERBOSE, "service [%s] is updated, new service gained a policy [%s]", new->name, policy_id);
            return 1;
        }

        //is_passing states differ
        if (old_set->is_passing != new_set->is_passing) {
            ZTX_LOG(VERBOSE, "service [%s] is updated, new service is_passing state differs for policy [%s], old[%s] new[%s]",
                    new->name, policy_id, old_set->is_passing ? "TRUE" : "FALSE", new_set->is_passing ? "TRUE" : "FALSE");
            return 1;
        }

        //if timeouts changed
        if (service_posture_check_timeouts_changed(ztx, new_set, old_set)) {
            return 1;
        }
    }

    //ensure that new didn't lose policies
    const ziti_posture_query_set *old_set;
    MODEL_MAP_FOREACH(policy_id, old_set, &old->posture_query_map) {
        ziti_posture_query_set *new_set_by_old_id = model_map_get(&new->posture_query_map, policy_id);

        if (new_set_by_old_id == NULL) {
            ZTX_LOG(VERBOSE, "service [%s] is updated, new service lost a policy [%s]", new->name, policy_id);
            return 1;
        }
    }

    ZTX_LOG(VERBOSE, "service [%s] is not updated, default case", new->name);
    //no change
    return 0;
}

static void update_services(ziti_service_array services, const ziti_error *error, void *ctx) {
    ziti_context ztx = ctx;

    // schedule next refresh
    ziti_services_refresh(ztx, false);

    if (error) {
        // clear the update tag because it is now stale
        FREE(ztx->last_update);

        ZTX_LOG(ERROR, "failed to get service updates err[%s/%s] from ctrl[%s]", error->code, error->message,
                ztx_controller(ztx));
        if (error->err == ZITI_AUTHENTICATION_FAILED) {
            ZTX_LOG(WARN, "api session is no longer valid. Trying to re-auth");
            ziti_re_auth(ztx);
        } else if (error->err == ZITI_PARTIALLY_AUTHENTICATED) {
            ZTX_LOG(VERBOSE, "api session partially authenticated, waiting for api session state change");
        } else {
            update_ctrl_status(ztx, ZITI_CONTROLLER_UNAVAILABLE, error->message);
        }
        return;
    }
    update_ctrl_status(ztx, ZITI_OK, NULL);

    ZTX_LOG(VERBOSE, "processing service updates");

    model_map updates = {0};

    int idx;
    for (idx = 0; services[idx] != NULL; idx++) {
        set_service_flags(services[idx]);
        set_posture_query_defaults(services[idx]);
        set_service_posture_policy_map(services[idx]);
        model_map_set(&updates, services[idx]->name, services[idx]);
    }
    free(services);

    size_t current_size = model_map_size(&ztx->services);
    size_t chIdx = 0, addIdx = 0, remIdx = 0;
    ziti_event_t ev = {
            .type = ZitiServiceEvent,
            .service = {
                    .removed = calloc(current_size + 1, sizeof(ziti_service *)),
                    .changed = calloc(current_size + 1, sizeof(ziti_service *)),
                    .added = calloc(idx + 1, sizeof(ziti_service *)),
            }
    };

    ziti_service *s;
    model_map_iter it = model_map_iterator(&ztx->services);
    while (it != NULL) {
        ziti_service *updt = model_map_remove(&updates, model_map_it_key(it));

        if (updt != NULL) {
            if (is_service_updated(ztx, updt, model_map_it_value(it)) != 0) {
                ev.service.changed[chIdx++] = updt;
            } else {
                // no changes detected, just discard it
                free_ziti_service(updt);
                free(updt);
            }

            it = model_map_it_next(it);
        } else {
            // service was removed
            ZTX_LOG(DEBUG, "service[%s] is not longer available", model_map_it_key(it));
            s = model_map_it_value(it);
            ev.service.removed[remIdx++] = s;
            ziti_invalidate_session(ztx, s->id, ziti_session_types.Dial);
            it = model_map_it_remove(it);
        }
    }

    // what's left are new services
    it = model_map_iterator(&updates);
    while (it != NULL) {
        s = model_map_it_value(it);
        ev.service.added[addIdx++] = s;
        it = model_map_it_remove(it);
    }

    // process updates
    for (idx = 0; ev.service.changed[idx] != NULL; idx++) {
        s = ev.service.changed[idx];
        ziti_service *old = model_map_set(&ztx->services, s->name, s);
        ziti_invalidate_session(ztx, old ? old->id : NULL, ziti_session_types.Dial);
        free_ziti_service_ptr(old);

        if ((s->perm_flags & ZITI_CAN_DIAL) == 0) {
            ziti_invalidate_session(ztx, s->id, ziti_session_types.Dial);
        }
    }

    // process additions
    for (idx = 0; ev.service.added[idx] != NULL; idx++) {
        s = ev.service.added[idx];
        model_map_set(&ztx->services, s->name, s);
    }

    if (!ztx->services_loaded || (addIdx + remIdx + chIdx) > 0) {
        ZTX_LOG(DEBUG, "sending service event initial[%s] %zd added, %zd removed, %zd changed",
                ztx->services_loaded ? "false" : "true", addIdx, remIdx, chIdx);
        ziti_send_event(ztx, &ev);
        ztx->services_loaded = true;
        // the MFA checks of the services that are there now: new ones, and the ones whose services changed
        ztx_posture_notify_mfa(ztx);
    } else {
        ZTX_LOG(VERBOSE, "no services added, changed, or removed");
    }

    // cleanup
    for (idx = 0; ev.service.removed[idx] != NULL; idx++) {
        s = ev.service.removed[idx];
        ziti_invalidate_session(ztx, s->id, ziti_session_types.Dial);
        free_ziti_service_ptr(s);
    }

    free(ev.service.removed);
    free(ev.service.added);
    free(ev.service.changed);

    model_map_clear(&updates, NULL);
    model_map_clear(&ztx->service_forced_updates, NULL);
}

// set_service_posture_policy_map checks to see if the controller
// provided posture queries via a map instead of an array. If not,
// it will convert the old array values into a map. All downstream
// processing of posture queries assumes the map will be set.
// The original array, will be NULL.
static void set_service_posture_policy_map(ziti_service *service) {
    // no work to do: the controller sent the map, or sent no array to convert
    if (service->posture_query_set == NULL || model_map_size(&service->posture_query_map) != 0) {
        return;
    }

    for (int idx = 0; service->posture_query_set[idx] != NULL; idx++) {
        model_map_set(&service->posture_query_map, service->posture_query_set[idx]->policy_id, service->posture_query_set[idx]);
    }

    //free the array so that subsequent ziti_service_free() calls do not double free on the map and array
    FREE(service->posture_query_set);
}

static void check_service_update(ziti_service_update *update, const ziti_error *err, void *ctx) {
    ziti_context ztx = ctx;

    if (err) {
        ZTX_LOG(WARN, "failed to poll service updates: code[%d] err[%d/%s]",
                (int)err->http_code, (int)err->err, err->message);
        // if controller is unavailable just reschedule for later time
        if (err->err != ZITI_DISABLED) {
            ziti_services_refresh(ztx, false);
        }
    } else if (ztx->last_update == NULL || strcmp(ztx->last_update, update->last_change) != 0) {
        ZTX_LOG(VERBOSE, "ztx last_update = %s", update->last_change);
        FREE(ztx->last_update);
        ztx->last_update = (char*)update->last_change;
        ziti_ctrl_get_services(ztx_get_controller(ztx), update_services, ztx);

    } else {
        ZTX_LOG(VERBOSE, "not updating: last_update is same previous (%s == %s)", update->last_change,
                ztx->last_update);
        free_ziti_service_update(update);
        ziti_services_refresh(ztx, false);
    }
    FREE(update);
}

static void refresh_cb(void *data) {
    ziti_context ztx = data;

    if (!ztx->enabled) {
        ZTX_LOG(DEBUG, "service refresh stopped, ztx is disabled");
        return;
    }

    if (ztx->auth_state != ZitiAuthStateFullyAuthenticated) {
        // nothing to poll with until the authentication completes, and that starts the polling again
        ZTX_LOG(VERBOSE, "not fully authenticated: not polling the controller");
        return;
    }

    ziti_ctrl_current_identity(ztx_get_controller(ztx), update_identity_data, ztx);

    ziti_ctrl_current_edge_routers(ztx_get_controller(ztx), edge_routers_cb, ztx);
    ziti_ctrl_get_services_update(ztx_get_controller(ztx), check_service_update, ztx);
}

void ziti_services_refresh(ziti_context ztx, bool now) {
    // The refresh needs the api session, and the callbacks of its requests schedule the next one, also the
    // ones that come back after the session is gone. Without a session it does not run: it would only fail,
    // and it would take the deadline from the retry of the authentication. Authenticating starts it again.
    if (ztx->auth_state != ZitiAuthStateFullyAuthenticated) {
        ZTX_LOG(VERBOSE, "not fully authenticated: services refresh is not scheduled");
        return;
    }

    if (now || ztx->opts.refresh_interval > 0) {
        if (now) {
            ZTX_LOG(VERBOSE, "forcing service refresh");
        } else {
            ZTX_LOG(VERBOSE, "scheduling service refresh %ld seconds from now", ztx->opts.refresh_interval);
        }
        uint64_t timeout = now ? 0 : (ztx->opts.refresh_interval * 1000);
        ztx_set_deadline(ztx, timeout, &ztx->refresh_deadline, refresh_cb, ztx);
    }
}

static void edge_routers_cb(ziti_edge_router_array ers, const ziti_error *err, void *ctx) {
    ziti_context ztx = ctx;
    bool ers_changed = false;

    if (err) {
        if (err->err != ZITI_DISABLED) {
            ZTX_LOG(ERROR, "failed to get current edge routers: code[%d] %s/%s",
                    (int)err->http_code, err->code, err->message);
        }
        return;
    }

    if (ers == NULL) {
        ZTX_LOG(INFO, "no edge routers found");
        return;
    }

    if (ztx->closing) {
        free_ziti_edge_router_array(&ers);
        return;
    }

    model_map curr_routers = {0};
    const char *er_name;
    ziti_channel_t *ch;
    MODEL_MAP_FOREACH(er_name, ch, &ztx->channels) {
        model_map_set(&curr_routers, er_name, (void *) er_name);
    }

    ziti_edge_router **erp = ers;
    while (*erp) {
        ziti_edge_router *er = *erp;

        // check if it is already in the list
        if (model_map_remove(&curr_routers, er->name) == NULL) {
            if (ziti_channel_connect(ztx, er) == ZITI_OK) {
                ers_changed = true;
                ZTX_LOG(TRACE, "connecting to %s(%s)", er->name, er->protocols.tls);
            }
        } else if(er->protocols.tls != NULL) {
            // N.B.: if protocols.tls is NULL,
            //     controller may not have refreshed the ER model leave the channel as is
            // otherwise update the url
            ch = model_map_get(&ztx->channels, er->name);
            ziti_channel_set_url(ch, er->protocols.tls);
        }

        free_ziti_edge_router(er);
        free(er);
        erp++;
    }
    free(ers);

    model_map_iter it = model_map_iterator(&curr_routers);
    while (it != NULL) {
        er_name = model_map_it_key(it);
        ch = model_map_remove(&ztx->channels, er_name);
        ZTX_LOG(INFO, "removing channel[%s]: no longer available", zch_get_name(ch));
        ziti_channel_close(ch, ZITI_GATEWAY_UNAVAILABLE);
        it = model_map_it_remove(it);
        ers_changed = true;
    }

    // if the list of ERs changed, we want to opportunistically
    // refresh sessions to clear out references to old ERs,
    // and pull new ERs (which could be better for dialing)

    // we don't want to evict/refresh session right away
    // because it may have a serviceable ER
    // just refresh it on demand (next dial)
    if (ers_changed) {
        const char *serv;
        ziti_session *session;
        MODEL_MAP_FOREACH(serv, session, &ztx->sessions) {
            session->refresh = true;
        }
    }
}

static void ztx_session_lost(ziti_context ztx, const ziti_error *err) {
    ZTX_LOG(WARN, "api session is no longer valid. Trying to re-auth");
    ztx_set_unauthenticated(ztx, err);
    ziti_force_api_session_refresh(ztx);
    update_ctrl_status(ztx, (int) err->err, err->message);
}

struct unauthorized_check {
    ziti_context ztx;
    int err;
    char *message;
};

static void unauthorized_check_cb(ziti_api_session *api_sess, const ziti_error *err, void *ctx) {
    struct unauthorized_check *check = ctx;
    ziti_context ztx = check->ztx;

    // the context is going away, or something else has dealt with the rejection by now
    if ((err && err->err == ZITI_DISABLED) || ztx->auth_state != ZitiAuthStateFullyAuthenticated) {
        goto done;
    }

    ziti_auth_query_mfa *query = api_sess ? ext_jwt_query(api_sess) : NULL;
    if (query) {
        ZTX_LOG(WARN, "controller wants the external login of signer[%s]: the secondary token is missing or invalid",
                query->id);
        ztx_wait_for_secondary(ztx, cstr_str(&ztx->session_token), query->id);
    } else {
        ziti_error rejection = {.err = check->err, .message = check->message};
        ztx_session_lost(ztx, &rejection);
    }

done:
    free_ziti_api_session_ptr(api_sess);
    free(check->message);
    free(check);
}

// The controller turned down a request of the authenticated context as unauthorized. It says the same when the api
// session is gone and when the secondary external token is missing or invalid, and authenticating again fixes the first
// and not the second: the controller does not ask for the token on a refresh, so the re-authentication succeeds and
// ends in the same answer. Only the api session says which it is, with the queries the controller still has for it
// (/current-api-session is allowed while the authentication is partial).
static void ztx_unauthorized(ziti_context ztx, const ziti_error *err) {
    // The context waits for the secondary external login already: a request that was sent before the wait began is
    // turned down because of the very login the wait is for. Authenticating again does not help, it ends in a refresh
    // that reports a success the controller does not agree to, and the round starts again.
    if (ztx->awaiting_secondary && ztx->auth_state == ZitiAuthStatePartiallyAuthenticated) {
        ZTX_LOG(DEBUG, "request turned down while waiting for the secondary external login: ignored");
        return;
    }

    if (ztx->auth_state != ZitiAuthStateFullyAuthenticated) {
        ztx_session_lost(ztx, err);
        return;
    }

    NEWP(check, struct unauthorized_check);
    check->ztx = ztx;
    check->err = (int) err->err;
    check->message = err->message ? strdup(err->message) : NULL;
    ziti_ctrl_current_api_session(ztx_get_controller(ztx), unauthorized_check_cb, check);
}

static void update_identity_data(ziti_identity_data *data, const ziti_error *err, void *ctx) {
    ziti_context ztx = ctx;

    if (err && err->err == ZITI_DISABLED) {
        return;
    }

    if (err) {
        ZTX_LOG(ERROR, "failed to get identity_data: %s[%s]", err->message, err->code);
        if (err->err == ZITI_AUTHENTICATION_FAILED) {
            ztx_unauthorized(ztx, err);
            return;
        }
        update_ctrl_status(ztx, (int)err->err, err->message);
    } else {
        if (data != NULL) {
            free_ziti_identity_data_ptr(ztx->identity_data);
            ztx->identity_data = data;
            update_ctrl_status(ztx, ZITI_OK, ziti_errorstr(ZITI_OK));
        }
    }
}

static void ca_bundle_retry(void *data) {
    ziti_context ztx = data;
    if (ztx->enabled) {
        ziti_ctrl_get_well_known_certs(ztx_get_controller(ztx), ca_bundle_cb, ztx);
    }
}

static void ca_bundle_cb(char *pkcs7, const ziti_error *err, void *ctx) {
    ziti_context ztx = ctx;
    tlsuv_certificate_t new_bundle = NULL;
    char *new_pem = NULL;
    if (err == NULL) {
        size_t pem_size;

        if (ztx->tlsCtx->parse_pkcs7_certs(&new_bundle, pkcs7, strlen((pkcs7)))) {
            ZTX_LOG(ERROR, "failed to parse updated CA bundle");
            goto error;
        }
        if (new_bundle->to_pem(new_bundle, 1, &new_pem, &pem_size)) {
            ZTX_LOG(ERROR, "failed to format new CA bundle");
            goto error;
        }

        if (ztx->config.id.ca == NULL || strcmp(new_pem, ztx->config.id.ca) != 0) {
            // a context that rejects the bundle keeps its current one: stop at the first
            // failure and keep id.ca as it is
            tls_context *targets[] = {ztx->tlsCtx, ztx->channel_tls, ztx->e2ee_dial_tls};
            for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
                if (targets[i]->set_ca_bundle(targets[i], new_pem, strlen(new_pem)) != 0) {
                    ZTX_LOG(ERROR, "failed to apply updated CA bundle");
                    goto error;
                }
            }
            if (ztx->auth_method && ztx->auth_method->set_ca &&
                ztx->auth_method->set_ca(ztx->auth_method, new_pem) != 0) {
                ZTX_LOG(ERROR, "failed to apply updated CA bundle to the auth method");
                goto error;
            }
            char *old_ca = (char*)ztx->config.id.ca;
            free(old_ca);

            ztx->config.id.ca = new_pem;
            new_pem = NULL;

            ztx_config_update(ztx);
        }
    } else if (err->err != ZITI_DISABLED) {
        ZTX_LOG(ERROR, "failed to get CA bundle from controller: %s", err->message);
        // one-shot post-auth fetch with no periodic counterpart - without a
        // retry here, a single transient failure permanently skips picking
        // up a rotated CA bundle for the life of the context. Guarded on
        // ztx->enabled: a failure delivered while the context is shutting
        // down (e.g. a request that errors out for a reason other than
        // ziti_ctrl_cancel()'s own ZITI_DISABLED, on the same tick as
        // ziti_stop_internal) must not re-arm a deadline after
        // ziti_stop_internal has already cleared it - nothing would ever
        // clear it again, and it would fire into a freed context.
        if (ztx->enabled) {
            ztx_set_deadline(ztx, 5000, &ztx->ca_bundle_deadline, ca_bundle_retry, ztx);
        }
    }

    error:
    free(pkcs7);
    free(new_pem);
    if (new_bundle) {
        new_bundle->free(new_bundle);
    }
}


static void update_ctrl_status(ziti_context ztx, int errCode, const char *errMsg) {
    if (ztx->ctrl_status != errCode && ztx->enabled) {
        ziti_event_t ev = {
                .type = ZitiContextEvent,
                .ctx = {
                        .ctrl_status = errCode,
                        .err = errMsg,
                }};
        ziti_send_event(ztx, &ev);
    }
    ztx->ctrl_status = errCode;
}

void ziti_invalidate_session(ziti_context ztx, const char *service_id, ziti_session_type type) {
    if (type == ziti_session_types.Dial && service_id != NULL) {
        ziti_session *s = model_map_remove(&ztx->sessions, service_id);
        free_ziti_session_ptr(s);
    }
}

static const ziti_version sdk_version = {
        .version = to_str(ZITI_VERSION),
        .revision = to_str(ZITI_COMMIT),
        .build_date = __DATE__ " " __TIME__,
};

const ziti_version *ziti_get_version() {
    return &sdk_version;
}

static void grim_reaper(ziti_context ztx) {

    size_t total = model_map_size(&ztx->connections);
    size_t count = 0;

    if (total == 0 && !ztx->enabled) {
        // context disabled and no connections
        return;
    }

    model_map_iter it = model_map_iterator(&ztx->connections);
    while (it != NULL) {
        ziti_connection conn = model_map_it_value(it);
        int closed = conn->close ? conn->disposer(conn) : 0;
        it = closed ? model_map_it_remove(it) : model_map_it_next(it);
        count += closed;
    }
    if (count > 0) {
        ZTX_LOG(DEBUG, "reaped %zd closed (out of %zd total) connections", count, total);
    }
}

void do_ztx_set_deadline(ziti_context ztx, uint64_t timeout, deadline_t *d, void (*cb)(void *), const char *cb_name, void *ctx) {
    assert(cb != NULL);
    ZTX_LOG(TRACE, "expire_cb[%s] timeout[%" PRIu64 "]", cb_name, timeout);
    clear_deadline(d);

    uint64_t now = uv_now(ztx->loop);
    d->expiration = now + timeout;
    d->ctx = ctx;
    d->expire_cb = cb;
    d->expire_cb_name = cb_name;

    if (LIST_EMPTY(&ztx->deadlines)) {
        LIST_INSERT_HEAD(&ztx->deadlines, d, _next);
        return;
    }

    deadline_t *dp = LIST_FIRST(&ztx->deadlines);
    deadline_t *dn = LIST_NEXT(dp, _next);
    while(1) {
        if (d->expiration < dp->expiration) {
            LIST_INSERT_BEFORE(dp, d, _next);
            break;
        }

        if (dn == NULL) {
            LIST_INSERT_AFTER(dp, d, _next);
            break;
        }

        dp = dn;
        dn = LIST_NEXT(dp, _next);
    }
}

static void ztx_process_deadlines(uv_timer_t *t) {
    ziti_context ztx = t->data;
    uint8_t n = 0;
    uint64_t now = uv_now(ztx->loop);
    deadline_t *d;
    model_list expired = {0};
    while ((d = LIST_FIRST(&ztx->deadlines)) != NULL && now >= d->expiration) {
        LIST_REMOVE(d, _next);
        // unlinked: clear_deadline must not remove it again
        d->_next.le_prev = NULL;
        model_list_append(&expired, d);
        n++;
    }
    if (n == 0) {
        ZTX_LOG(TRACE, "no deadlines expired");
    }

    MODEL_LIST_FOREACH(d, expired) {
        // an earlier callback cleared it or set it again
        if (d->expire_cb == NULL || d->_next.le_prev != NULL) {
            continue;
        }
        void *ctx = d->ctx;
        void (*cb)(void *) = d->expire_cb;
        d->expire_cb = NULL;
        ZTX_LOG(TRACE, "calling %s(%p)", d->expire_cb_name, ctx);
        cb(ctx);
    }
    model_list_clear(&expired, NULL);
}

static void ztx_prep_deadlines(ziti_context ztx) {
    if (LIST_EMPTY(&ztx->deadlines)) {
        uv_timer_stop(&ztx->deadline_timer);
        return;
    }

    deadline_t *next = LIST_FIRST(&ztx->deadlines);
    uint64_t now = uv_now(ztx->loop);
    uint64_t wait_time = next->expiration > now ? next->expiration - now : 0;
    uv_timer_start(&ztx->deadline_timer, ztx_process_deadlines, wait_time, 0);
}

void ztx_prepare(uv_prepare_t *prep) {
    ziti_context ztx = prep->data;
    ZTX_LOG(TRACE, "preparing ztx for IO");

    if (ztx->auth_method && ztx->auth_method->kind == LEGACY) {
        if (ziti_ctrl_has_capability(&ztx->ctrl, ziti_ctrl_caps.OIDC_AUTH)) {
            version_pre_auth_cb(&ztx->ctrl.version, NULL, ztx);
        }
    }

    if (!cstr_is_empty(&ztx->session_token)) {
        const struct timeval *exp = ztx->auth_method ? ztx->auth_method->expiration(ztx->auth_method) : NULL;
        // session token should be kept upto date by the auth_method,
        // but sometimes it may be expired due to device going to sleep
        // so we want to clear it to avoid any channels getting outdated token
        uv_timeval64_t now;
        uv_gettimeofday(&now);
        if (exp == NULL || exp->tv_sec < now.tv_sec) {
            ziti_error error = {
                .err = ZITI_NOT_AUTHORIZED,
                .message = "session token has expired",
            };
            ztx_set_unauthenticated(ztx, &error);
            ziti_force_api_session_refresh(ztx);
        }
    }

    grim_reaper(ztx);
    ztx_prep_deadlines(ztx);

    // prepare channels for IO
    // NOTE: stalled ziti connections are flushed with idle handlers,
    // which run before prepare, which means that message
    // buffers could be returned to their corresponding channels
    // therefore enabling channel read if it was blocked
    const char *id;
    ziti_channel_t *ch;
    MODEL_MAP_FOREACH(id, ch, &ztx->channels) {
        ziti_channel_prepare(ch);
    }

    // process queued work
    ztx_work_async(ztx);

    if (!ztx->enabled || ztx->closing) {
        if (STAILQ_EMPTY(&ztx->w_queue)) {
            uv_timer_stop(&ztx->deadline_timer);
            uv_prepare_stop(&ztx->prepper);
        } else {
            // work queued by this pass, such as a ziti_shutdown from an event callback: a 0 timer
            // keeps the loop from blocking in poll before the next prepare runs it
            uv_timer_start(&ztx->deadline_timer, ztx_process_deadlines, 0, 0);
        }
    }
}

void ziti_on_channel_event(ziti_channel_t *ch, ziti_router_status status, int err, ziti_context ztx) {
    ziti_event_t ev = {
            .type = ZitiRouterEvent,
            .router = {
                    .name = zch_get_name(ch),
                    .address = zch_get_host(ch),
                    .version = zch_get_version(ch),
                    .status = status,
            }
    };

    ziti_send_event(ztx, &ev);

    if (status == EdgeRouterRemoved) {
        model_map_remove(&ztx->channels, zch_get_name(ch));
    }

    if (status == EdgeRouterConnected) {
        uint32_t conn_id;
        ziti_connection conn;
        // move all ids to a list
        model_list ids = {0};
        MODEL_MAP_FOR(it, ztx->waiting_connections) {
            model_list_append(&ids, model_map_it_value(it));
        }

        model_map_clear(&ztx->waiting_connections, NULL);

        model_list_iter id_it = model_list_iterator(&ids);
        while(id_it != NULL) {
            conn_id = (uint32_t)(uintptr_t)model_list_it_element(id_it);
            conn = model_map_getl(&ztx->connections, (long)conn_id);
            if (conn != NULL) {
                process_connect(conn, NULL);
            }
            id_it = model_list_it_remove(id_it);
        }

        MODEL_MAP_FOREACH(conn_id, conn, &ztx->connections) {
            if (conn->type == Server) {
                conn_update_bindings(conn, false);
            }
        }

        ziti_send_posture_er(ztx, ch);
    }
}

static void ztx_work_async(ziti_context ztx) {
    ztx_work_q work;
    STAILQ_INIT(&work);

    struct ztx_work_s *w;
    work = ztx->w_queue;
    STAILQ_INIT(&ztx->w_queue);

    while (!STAILQ_EMPTY(&work)) {
        w = STAILQ_FIRST(&work);
        STAILQ_REMOVE_HEAD(&work, _next);

        w->w(ztx, w->w_data);

        free(w);
    }
}

void ziti_queue_work(ziti_context ztx, ztx_work_f w, void *data) {
    NEWP(wrk, struct ztx_work_s);
    wrk->w = w;
    wrk->w_data = data;

    STAILQ_INSERT_TAIL(&ztx->w_queue, wrk, _next);
}

int ziti_context_init(ziti_context *ztx, const ziti_config *config) {
    if (config == NULL ||
            (config->controller_url == NULL &&
             model_list_size(&config->controllers) == 0)
            ) {
        ZITI_LOG(ERROR, "config or controller/tls has to be set");
        return ZITI_INVALID_CONFIG;
    }

    ziti_context ctx = calloc(1, sizeof(*ctx));
    ctx->id = ++ztx_seq;

    const char *cfg_ca = config->id.ca;
    if (cfg_ca == NULL) {
        ZITI_LOG(WARN, "config is missing CA bundle");
        cfg_ca = "";
    }

    if (strncmp(cfg_ca, "file://", strlen("file://")) == 0) {
        struct tlsuv_url_s url;
        if (tlsuv_parse_url(&url, cfg_ca) != 0) {
            ZITI_LOG(ERROR, "invalid CA bundle reference[]");
            return ZITI_INVALID_CONFIG;
        }

        char *ca = NULL;
        size_t ca_len;
        int rc = load_file(url.path, url.path_len, &ca, &ca_len);
        if (rc == 0) {
            FREE(ctx->config.id.ca);
            ctx->config.id.ca = ca;
        }
    } else {
        ctx->config.id.ca = strdup(cfg_ca);
    }

    if (config->cfg_source) {
        ctx->config.cfg_source = strdup(config->cfg_source);
    }
    const char *url;
    if (config->controller_url) {
        ctx->config.controller_url = strdup(config->controller_url);
    }

    bool found = ctx->config.controller_url == NULL;
    MODEL_LIST_FOREACH(url, (config->controllers)) {
        model_list_append(&ctx->config.controllers, strdup(url));
        found = found || strncmp(ctx->config.controller_url, url, strlen(ctx->config.controller_url)) == 0;
    }
    if (!found) {
        model_list_append(&ctx->config.controllers, strdup(ctx->config.controller_url));
    }

    if (config->id.key) ctx->config.id.key = strdup(config->id.key);
    if (config->id.cert) ctx->config.id.cert = strdup(config->id.cert);

    ctx->opts = default_ziti_options;
    STAILQ_INIT(&ctx->w_queue);


    *ztx = ctx;
    return ZITI_OK;
}

int ziti_context_set_options(ziti_context ztx, const ziti_options *options) {
    if (options == NULL) {
        ztx->opts = default_ziti_options;
    } else {
#define copy_opt(f) if (options->f != 0) ztx->opts.f = options->f

        copy_opt(e2ee_mode);
        copy_opt(disabled);
        copy_opt(config_types);
        copy_opt(refresh_interval);
        copy_opt(metrics_type);
        copy_opt(api_page_size);
        copy_opt(event_cb);
        copy_opt(events);
        copy_opt(app_ctx);
        copy_opt(pq_domain_cb);
        copy_opt(pq_mac_cb);
        copy_opt(pq_os_cb);
        copy_opt(pq_process_cb);
        copy_opt(cert_extension_window);
        copy_opt(enroll_mode);

#undef copy_opt
    }
    return ZITI_OK;
}

int ziti_context_run(ziti_context ztx, uv_loop_t *loop) {
    if (ztx->loop) {
        return ZITI_INVALID_STATE;
    }

    ztx->loop = loop;
    ztx->ctrl_status = ZITI_WTF;

    uv_timer_init(loop, &ztx->deadline_timer);
    ztx->deadline_timer.data = ztx;

    uv_prepare_init(loop, &ztx->prepper);
    ztx->prepper.data = ztx;
    uv_prepare_start(&ztx->prepper, ztx_prepare);

    ziti_queue_work(ztx, ziti_init_async, NULL);

    return ZITI_OK;
}

int ziti_refresh(ziti_context ztx) {
    if (!ztx->enabled) return ZITI_DISABLED;

    // the requests of a refresh need the api session, and their callbacks schedule the next one
    if (ztx->auth_state != ZitiAuthStateFullyAuthenticated) {
        ZTX_LOG(DEBUG, "application requested service refresh, but the context is not fully authenticated");
        return ZITI_INVALID_STATE;
    }

    ZTX_LOG(DEBUG, "application requested service refresh");
    ziti_services_refresh(ztx, true);
    return ZITI_OK;
}


static void pre_auth_retry(void *data) {
    ziti_context ztx = data;
    if (ztx->enabled) {
        ziti_re_auth(ztx);
    }
}

// where the OIDC client goes when it cannot reach its controller: another controller of the cluster that serves OIDC,
// if there is one
static const char *ztx_next_auth_url(void *ctx, const char *current) {
    ziti_context ztx = ctx;
    ziti_controller *ctrl = ztx_get_controller(ztx);

    // A lone controller is the one the client is on, and its address cannot say so when the controller names its OIDC
    // API at another origin: there is nowhere to go, and the client keeps retrying where it is.
    if (model_map_size(&ctrl->endpoints) < 2) {
        return NULL;
    }
    return ziti_ctrl_next_ep(ctrl, current, ZITI_CTRL_API_OIDC);
}

// Only the client of a controller that advertises HA has other controllers to go to. Done when the client is created and
// after each login, so a controller that is upgraded to HA while the context runs gets it too.
static void ztx_set_auth_failover(ziti_context ztx) {
    if (ztx->auth_method == NULL || ztx->auth_method->set_failover == NULL) {
        return;
    }
    if (!ziti_ctrl_has_capability(&ztx->ctrl, ziti_ctrl_cap_HA_CONTROLLER)) {
        return;
    }
    ztx->auth_method->set_failover(ztx->auth_method, ztx_next_auth_url, ztx);
}

// where a controller serves the edge client API (v1) when it does not say
#define EDGE_CLIENT_API_PATH "/edge/client/v1"

static void version_pre_auth_cb(const ziti_ctrl_version *version, const ziti_error *err, void *ctx) {
    ziti_context ztx = ctx;
    ztx->pre_auth_pending = false;
    if (err) {
        ZTX_LOG(WARN, "failed to get controller version: %s/%s", err->code, err->message);
        ztx_set_deadline(ztx, 5000, &ztx->refresh_deadline, pre_auth_retry, ztx);
        return;
    }
    ZTX_LOG(INFO, "connected to controller %s version %s(%s %s)",
            ztx_controller(ztx), version->version, version->revision, version->build_date);

    bool use_oidc = ziti_ctrl_has_capability(&ztx->ctrl, ziti_ctrl_caps.OIDC_AUTH);
    api_path *oidc_path = model_map_get(&version->api_versions->oidc, "v1");
    if (use_oidc && oidc_path == NULL) {
        ZTX_LOG(WARN, "controller reported OIDC_AUTH capability without OIDC API version");
        use_oidc = false;
    }
    // legacy logs in at the path of the edge client API, where the context reached the controller, as the controller
    // client does: the address the controller advertises may be one the context cannot reach (NAT, a port mapping, a
    // load balancer). A controller that reports no path serves the API at the standard one
    const api_path *edge_path = version->api_versions ? model_map_get(&version->api_versions->edge, "v1") : NULL;
    model_string ctrl_url[] = {ziti_get_controller(ztx), NULL};
    api_path legacy_path = {
            .path = edge_path && edge_path->path ? edge_path->path : EDGE_CLIENT_API_PATH,
            .base_urls = ctrl_url,
    };

    ZTX_LOG(INFO, "using %s authentication method", use_oidc ? "OIDC" : "Legacy");
    enum AuthenticationMethod m = use_oidc ? OIDC : LEGACY;
    if (ztx->auth_method && ztx->auth_method->kind != m) {
        ZTX_LOG(INFO, "current auth method does not match controller, switching to %s method",
                use_oidc ? "OIDC" : "LEGACY");
        ztx_clear_creds(ztx); // the session cert goes with the method that made it
        ztx->auth_method->stop(ztx->auth_method);
        ztx->auth_method->free(ztx->auth_method);
        ztx->auth_method = NULL;
    }

    // make sure ziti_ctrl client is configured for correct auth
    ziti_ctrl_set_legacy(ztx_get_controller(ztx), !use_oidc);

    if (!ztx->auth_method) {
        // id.ca may be a ref ("pem:..."/"file:...") for identities enrolled by
        // other tools (e.g. the Go CLI). Resolve it the same way load_tls() does,
        // otherwise tlsuv treats the "pem:" prefix as PEM and drops the first
        // certificate, leaving the method with an empty trust store.
        const char *auth_ca = NULL;
        parse_ref(ztx->config.id.ca, &auth_ca);
        if (use_oidc) {
            const char *oidc_ca = auth_ca;
            if (oidc_ca == NULL) {
                oidc_ca = "";
            }
            ztx->auth_method = new_oidc_auth(ztx->loop, oidc_path, oidc_ca, &ztx->id_creds);
            if (ztx->auth_method == NULL) {
                // retrying cannot help: the CA is the same one every time
                ZTX_LOG(ERROR, "failed to create OIDC authentication method");
                update_ctrl_status(ztx, ZITI_INVALID_CONFIG, ziti_errorstr(ZITI_INVALID_CONFIG));
                return;
            }
            ztx_set_auth_failover(ztx);
        } else {
            ztx->auth_method = new_legacy_auth(ztx->loop, &legacy_path, auth_ca, &ztx->id_creds);
            if (ztx->auth_method == NULL) {
                // retrying cannot help: the CA is the same one every time
                ZTX_LOG(ERROR, "failed to create legacy authentication method");
                update_ctrl_status(ztx, ZITI_INVALID_CONFIG, ziti_errorstr(ZITI_INVALID_CONFIG));
                return;
            }
        }

        // can't start authentication without credentials
        // it will get started once we get external token
        if (ztx->ext_auth == NULL && ztx->id_creds.key == NULL) {
            ZTX_LOG(DEBUG, "no credentials available, starting external auth");
            ztx_init_external_auth(ztx, NULL, false);
            return;
        }
        ztx->auth_method->start(ztx->auth_method, ztx_auth_state_cb, ztx);

    } else if (ztx->auth_method->set_endpoint) {
        // the endpoint may have changed
        ztx->auth_method->set_endpoint(ztx->auth_method, use_oidc ? oidc_path : &legacy_path);
        if (use_oidc) {
            // force refresh with the new endpoint
            int rc = ztx->auth_method->force_refresh(ztx->auth_method);
            // UV_EAGAIN: no login to refresh yet; the external login, or the configuration set_endpoint started, starts it
            if (rc != 0 && rc != UV_EAGAIN) {
                ZTX_LOG(WARN, "forced session refresh did not start: %d/%s", rc, uv_strerror(rc));
            }
        }
    }

    if (ztx->ext_auth) {
        ext_oidc_client_refresh(ztx->ext_auth);
    }
    if (ztx->ext_auth2) {
        ext_oidc_client_refresh(ztx->ext_auth2);
    }
}

void ztx_auth_state_cb(void *ctx, ziti_auth_state state, const void *data) {
    ziti_context ztx = ctx;

    if (state == ZitiAuthStatePartiallyAuthenticated || state == ZitiAuthStateFullyAuthenticated) {
        // the controller and its auth provider answered: nothing to retry, and the next failure starts over
        ztx->auth_retries = 0;
        if (ztx->refresh_deadline.expire_cb == pre_auth_retry) {
            clear_deadline(&ztx->refresh_deadline);
        }
    }

    bool success = false;
    const char *message = NULL;
    switch (state) {
        case ZitiAuthStateUnauthenticated: {
            const ziti_error *err = data;
            ztx_set_unauthenticated(ztx, err);
            // HA/OIDC controllers surface a JWT rejection as Unauthenticated
            // (legacy uses Impossible). finalize is a no-op when no callback
            // is pending, so this is safe for normal session-expiry paths too.
            message = err && err->message ? err->message : "controller rejected token";
            break;
        }
        case ZitiAuthStateAuthStarted:
            ztx_set_auth_started(ztx);
            break;
        case ZitiAuthStatePartiallyAuthenticated: {
            // the auth method reports a login of its own (the wait for the secondary token goes
            // straight to ztx_set_partially_authenticated): that wait is over, and the session token it had with it
            ztx->awaiting_secondary = false;
            ztx_set_partially_authenticated(ztx, data);
            // external token accepted but needs user needs to finish via app (TOTP, etc)
            success = true;
            message = "partially authenticated";
            break;
        }
        case ZitiAuthStateFullyAuthenticated: {
            // data is what the authentication produced; the token is what the paths below work with
            const char *token = zt_credentials_token(data);
            assert(token);
            // the cert to present with the token: the X509 credential of the chain, which stays the method's
            ztx_present_chain(ztx, data);
            if (ztx->awaiting_secondary && ztx->auth_state == ZitiAuthStatePartiallyAuthenticated) {
                // The auth method refreshed the api session while the context waits for the secondary external login
                // (the controller does not ask for the token on a refresh). The wait goes on: the app has been asked
                // for the login already, and the token the controller turned down is all the context has.
                // The refreshed session token is the one the wait ends with.
                ZTX_LOG(DEBUG, "api session refreshed while waiting for the secondary external login");
                cstr_assign(&ztx->session_token, token);
                state = ztx->auth_state;
                break;
            }
            if (secondary_token_expired(ztx)) {
                ZTX_LOG(WARN, "token of the secondary external signer has expired");
                ztx_wait_for_secondary(ztx, token, ztx->ext_auth2->signer_cfg.id);
                // the app can answer the event that asks for the login from inside it, which completes the
                // authentication before this returns
                state = ztx->auth_state;
                if (state == ZitiAuthStatePartiallyAuthenticated) {
                    message = "partially authenticated";
                }
            } else {
                ztx_set_fully_authenticated(ztx, token);
            }
            success = true;
            break;
        }
        case ZitiAuthImpossibleToAuthenticate: {
            const ziti_error *err = data;
            ztx_set_impossible_to_authenticate(ztx, err);
            message = err && err->message ? err->message : "controller rejected token";
            break;
        }
    }

    // note: only one can be pending at the same time
    // finalize is no-op for the one not pending
    if (success || message != NULL) {
        ext_oidc_client_finalize(ztx->ext_auth, success, message);
        ext_oidc_client_finalize(ztx->ext_auth2, success, message);
    }

    assert(ztx->auth_state == state);
}

ziti_channel_t * ztx_get_channel(ziti_context ztx, const ziti_edge_router *er) {
    assert(ztx);
    assert(er);

    ziti_channel_t *ch = (ziti_channel_t *) model_map_get(&ztx->channels, er->name);
    if (ch == NULL) {
        ziti_channel_connect(ztx, er);
    }
    return ch;
}

// The controller wants the identity cert on the extension of it and on its verification, and refuses them with the
// session pair that the client of the controller presents (see cert_ext_client.h): they go out on a client of their own,
// whose TLS context has the identity cert, from the first request to the end of the verification. It is for the
// authenticator that is extended.
static bool ztx_open_cert_ext_client(ziti_context ztx, const char *authenticator_id) {
    tls_context *tls = NULL;
    if (load_tls(&ztx->config, &tls, NULL) != ZITI_OK) {
        ZTX_LOG(WARN, "failed to create the TLS context for the extension of the identity certificate");
        return false;
    }
    // the key and the cert are borrowed, as the other contexts have them
    if (tls->set_own_cert(tls, ztx->id_creds.key, ztx->id_creds.cert) != 0 ||
        cert_ext_client_open(ztx_get_controller(ztx), tls, authenticator_id, &ztx->cert_ext_client) != ZITI_OK) {
        ZTX_LOG(WARN, "failed to set up the client for the extension of the identity certificate");
        tls->free_ctx(tls);
        return false;
    }
    return true;
}

// the client is gone from the context before it is closed: the requests it fails call back, and may get here again
static void ztx_close_cert_ext_client(ziti_context ztx) {
    cert_ext_client_t *clt = ztx->cert_ext_client;
    ztx->cert_ext_client = NULL;
    cert_ext_client_close(clt);
}

struct cert_ext_req {
    ziti_context ztx;
    ziti_extend_cert_authenticator_resp *cert_resp;
    tlsuv_certificate_t new_cert;
};

static void cert_verify_cb(void *r, const ziti_error *err, void *ctx) {
    struct cert_ext_req *req = ctx;
    ziti_context ztx = req->ztx;

    // the verification is the last request, and the identity cert is replaced below
    ztx_close_cert_ext_client(ztx);
    if (err) {
        ZTX_LOG(ERROR, "failed to verify extended identity certificate: %s", err->message);
        goto done;
    }

    if (ztx_set_identity_cert(ztx, ztx->id_creds.key, req->new_cert) != 0) {
        ZTX_LOG(ERROR, "extended certificate did not match key");
        goto done;
    }

    struct tm exp;
    req->new_cert->get_expiration(req->new_cert, &exp);

    ZTX_LOG(INFO, "successfully verified extended cert. good until %04d-%02d-%02d %02d:%02d",
            1900 + exp.tm_year, exp.tm_mon + 1, exp.tm_mday, exp.tm_hour, exp.tm_min);
    // the contexts have the new cert (ztx_set_identity_cert), nothing holds the one it replaces
    tlsuv_certificate_t old_cert = ztx->id_creds.cert;
    ztx->id_creds.cert = req->new_cert;
    req->new_cert = NULL;
    if (old_cert) old_cert->free(old_cert);

    FREE(ztx->config.id.ca);
    FREE(ztx->config.id.cert);
    ztx->config.id.ca = req->cert_resp->cas_pem;
    ztx->config.id.cert = req->cert_resp->client_cert_pem;
    req->cert_resp->cas_pem = NULL;
    req->cert_resp->client_cert_pem = NULL;

    ztx_config_update(ztx);

    done:
    if (req->new_cert) req->new_cert->free(req->new_cert);
    free_ziti_extend_cert_authenticator_resp_ptr(req->cert_resp);
    free(req);
}

static void cert_extend_cb(ziti_extend_cert_authenticator_resp *resp, const ziti_error *err, void *ctx) {
    struct cert_ext_req *req = ctx;
    ziti_context ztx = req->ztx;
    if (err) {
        ZTX_LOG(ERROR, "failed to extend identity certificate: %s", err->message);
        ztx_close_cert_ext_client(ztx);
        free(req);
        return;
    }

    assert(resp);
    if (ztx->tlsCtx->load_cert(&req->new_cert, resp->client_cert_pem, strlen(resp->client_cert_pem)) != 0) {
        ZTX_LOG(ERROR, "failed to parse new certificate");
        ztx_close_cert_ext_client(ztx);
        free_ziti_extend_cert_authenticator_resp_ptr(resp);
        free(req);
        return;
    }

    ZTX_LOG(INFO, "successfully generated extended cert");
    req->cert_resp = resp;
    cert_ext_client_verify(ztx->cert_ext_client, resp->client_cert_pem, cert_verify_cb, req);

}

static void ztx_check_cert_extension(ziti_context ztx, const ziti_api_session *api_sess) {
    char *csr = NULL;
    size_t len = 0;

    if (ztx->id_creds.cert == NULL) {
        goto done;
    }

    // it is a 3rd party cert, no need for the rest of checks
    if (!api_sess->is_cert_extendable) {
        ZTX_LOG(DEBUG, "identity certificate is not renewable");
        goto done;
    }

    if (api_sess->cert_extend_requested || api_sess->key_roll_requested) {
        ZTX_LOG(INFO, "controller requested certificate renewal (%s key roll)",
                api_sess->key_roll_requested ? "with" : "without");
        goto extend;
    }

    if (api_sess->is_cert_improper) {
        ZTX_LOG(INFO, "controller reported certificate chain as incomplete");
        goto extend;
    }

    // check if identity cert is expiring or expired
    if (ztx->opts.cert_extension_window > 0) {
        struct tm exp;
        ztx->id_creds.cert->get_expiration(ztx->id_creds.cert, &exp);
        time_t now = time(0);
        time_t exptime = mktime(&exp);

        bool renew = exptime - now < ztx->opts.cert_extension_window * ONE_DAY;
        if (!renew) {
            goto done;
        }
        ZTX_LOG(INFO, "renewing identity certificate exp[%04d-%02d-%02d %02d:%02d]",
                1900 + exp.tm_year, exp.tm_mon + 1, exp.tm_mday, exp.tm_hour, exp.tm_min);
    } else {
        ZTX_LOG(DEBUG, "app is not requiring expiration check");
        goto done;
    }

extend:

    if ((ztx->opts.events & ZitiConfigEvent) == 0) {
        ZTX_LOG(WARN, "identity certificate needs to be renewed "
                      "but application is not handling ZitiConfigEvent");
        goto done;
    }

    if (api_sess->key_roll_requested) {
        ZTX_LOG(WARN, "key roll requested, but not yet supported");
    }

    // its client is open from the request to the end of the verification: the one that is on its way is not asked twice
    if (ztx->cert_ext_client != NULL) {
        ZTX_LOG(DEBUG, "the identity certificate is being extended already");
        goto done;
    }

    if (ztx->tlsCtx->generate_csr_to_pem(ztx->id_creds.key, &csr, &len, "O", "OpenZiti",
                                         "DC", ztx->config.controller_url,
                                         "CN", api_sess->identity_id,
                                         NULL) != 0) {
        ZTX_LOG(WARN, "failed to generate certificate request");
        goto done;
    }

    if (!ztx_open_cert_ext_client(ztx, api_sess->authenticator_id)) {
        goto done;
    }

    NEWP(ext_req, struct cert_ext_req);
    ext_req->ztx = ztx;

    api_sess = NULL;
    cert_ext_client_extend(ztx->cert_ext_client, csr, cert_extend_cb, ext_req);

done:
    free(csr);
}

static void api_session_retry(void *data) {
    ziti_context ztx = data;
    if (ztx->enabled) {
        ziti_ctrl_current_api_session(ztx_get_controller(ztx), api_session_cb, ztx);
    }
}

static void api_session_cb(ziti_api_session *api_sess, const ziti_error *err, void *ctx) {
    ziti_context ztx = ctx;
    if (err) {
        if (err->err != ZITI_DISABLED) {
            ZTX_LOG(ERROR, "failed to get api session: %s/%s", err->code, err->message);
            // this is a one-shot post-auth fetch with no periodic counterpart
            // (unlike update_identity_data/edge_routers_cb/services, which get
            // retried by the recurring services-refresh timer): without an
            // explicit retry here, a single transient failure leaves
            // ztx->session permanently NULL for the life of the context.
            // Guarded on ztx->enabled - see the matching comment in
            // ca_bundle_cb for why: a failure delivered mid-teardown must
            // not re-arm a deadline nothing will ever clear again.
            if (ztx->enabled) {
                ztx_set_deadline(ztx, 5000, &ztx->api_session_deadline, api_session_retry, ztx);
            }
        }
        return;
    }

    if (api_sess) {
        bool changed = ztx->session == NULL || strcmp(api_sess->id, ztx->session->id) != 0;
        if (changed) {
            model_map_clear(&ztx->sessions, (_free_f)free_ziti_session_ptr);
        }
        ztx_check_cert_extension(ztx, api_sess);

        free_ziti_api_session_ptr(ztx->session);
        ztx->session = api_sess;

        // a code that the login took before it had this api session is the code of it
        bool code_given = ztx_posture_mfa_code_session_installed(ztx);
        if (changed) {
            // the first look at the posture data comes right after full authentication, before this session is known,
            // and sends nothing: a TOTP token that is already there must not wait for the next one
            ztx_posture_send_all(ztx);
            // and the TOTP token of the session that is gone is no code of this one
            ztx_posture_notify_mfa(ztx);
        } else if (code_given) {
            ztx_posture_notify_mfa(ztx);
        }

        if (ztx->id_creds.cert == NULL && (changed || ztx->session_creds.cert == NULL)) {
            ztx_request_session_cert(ztx);
        }

        ziti_services_refresh(ztx, true);
    }

}
