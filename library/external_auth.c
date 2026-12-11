// Copyright (c) 2026.  NetFoundry Inc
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

#include "ext_oidc.h"
#include "zt_internal.h"
#include <assert.h>
#include <inttypes.h>
#include <ziti/ziti_events.h>

static void ext_token_cb(ext_oidc_client_t *oidc, enum ext_oidc_status status, const void *data);
static void apply_auth_params(ziti_context ztx, ext_oidc_client_t *clt);

static void ext_auth_send_event(ext_oidc_client_t *oidc) {
    ziti_context ztx = oidc->data;
    ziti_event_t ev = {
            .type = ZitiAuthEvent,
    };
    ev.auth = (struct ziti_auth_event){
        .action = ziti_auth_login_external,
        .type = "oidc",
        .detail = oidc->http.host,
    };
    ziti_send_event(ztx, &ev);
}

static void ext_signers_cb(ziti_context ztx, int status, ziti_jwt_signer_array signers, void *ctx) {

    if (status != ZITI_OK) {
        ZTX_LOG(WARN, "failed to get external signers: %s", ziti_errorstr(status));
        return;
    }

    ziti_event_t ev = {
            .type = ZitiAuthEvent,
            .auth = (struct ziti_auth_event){
                    .action = ziti_auth_select_external,
                    .type = "oidc",
                    .providers = signers,
            },
    };
    ziti_send_event(ztx, &ev);
}

int ztx_init_external_auth(ziti_context ztx, const ziti_jwt_signer *oidc_cfg, bool secondary) {

    if (oidc_cfg != NULL) {
        ext_oidc_client_t *oidc = secondary ? ztx->ext_auth2 : ztx->ext_auth;
        if (oidc && strcmp(oidc->signer_cfg.id, oidc_cfg->id) != 0) {
            ext_oidc_client_close(oidc, (ext_oidc_close_cb)free);
            oidc = NULL;
            if (secondary) ztx->ext_auth2 = NULL;
            else ztx->ext_auth = NULL;
        }

        if (oidc == NULL) {
            oidc = calloc(1, sizeof(*oidc));
            int rc = ext_oidc_client_init(ztx->loop, oidc, oidc_cfg);
            if (rc != ZITI_OK) {
                free(oidc);
                ZTX_LOG(ERROR, "failed to initialize OIDC client: %s", ziti_errorstr(rc));
                return rc;
            }
            oidc->data = ztx;
            apply_auth_params(ztx, oidc);
        }

        if (secondary) {
            ztx->ext_auth2 = oidc;
        } else {
            ztx->ext_auth = oidc;
        }
        ext_auth_send_event(oidc);

        return 0;
    }

    return ziti_get_ext_jwt_signers(ztx, ext_signers_cb, ztx);
}

void ztx_dump_external_auth(ziti_context ztx, int (*printer)(void *arg, const char *fmt, ...), void *ctx) {

    struct ex_auth_info {
        const char *name;
        ext_oidc_client_t *oidc;
    } infos[] = {
        {
            .name = "primary",
            .oidc = ztx->ext_auth,
        },
        {
            .name = "secondary",
            .oidc = ztx->ext_auth2,
        }
    };

    for (int i = 0; i < sizeof(infos)/sizeof(infos[0]); i++) {
        ext_oidc_client_t *ea = infos[i].oidc;
        if (ea == NULL) {
            continue;
        }

        printer(ctx, "ext auth client[%s]: name[%s]\n", infos[i].name, cstr_str(&ea->name));
        printer(ctx, "\tclient_id[%s]\n", ea->signer_cfg.client_id ? ea->signer_cfg.client_id : "");
        printer(ctx, "\tprovider[%s]\n", ea->signer_cfg.provider_url ? ea->signer_cfg.provider_url : "");
        if (ea->signer_cfg.audience) {
            printer(ctx, "\taudience[%s]\n", ea->signer_cfg.audience);
        }
        if (!cstr_is_empty(&ea->current.issuer)) {
            printer(ctx, "\taccess_token: issuer[%s] expiration[%" PRId64 "]\n",
                    cstr_str(&ea->current.issuer), ea->current.expiration);
        }
        if (!cstr_is_empty(&ea->refresh_token.issuer)) {
            printer(ctx, "\trefresh_token_issuer[%s] expiration[%" PRId64 "]\n",
                    cstr_str(&ea->refresh_token.issuer), ea->refresh_token.expiration);
        }
        printer(ctx, "\trefresh_failures[%d]\n", ea->refresh_failures);
        if (ea->timer && uv_is_active((uv_handle_t*)ea->timer)) {
            printer(ctx, "\trefresh in %" PRIi64 "s\n", uv_timer_get_due_in(ea->timer) / 1000);
        }
    }
}

static void internal_link_cb(ext_oidc_client_t *oidc, const char *url, void *ctx) {
    ziti_context ztx = oidc->data;
    ZITI_LOG(INFO, "received link request: %s", url);
    if (ztx->ext_launch_cb) {
        ztx->ext_launch_cb(ztx, url, ztx->ext_launch_ctx);
    }
    ztx->ext_launch_cb = NULL;
    ztx->ext_launch_ctx = NULL;
}

static void ext_token_cb(ext_oidc_client_t *oidc, enum ext_oidc_status status, const void *data) {
    ziti_context ztx = oidc->data;
    enum ziti_auth_action action = ziti_auth_login_external;
    const char *err = NULL;
    switch (status) {
        case EXT_OIDC_TOKEN_OK: {
            int rc = ziti_ext_auth_token(ztx, (const char*)data);
            if (rc != ZITI_OK) {
                // the token is turned down (it has expired, or is not a JWT) and nothing will tell the browser
                // that is waiting for the verdict
                ZTX_LOG(WARN, "external token rejected: %s", ziti_errorstr(rc));
                ext_oidc_client_finalize(oidc, false, ziti_errorstr(rc));
            }
            return;
        }
        case EXT_OIDC_CONFIG_FAILED: {
            err = (const char*)data;
            action = ziti_auth_cannot_continue;
            ZTX_LOG(WARN, "failed to configure external signer: %s", err);
            break;
        }
        case EXT_OIDC_RESTART: {
            action = ziti_auth_login_external;
            break;
        }
        case EXT_OIDC_TOKEN_FAILED: {
            action = ziti_auth_cannot_continue;
            err = data;
            ZTX_LOG(WARN, "failed to get external authentication token: %d/%s", status, err);
        }
    }

    // The configuration is only fetched for a login that the application started (ziti_ext_auth): it is waiting
    // for the url, and hears about the failure even if the context is authenticated already.
    if (status == EXT_OIDC_CONFIG_FAILED || ztx->auth_state != ZitiAuthStateFullyAuthenticated) {
        ziti_event_t ev = {
            .type = ZitiAuthEvent,
            .auth = {
                .type = ziti_auth_query_types.name(ziti_auth_query_type_EXT_JWT),
                .action = action,
                .error = err,
                .detail = oidc->signer_cfg.name,
            }};
        ziti_send_event(ztx, &ev);
    }
}

static void free_auth_params(tlsuv_http_pair **params, int *count) {
    for (int i = 0; i < *count; i++) {
        free((void *)(*params)[i].name);
        free((void *)(*params)[i].value);
    }
    free(*params);
    *params = NULL;
    *count = 0;
}

// replace the authorize parameters of an OIDC client with a copy of the context parameters
static void apply_auth_params(ziti_context ztx, ext_oidc_client_t *clt) {
    if (clt == NULL) {
        return;
    }
    free_auth_params(&clt->auth_params, &clt->auth_params_count);
    if (ztx->ext_auth_params_count == 0) {
        return;
    }
    clt->auth_params = calloc(ztx->ext_auth_params_count, sizeof(tlsuv_http_pair));
    for (int i = 0; i < ztx->ext_auth_params_count; i++) {
        clt->auth_params[i].name = strdup(ztx->ext_auth_params[i].name);
        clt->auth_params[i].value = strdup(ztx->ext_auth_params[i].value);
    }
    clt->auth_params_count = ztx->ext_auth_params_count;
}

void ztx_free_ext_auth_params(ziti_context ztx) {
    free_auth_params(&ztx->ext_auth_params, &ztx->ext_auth_params_count);
}

extern int ziti_ext_auth_set_params(ziti_context ztx, const ziti_auth_query_param *params, int count) {
    ztx_free_ext_auth_params(ztx);

    if (params != NULL && count > 0) {
        // copy params, skip entries with NULL name or value
        ztx->ext_auth_params = calloc(count, sizeof(tlsuv_http_pair));
        int ci = 0;
        for (int i = 0; i < count; i++) {
            if (params[i].name && params[i].value) {
                ztx->ext_auth_params[ci].name = strdup(params[i].name);
                ztx->ext_auth_params[ci].value = strdup(params[i].value);
                ci++;
            }
        }
        ztx->ext_auth_params_count = ci;
    }

    apply_auth_params(ztx, ztx->ext_auth);
    apply_auth_params(ztx, ztx->ext_auth2);
    return ZITI_OK;
}

// The sign-in that enrolls the identity describes the device to the signer, unless the app set params of its own.
// An enrollment service acting as the signer, such as ZDAS, names the new device from it. ZDAS refuses the whole
// sign-in for a device_name over 255 characters or with a ':', so such a hostname goes as `hostname` only, like an
// empty one or `localhost`. The device_name leaves out a `.local` (mDNS) or `.localdomain` (placeholder) suffix,
// which is not part of the machine's name; `hostname` goes as it is.
static void ext_auth_add_device_info(ziti_context ztx) {
    if (ztx->ext_auth == NULL || ztx->ext_auth->auth_params != NULL ||
        ztx->identity_data != NULL || ztx->id_creds.cert != NULL ||
        (ztx->opts.enroll_mode != ziti_enroll_cert && ztx->opts.enroll_mode != ziti_enroll_token)) {
        return;
    }

    const ziti_env_info *env = get_env_info();
    const char *host = env->hostname && *env->hostname ? env->hostname : NULL;

    char device_name[256]; // 255 characters, the most ZDAS takes, and the NUL
    bool host_names_device = false;
    if (host) {
        static const char *const local_suffixes[] = {".local", ".localdomain"};
        size_t len = strlen(host);
        for (size_t i = 0; i < sizeof(local_suffixes) / sizeof(local_suffixes[0]); i++) {
            size_t suffix_len = strlen(local_suffixes[i]);
            if (len > suffix_len && strcasecmp(host + len - suffix_len, local_suffixes[i]) == 0) {
                len -= suffix_len;
                break;
            }
        }
        if (len < sizeof(device_name)) {
            memcpy(device_name, host, len);
            device_name[len] = '\0';
            host_names_device = strchr(device_name, ':') == NULL && strcasecmp(device_name, "localhost") != 0;
        }
    }

    ziti_auth_query_param params[] = {
            {"device_name", host_names_device ? device_name : NULL},
            {"hostname",    host},
            {"os",          env->os},
            {"os_release",  env->os_release},
            {"os_version",  env->os_version},
            {"arch",        env->arch},
    };
    ziti_ext_auth_set_params(ztx, params, sizeof(params) / sizeof(params[0]));
}

extern int ziti_ext_auth(ziti_context ztx,
                         void (*ziti_ext_launch)(ziti_context, const char*, void *), void *ctx) {
    if (ztx->ext_auth == NULL && ztx->ext_auth2 == NULL) {
        return ZITI_INVALID_STATE;
    }
    if (ziti_ext_launch == NULL) {
        return ZITI_INVALID_STATE;
    }

    ext_auth_add_device_info(ztx);

    ztx->ext_launch_cb = ziti_ext_launch;
    ztx->ext_launch_ctx = ctx;
    // it is very unlikely that there are both primary and secondary external signers
    if (ztx->ext_auth2 == NULL) {
        ext_oidc_client_set_link_cb(ztx->ext_auth, internal_link_cb, NULL);
        ext_oidc_client_start(ztx->ext_auth, ext_token_cb);
        return ZITI_OK;
    }

    if (ztx->ext_auth == NULL) {
        ext_oidc_client_set_link_cb(ztx->ext_auth2, internal_link_cb, NULL);
        ext_oidc_client_start(ztx->ext_auth2, ext_token_cb);
        return ZITI_OK;
    }

    // both present, call the one with lower expiration
    int64_t exp1 = ztx->ext_auth->current.expiration;
    int64_t exp2 = ztx->ext_auth2->current.expiration;
    if (exp1 < exp2) {
        ext_oidc_client_set_link_cb(ztx->ext_auth, internal_link_cb, NULL);
        ext_oidc_client_start(ztx->ext_auth, ext_token_cb);
    } else {
        ext_oidc_client_set_link_cb(ztx->ext_auth2, internal_link_cb, NULL);
        ext_oidc_client_start(ztx->ext_auth2, ext_token_cb);
    }

    return ZITI_OK;
}

// the enrollment cannot continue: the browser gets the error page, the app gets the event.
// `code` is the controller's error code, NULL when the failure is not one of its.
static void ztx_enroll_failed(ziti_context ztx, const char *message, const char *code) {
    if (ztx->ext_auth) {
        ext_oidc_client_finalize(ztx->ext_auth, false, message);
    }
    ziti_send_event(ztx, &(ziti_event_t){
            .type = ZitiAuthEvent,
            .auth = {
                    .action = ziti_auth_cannot_continue,
                    .type = "enrollment",
                    .error = message,
                    .error_code = code,
            },
    });
}

static void ztx_on_token_enroll(ziti_enrollment_cert_resp *cert_resp, const ziti_error *error, void *ctx) {
    ziti_context ztx = ctx;
    assert(ztx->auth_method);

    if (error) {
        ZTX_LOG(WARN, "enrollment failed: %s", error->message);
        ztx_enroll_failed(ztx, error->message, error->code);
        if (cert_resp) { free_ziti_enrollment_cert_resp_ptr(cert_resp); }
        return;
    }

    ZTX_LOG(DEBUG, "enroll response: cert_resp=%p cert_pem=%s cas_pem=%s",
            (void*)cert_resp,
            cert_resp ? (cert_resp->client_cert_pem ? "present" : "NULL") : "N/A",
            cert_resp ? (cert_resp->cas_pem ? "present" : "NULL") : "N/A");

    if (cert_resp && cert_resp->client_cert_pem) {
        ZTX_LOG(INFO, "received client certificate from enrollToCert");

        // The certificate has to work before it is stored: a config the app saves with one that does not is one that
        // cannot start, and the channels would connect with no client identity and be refused, with no event.
        // It goes on the controller TLS context, the router channels and the e2ee contexts, which have their own.
        int rc = ztx->tlsCtx->load_cert(&ztx->id_creds.cert,
                                        cert_resp->client_cert_pem,
                                        strlen(cert_resp->client_cert_pem));
        if (rc != 0) {
            ZTX_LOG(ERROR, "failed to load enrolled certificate");
            rc = ZITI_INVALID_CERT_KEY_PAIR;
        } else {
            rc = ztx_set_identity_cert(ztx, ztx->id_creds.key, ztx->id_creds.cert);
            if (rc != 0) {
                ZTX_LOG(ERROR, "failed to set enrolled certificate: %s", ziti_errorstr(rc));
                // nothing is left half done: no certificate on the controller TLS context, none in the credentials
                ztx->tlsCtx->set_own_cert(ztx->tlsCtx, NULL, NULL);
                ztx->id_creds.cert->free(ztx->id_creds.cert);
                ztx->id_creds.cert = NULL;
            }
        }
        if (rc != 0) {
            ztx_enroll_failed(ztx, ziti_errorstr(rc), NULL);
            free_ziti_enrollment_cert_resp_ptr(cert_resp);
            return;
        }

        // store cert in config for persistence
        FREE(ztx->config.id.cert);
        ztx->config.id.cert = strdup(cert_resp->client_cert_pem);

        if (cert_resp->cas_pem) {
            FREE(ztx->config.id.ca);
            ztx->config.id.ca = strdup(cert_resp->cas_pem);
        }

        // store key PEM in config for persistence
        if (ztx->id_creds.key) {
            char *key_pem = NULL;
            size_t key_pem_len = 0;
            if (ztx->id_creds.key->to_pem(ztx->id_creds.key, &key_pem, &key_pem_len) == 0) {
                FREE(ztx->config.id.key);
                ztx->config.id.key = key_pem;
            }
        }

        // finalize the OIDC callback successfully before ztx_config_update,
        // otherwise an error page may be displayed in the browser by mistake
        if (ztx->ext_auth) {
            ext_oidc_client_finalize(ztx->ext_auth, true, NULL);
        }
        // notify app to persist the updated config
        ztx_config_update(ztx);
    } else if (cert_resp) {
        // enrollToToken: no cert returned, save bootstrap config
        ZTX_LOG(INFO, "enrollToToken complete, saving bootstrap config");
        if (ztx->ext_auth) {
            ext_oidc_client_finalize(ztx->ext_auth, true, NULL);
        }
        ztx_config_update(ztx);
    }

    ztx->auth_method->start(ztx->auth_method, ztx_auth_state_cb, ztx);
    if (cert_resp) { free_ziti_enrollment_cert_resp_ptr(cert_resp); }
}

// an issuer is compared as the URL it is: with or without the trailing slash
static bool same_issuer(const char *a, const char *b) {
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la > 0 && a[la - 1] == '/') la--;
    if (lb > 0 && b[lb - 1] == '/') lb--;
    return la == lb && strncmp(a, b, la) == 0;
}

// Is `issuer` the one of a signer the SDK knows? It knows a signer by where its IdP is (`externalAuthUrl`, or the issuer its
// discovery document named), and the controller by the issuer of its tokens: the two are not always the same string.
// Nothing is known to compare with before the signers are listed.
static bool issuer_matches_a_signer(ziti_context ztx, const char *issuer) {
    ext_oidc_client_t *clients[] = {ztx->ext_auth, ztx->ext_auth2};
    bool any = false;
    for (int i = 0; i < sizeof(clients) / sizeof(clients[0]); i++) {
        if (clients[i]) {
            any = true;
            if (same_issuer(issuer, cstr_str(&clients[i]->issuer))) return true;
        }
    }

    const char *name;
    const ziti_jwt_signer *signer;
    MODEL_MAP_FOREACH(name, signer, &ztx->ext_signers) {
        any = true;
        if (signer->provider_url && same_issuer(issuer, signer->provider_url)) return true;
    }
    return !any;
}

extern int ziti_ext_auth_token(ziti_context ztx, const char *token) {
    ZTX_LOG(DEBUG, "received access token: %s", jwt_payload(token));
    assert(ztx->auth_method);

    NEWP(jwt, zt_jwt);
    if (zt_jwt_parse(token, jwt) != 0) {
        ZTX_LOG(WARN, "failed to parse JWT token");
        free(jwt);
        return ZITI_JWT_INVALID;
    }

    // every use of an expired token would drop it, and a wait for this login would only ask for it again at once
    uv_timeval64_t now;
    uv_gettimeofday(&now);
    if (zt_jwt_expired(jwt, now)) {
        ZTX_LOG(WARN, "external JWT iss[%s] has expired: rejected", cstr_str(&jwt->issuer));
        zt_jwt_drop(jwt);
        free(jwt);
        return ZITI_JWT_INVALID;
    }

    // the wait is for another token: the controller has turned down the one the context holds, and giving it again
    // would start the requests, and the wait, over
    if (ztx->awaiting_secondary && ztx->auth_state == ZitiAuthStatePartiallyAuthenticated) {
        const zt_jwt *held = model_map_get(&ztx->ext_jwt_tokens, cstr_str(&jwt->issuer));
        if (held && strcmp(cstr_str(&held->encoded), cstr_str(&jwt->encoded)) == 0) {
            ZTX_LOG(WARN, "external JWT iss[%s] is the one that was turned down: rejected", cstr_str(&jwt->issuer));
            zt_jwt_drop(jwt);
            free(jwt);
            return ZITI_JWT_INVALID;
        }
    }
    ZTX_LOG(DEBUG, "received access token: %s", json_object_get_string(jwt->claims));
    if (model_map_get(&ztx->ext_jwt_tokens, cstr_str(&jwt->issuer)) == NULL &&
        !issuer_matches_a_signer(ztx, cstr_str(&jwt->issuer))) {
        ZTX_LOG(WARN, "external JWT iss[%s] matches no known external signer: the signers are known by the URL of their "
                      "IdP, which can differ from the issuer of their tokens, and the controller decides if it takes the token",
                cstr_str(&jwt->issuer));
    }
    zt_jwt *prev = model_map_set(&ztx->ext_jwt_tokens, cstr_str(&jwt->issuer), jwt);
    zt_jwt_drop(prev);
    free(prev);

    ztx->auth_method->set_ext_jwt(ztx->auth_method, token);

    // the controller checks the external token of every request, so a context that is authenticated has
    // to send the new one: the one it sends expires, and the login that refreshed it does not know about it.
    // Before that the tokens go to the controller client when authentication completes.
    if (ztx->auth_state == ZitiAuthStateFullyAuthenticated) {
        ziti_ctrl_set_ext_token(ztx_get_controller(ztx), jwt);
    }
    ztx_ext_token_received(ztx, jwt);

    // enrollment based on configured mode
    if (ztx->identity_data == NULL && ztx->id_creds.cert == NULL) {
        if (ztx->opts.enroll_mode == ziti_enroll_cert || ztx->opts.enroll_mode == ziti_enroll_token) {
            const char *ctrl_ver = ztx_get_controller(ztx)->version.version;
            if (!ctrl_version_supports_enroll_to(ctrl_ver)) {
                ZTX_LOG(ERROR, "controller %s does not support enrollToCert/enrollToToken (requires v2.0+)", ctrl_ver);
                return ZITI_INVALID_STATE;
            }
        }

        switch (ztx->opts.enroll_mode) {
        case ziti_enroll_none:
            ZTX_LOG(INFO, "enroll_mode=none, skipping enrollment");
            break;

        case ziti_enroll_cert: {
            ZTX_LOG(INFO, "enroll_mode=cert, enrolling with CSR");
            if (ztx->id_creds.key == NULL) {
                if (ztx->enroll_key_cb) {
                    // anything an identity config takes as id.key: PEM or a reference (keychain:, pkcs11:, ...)
                    char *key = NULL;
                    int rc = ztx->enroll_key_cb(ztx, &key, ztx->enroll_key_ctx);
                    if (rc != ZITI_OK || key == NULL) {
                        ZTX_LOG(ERROR, "enroll_key_cb failed to provide private key");
                        FREE(key);
                        return rc != ZITI_OK ? rc : ZITI_KEY_GENERATION_FAILED;
                    }
                    if (load_key_internal(ztx->tlsCtx, &ztx->id_creds.key, key) != 0) {
                        ZTX_LOG(ERROR, "failed to load private key from enroll_key_cb");
                        FREE(key);
                        return ZITI_KEY_LOAD_FAILED;
                    }
                    FREE(ztx->config.id.key);
                    ztx->config.id.key = key;
                } else if (ztx->tlsCtx->generate_key(&ztx->id_creds.key) != 0) {
                    ZTX_LOG(ERROR, "failed to generate private key for enrollToCert");
                    return ZITI_KEY_GENERATION_FAILED;
                }
            }
            char *csr = NULL;
            size_t csr_len = 0;
            if (ztx->tlsCtx->generate_csr_to_pem(ztx->id_creds.key, &csr, &csr_len,
                                                   "O", "OpenZiti",
                                                   "CN", "enrollToCert",
                                                   NULL) != 0) {
                ZTX_LOG(ERROR, "failed to generate CSR for enrollToCert");
                return ZITI_CSR_GENERATION_FAILED;
            }
            ziti_ctrl_enroll_token(ztx_get_controller(ztx), token, csr, ztx_on_token_enroll, ztx);
            free(csr);
            return ZITI_OK;
        }

        case ziti_enroll_token:
            ZTX_LOG(INFO, "enroll_mode=token, enrolling without CSR");
            ziti_ctrl_enroll_token(ztx_get_controller(ztx), token, NULL, ztx_on_token_enroll, ztx);
            return ZITI_OK;

        default:
            ZTX_LOG(ERROR, "unknown enroll_mode=%d", ztx->opts.enroll_mode);
            return ZITI_INVALID_STATE;
        }
    }

    if (ztx->auth_state == ZitiAuthStateUnauthenticated) {
        ZTX_LOG(DEBUG, "initiating authentication flow");
        ztx->auth_method->start(ztx->auth_method, ztx_auth_state_cb, ztx);
    }
    return ZITI_OK;
}