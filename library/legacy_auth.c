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

#include "auth_method.h"
#include "session_cert_req.h"
#include "zt_internal.h"
#include <assert.h>
#include <inttypes.h>

#define MAX_BACKOFF 5
#define BACKOFF_BASE_DELAY 5000
#define API_SESSION_MINIMUM_REFRESH_DELAY_SECONDS 60
#define API_SESSION_DELAY_WINDOW_SECONDS 60
#define API_SESSION_EXPIRATION_TOO_SMALL_SECONDS 120
// a request for a session cert that is not answered by then is given up: the session is delivered without the cert
#define CERT_REQUEST_TIMEOUT (10 * 1000)

#define LEGACY_AUTH_CONNECT_TIMEOUT 10000
// a request the controller took and never answers would hold up the login or the refresh for good
#define LEGACY_AUTH_REQUEST_TIMEOUT 30000

#define AUTH_LOG(lvl, fmt, ...) ZITI_LOG(lvl, "legacy_auth[%s]: " fmt, auth->http.host, ##__VA_ARGS__)

struct legacy_auth_s {
    ziti_auth_method_t api;
    auth_state_cb cb;
    auth_mfa_cb mfa_cb;
    void *ctx;

    tlsuv_http_t http;
    uv_timer_t timer;
    ziti_api_session *session;

    cstr url;                         // where the method logs in: the base URL of the edge client API, with its path
    // the identity credentials, lent by whoever made the method and read live: the method presents them, delivers the
    // session with the cert, if there is one, and asks for a session cert when there is no key
    const zt_x509 *identity;
    // the method's own TLS context: it presents the identity's credentials, whatever the ziti context presents
    tls_context *tls;
    zt_x509 own;                      // the identity credentials last set on tls (borrowed)
    bool has_x509;
    cstr primary_jwt;

    // the session cert: the method makes the key, asks for the cert, owns the pair and frees it by the lifetime rule
    // (only after a callback that replaces or clears it has returned)
    tlsuv_http_req_t *cert_req;       // the request, while it is in flight
    // the session is not delivered yet: the answer to the cert request delivers it, or the answer to the refresh
    // that dropped the request
    bool cert_deliver;
    tlsuv_private_key_t pending_key;  // the key of csr_pem, until the cert issued for it arrives
    char *csr_pem;
    zt_x509 pair;                     // the pair of the session: every delivery chains it (borrowed)
    zt_x509 retired;                  // a pair that was replaced or lost, freed once the next callback has returned
    int64_t pair_due;                 // seconds since the epoch; 0: nothing to renew

    int fail_count;
    bool refreshing;
    int closing;                      // the handles still to close before the method is freed
};

static const char *AUTH_QUERY_TYPE_MFA = "MFA";
static const char *MFA_PROVIDER_ZITI = "ziti";

static int legacy_auth_jwt_token(ziti_auth_method_t *self, const char *token);
static int legacy_auth_start(ziti_auth_method_t *self, auth_state_cb cb, void *ctx);
static int legacy_auth_stop(ziti_auth_method_t *self);
static int legacy_auth_refresh(ziti_auth_method_t *self);
static void legacy_auth_free(ziti_auth_method_t *self);
static int legacy_auth_totp(ziti_auth_method_t *self, const char *code, auth_mfa_cb cb);
static int legacy_auth_set_endpoint(ziti_auth_method_t *self, const api_path *api);
static int legacy_auth_set_ca(ziti_auth_method_t *self, const char *ca);
static const ziti_auth_query_mfa* get_mfa(ziti_api_session *session);
static uint64_t refresh_delay(struct legacy_auth_s *auth, ziti_api_session *);
static bool session_is_expired(struct legacy_auth_s *auth, ziti_api_session *session);
static const struct timeval* legacy_auth_expiration(ziti_auth_method_t *self);
static void legacy_auth_dump(ziti_auth_method_t *self, int (*printer)(void *arg, const char *fmt, ...), void *ctx);

static void free_body_cb(tlsuv_http_req_t *req, char *body, ssize_t len) {
    free(body);
}

static void legacy_timer_cb(uv_timer_t *t);
static void legacy_refresh_session(struct legacy_auth_s *auth);
static void legacy_cancel_cert_req(struct legacy_auth_s *auth);
static void legacy_forget_pair(struct legacy_auth_s *auth);

// a session cert is wanted when the identity has no key: a key brings its cert, from the config or held with the key
// (pkcs11, a keychain)
static bool legacy_wants_cert(const struct legacy_auth_s *auth) {
    return auth->identity == NULL || auth->identity->key == NULL;
}

// the method's connections present the identity's credentials: a cert login needs them. They are set again when the
// identity has others (a renewed cert), as the one they replace may be freed, and before every cert login, as a new
// cert may have the address of the old one. Not on every request: setting a cert is not free (win32crypto writes the
// key to the user key store)
static void legacy_present_identity(struct legacy_auth_s *auth, bool login) {
    tlsuv_private_key_t key = auth->identity ? auth->identity->key : NULL;
    tlsuv_certificate_t cert = auth->identity ? auth->identity->cert : NULL;
    if (key == auth->own.key && cert == auth->own.cert && !(login && key != NULL)) {
        return;
    }
    // no cert with a key: the cert is held with the key
    if (auth->tls->set_own_cert(auth->tls, key, cert) != 0) {
        AUTH_LOG(WARN, "failed to set the identity credentials");
    }
    auth->own = (zt_x509){.key = key, .cert = cert};
}

// the first base URL of the API, NULL if there is none
static const char *legacy_api_base(const api_path *api) {
    return api != NULL && api->base_urls != NULL ? api->base_urls[0] : NULL;
}

#define LEGACY_AUTH_INIT()          \
    (ziti_auth_method_t) {          \
        .kind = LEGACY,             \
        .set_ext_jwt = legacy_auth_jwt_token, \
        .start = legacy_auth_start, \
        .force_refresh = legacy_auth_refresh, \
        .expiration = legacy_auth_expiration, \
        .stop = legacy_auth_stop,   \
        .free = legacy_auth_free,   \
        .submit_mfa = legacy_auth_totp, \
        .set_endpoint = legacy_auth_set_endpoint, \
        .set_ca = legacy_auth_set_ca, \
        .dump = legacy_auth_dump,   \
    }

ziti_auth_method_t *new_legacy_auth(uv_loop_t *loop, const api_path *api, const char *ca, const zt_x509 *identity) {
    const char *base = legacy_api_base(api);
    if (base == NULL) {
        ZITI_LOG(ERROR, "legacy_auth: no base URL for the edge client API");
        return NULL;
    }
    tls_context *tls = default_tls_context();
    // no CA: the system CA store, as for the context's own TLS context
    if (ca != NULL && *ca != '\0' && tls->set_ca_bundle(tls, ca, strlen(ca)) != 0) {
        ZITI_LOG(ERROR, "legacy_auth: failed to load CA bundle");
        tls->free_ctx(tls);
        return NULL;
    }
    if (tls->allow_partial_chain) {
        tls->allow_partial_chain(tls, true);
    }

    struct legacy_auth_s *auth = calloc(1, sizeof(*auth));
    auth->api = LEGACY_AUTH_INIT();
    auth->identity = identity;
    auth->tls = tls;
    // logging in with the cert is decided here: an identity that gets its key later (enrollment) keeps the login it had
    auth->has_x509 = identity != NULL && identity->key != NULL;
    auth->url = ziti_api_url(base, api->path);

    tlsuv_http_init(loop, &auth->http, cstr_str(&auth->url));
    tlsuv_http_connect_timeout(&auth->http, LEGACY_AUTH_CONNECT_TIMEOUT);
    tlsuv_http_request_timeout(&auth->http, LEGACY_AUTH_REQUEST_TIMEOUT);
    tlsuv_http_set_ssl(&auth->http, tls);
    uv_timer_init(loop, &auth->timer);
    AUTH_LOG(DEBUG, "method initialized");
    return &auth->api;
}

static int legacy_auth_jwt_token(ziti_auth_method_t *self, const char *token) {
    struct legacy_auth_s *auth = container_of(self, struct legacy_auth_s, api);
    
    token = token != NULL ? token : "";
    
    if (auth->has_x509 || auth->session) {
        AUTH_LOG(DEBUG, "setting secondary JWT token: %s", 
                 token[0] ? jwt_payload(token) : "<empty>");
        // the controller wants the secondary JWT on every request, authentication ones included.
        // A header set is a header added, and the controller takes the first token of the signer: keep one
        tlsuv_http_header(&auth->http, HTTP_AUTHORIZATION, NULL);
        if (token[0]) {
            cstr bearer = cstr_from_fmt(HTTP_BEARER_FMT, token);
            tlsuv_http_header(&auth->http, HTTP_AUTHORIZATION, cstr_str(&bearer));
            cstr_drop(&bearer);
        }
        if (auth->session && token[0]) {
            // do not wait for the next refresh to send it
            legacy_refresh_session(auth);
        }
    } else {
        AUTH_LOG(DEBUG, "setting primary JWT token: %s", 
                 token[0] ? jwt_payload(token) : "<empty>");
        cstr_assign(&auth->primary_jwt, token);
    } 
    
    return 0;
}


int legacy_auth_start(ziti_auth_method_t *self, auth_state_cb cb, void *ctx) {
    struct legacy_auth_s *auth = container_of(self, struct legacy_auth_s, api);
    auth->cb = cb;
    auth->ctx = ctx;

    if (!uv_is_active((const uv_handle_t *)&auth->timer)) {
        uv_timer_start(&auth->timer, legacy_timer_cb, 0, 0);
    }

    return ZITI_OK;
}

const struct timeval* legacy_auth_expiration(ziti_auth_method_t *self) {
    struct legacy_auth_s *auth = container_of(self, struct legacy_auth_s, api);
    return auth->session ? &auth->session->expires : NULL;
}

static void legacy_auth_dump(ziti_auth_method_t *self, int (*printer)(void *arg, const char *fmt, ...), void *ctx) {
    struct legacy_auth_s *auth = container_of(self, struct legacy_auth_s, api);

    printer(ctx, "\tauth_method[Legacy]\n");
    printer(ctx, "\ttype[%s]\n", auth->has_x509 ? "x509" : "ext-jwt");
    printer(ctx, "\turl[%s]\n", cstr_str(&auth->url));
    printer(ctx, "\tsession cert wanted[%s] presented[%s]%s\n",
            legacy_wants_cert(auth) ? "true" : "false",
            auth->pair.cert != NULL ? "true" : "false",
            auth->cert_req ? " request[in flight]" : "");

    if (auth->session) {
        printer(ctx, "\tsession_id[%s]\n", auth->session->id ? auth->session->id : "");
        printer(ctx, "\tauthenticator_id[%s]\n", auth->session->authenticator_id ? auth->session->authenticator_id : "");
        printer(ctx, "\texpires[%ld.%06ld]\n",
                (long)auth->session->expires.tv_sec,
                (long)auth->session->expires.tv_usec);
        printer(ctx, "\tmfa_required[%s] mfa_complete[%s]\n",
                auth->session->is_mfa_required ? "true" : "false",
                auth->session->is_mfa_complete ? "true" : "false");
    }

    printer(ctx, "\trefreshing[%s] fail_count[%d]\n",
            auth->refreshing ? "true" : "false", auth->fail_count);
    if (uv_is_active((uv_handle_t*)&auth->timer)) {
        printer(ctx, "\trefresh in %" PRIi64 "s\n", uv_timer_get_due_in(&auth->timer) / 1000);
    }
}

int legacy_auth_refresh(ziti_auth_method_t *self) {
    struct legacy_auth_s *auth = container_of(self, struct legacy_auth_s, api);
    // not started (the identity has no key, and the external login has not come yet): nothing to refresh
    if (auth->cb == NULL) {
        AUTH_LOG(DEBUG, "not started: nothing to refresh");
        return UV_EAGAIN;
    }

    // the client carries one request at a time: a refresh would wait behind a request for a cert that is still in
    // flight, which may never answer. it is dropped, and the answer to the refresh asks again. A session the answer to
    // the request was to deliver is still not delivered: a failed refresh tries again soon (legacy_session_cb)
    bool undelivered = auth->cert_deliver;
    legacy_cancel_cert_req(auth);
    auth->cert_deliver = undelivered;

    if (auth->refreshing) {
        AUTH_LOG(DEBUG, "refresh already in progress");
        return 0;
    }

    return uv_timer_start(&auth->timer, legacy_timer_cb, 0, 0);
}


int legacy_auth_stop(ziti_auth_method_t *self) {
    struct legacy_auth_s *auth = container_of(self, struct legacy_auth_s, api);
    uv_timer_stop(&auth->timer);
    tlsuv_http_cancel_all(&auth->http);
    return ZITI_OK;
}

// the context moves the method to another address of the controller: a session it has is good there too
static int legacy_auth_set_endpoint(ziti_auth_method_t *self, const api_path *api) {
    struct legacy_auth_s *auth = container_of(self, struct legacy_auth_s, api);
    const char *base = legacy_api_base(api);
    if (base == NULL) {
        return UV_EINVAL;
    }
    cstr url = ziti_api_url(base, api->path);
    if (cstr_equals(&url, cstr_str(&auth->url))) {
        cstr_drop(&url);
        return 0;
    }
    int rc = tlsuv_http_set_url(&auth->http, cstr_str(&url));
    if (rc != 0) {
        AUTH_LOG(WARN, "cannot move to %s: %d", cstr_str(&url), rc);
        cstr_drop(&url);
        return rc;
    }
    AUTH_LOG(INFO, "moved to %s", cstr_str(&url));
    cstr_drop(&auth->url);
    auth->url = url;
    return 0;
}

static int legacy_auth_set_ca(ziti_auth_method_t *self, const char *ca) {
    struct legacy_auth_s *auth = container_of(self, struct legacy_auth_s, api);
    return auth->tls->set_ca_bundle(auth->tls, ca, strlen(ca));
}

// the TLS context goes after the HTTP client that uses it
static void legacy_closed(struct legacy_auth_s *auth) {
    if (--auth->closing > 0) {
        return;
    }
    auth->tls->free_ctx(auth->tls);
    free(auth);
}

static void close_cb(uv_timer_t *t) {
    legacy_closed(container_of(t, struct legacy_auth_s, timer));
}

static void http_close_cb(tlsuv_http_t *h) {
    legacy_closed(container_of(h, struct legacy_auth_s, http));
}

void legacy_auth_free(ziti_auth_method_t *self) {
    struct legacy_auth_s *auth = container_of(self, struct legacy_auth_s, api);
    free_ziti_api_session_ptr(auth->session);
    auth->session = NULL;
    cstr_drop(&auth->primary_jwt);
    cstr_drop(&auth->url);
    // the pairs are the method's: whoever presents them has let go of them before the method is freed
    zt_x509_drop(&auth->pair);
    zt_x509_drop(&auth->retired);
    if (auth->pending_key) {
        auth->pending_key->free(auth->pending_key);
        auth->pending_key = NULL;
    }
    FREE(auth->csr_pem);

    auth->closing = 2;
    uv_close((uv_handle_t *)&auth->timer, (uv_close_cb)close_cb);
    if (tlsuv_http_close(&auth->http, http_close_cb) != 0) {
        legacy_closed(auth);
    }
}

static void legacy_totp_cb(tlsuv_http_resp_t *resp, const char *err, json_object *body, void *ctx) {
    struct legacy_auth_s *auth = ctx;

    int status = ZITI_OK;

    switch (resp->code) {
    case HTTP_STATUS_OK:
        AUTH_LOG(DEBUG, "MFA code accepted");
        // refresh session to clear auth_query
        uv_timer_start(&auth->timer, legacy_timer_cb, 0, 0);
        break;
    case HTTP_STATUS_BAD_REQUEST: // this is not specified in the spec but is returned by controller
    case HTTP_STATUS_UNAUTHORIZED:
        AUTH_LOG(DEBUG, "MFA code rejected");
        status = ZITI_MFA_INVALID_TOKEN;
        break;
    default:
        if (resp->code < 0) {
            AUTH_LOG(WARN, "failed to submit MFA code: %d/%s", resp->code, uv_strerror(resp->code));
        } else {
            AUTH_LOG(WARN, "failed to submit MFA code: %d %s", resp->code, resp->status);
        }
        status = ZITI_CONTROLLER_UNAVAILABLE;
        break;
    }
    if (auth->mfa_cb) {
        auth->mfa_cb(auth->ctx, status);
    }

    // a login that waits for a code is asked for it again, from the MFA query of its session. A session with no such query
    // (it is fully authenticated, and the code was for a posture check) has nothing to ask for again
    if (status != ZITI_OK && auth->session) {
        const ziti_auth_query_mfa *mfa = get_mfa(auth->session);
        if (mfa != NULL) {
            auth->cb(auth->ctx, ZitiAuthStatePartiallyAuthenticated, mfa);
        }
    }
}

static int legacy_auth_totp(ziti_auth_method_t *self, const char *code, auth_mfa_cb cb) {
    struct legacy_auth_s *auth = container_of(self, struct legacy_auth_s, api);

    if (auth->session == NULL) {
        AUTH_LOG(ERROR, "cannot submit MFA code without an active session");
        return ZITI_INVALID_STATE;
    }

    auth->mfa_cb = cb;

    size_t body_len;
    ziti_mfa_code_req code_req = {.code = code};
    char *code_json = ziti_mfa_code_req_to_json(&code_req, MODEL_JSON_COMPACT, &body_len);

    legacy_present_identity(auth, false);
    tlsuv_http_req_t *req = ziti_json_request(&auth->http, "POST", "/authenticate/mfa", legacy_totp_cb, auth);
    if (req == NULL) {
        AUTH_LOG(ERROR, "cannot submit MFA code: the client is closed");
        free(code_json);
        auth->mfa_cb = NULL;
        return ZITI_DISABLED;
    }
    tlsuv_http_req_header(req, HTTP_ZT_SESSION, auth->session ? auth->session->token : NULL);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    tlsuv_http_req_data(req, code_json, body_len, free_body_cb);
    return 0;
}

// reports a state that clears what the receiver was given: it resets its contexts in the callback, so a pair that was
// retired is presented by nobody once the callback has returned
static void legacy_report_failed(struct legacy_auth_s *auth, const ziti_error *err) {
    auth->cb(auth->ctx, ZitiAuthImpossibleToAuthenticate, err);
    zt_x509_drop(&auth->retired);
}

// hands the receiver the session and the cert to present with it, in one chain: the pair of the session, else the
// identity cert, else the session alone. all of it is borrowed for the duration of the call. then the pair that this
// delivery replaced is freed: the receiver presents what this callback carried
static void legacy_deliver(struct legacy_auth_s *auth) {
    ziti_credential_t cred;
    zt_credential_from_legacy(auth->session, &cred);

    // a pair is for an identity without a key: one that got a key since (an enrollment to a cert) is delivered without
    // it, and the pair is retired once this callback has moved the receiver off it
    const bool unwanted = auth->pair.cert != NULL && !legacy_wants_cert(auth);
    ziti_credential_t cert_cred;
    if (auth->pair.cert != NULL && !unwanted) {
        zt_credential_from_x509(auth->pair.key, auth->pair.cert, &cert_cred);
        cred.next = &cert_cred;
    } else if (auth->identity && auth->identity->key != NULL && auth->identity->cert != NULL) {
        zt_credential_from_x509(auth->identity->key, auth->identity->cert, &cert_cred);
        cred.next = &cert_cred;
    }

    auth->cb(auth->ctx, ZitiAuthStateFullyAuthenticated, &cred);
    zt_credential_drop(&cred); // the chain is not followed: the cert credential is a view
    zt_x509_drop(&auth->retired);
    if (unwanted) {
        legacy_forget_pair(auth);
    }
}

// drops a request for a session cert that is still waiting for its answer, and the delivery that waits for it
static void legacy_cancel_cert_req(struct legacy_auth_s *auth) {
    if (auth->cert_req != NULL) {
        tlsuv_http_req_cancel(&auth->http, auth->cert_req);
        auth->cert_req = NULL;
    }
    auth->cert_deliver = false;
}

// the pair belongs to its session, which is gone: it is retired, not freed, because the receiver may still present it
// until the callback for the next session has returned. a request for the pair of that session is canceled
static void legacy_forget_pair(struct legacy_auth_s *auth) {
    legacy_cancel_cert_req(auth);
    auth->pair_due = 0;
    if (auth->pair.cert != NULL || auth->pair.key != NULL) {
        zt_x509_drop(&auth->retired);
        auth->retired = auth->pair;
        memset(&auth->pair, 0, sizeof(auth->pair));
    }
}

// the session needs a request for a session cert: the identity has no cert, and the session has no pair yet or the
// pair is due for renewal
static bool legacy_needs_cert(const struct legacy_auth_s *auth) {
    if (auth->session == NULL || !legacy_wants_cert(auth)) {
        return false;
    }
    if (auth->pair.cert == NULL) {
        return true;
    }
    if (auth->pair_due == 0) {
        return false;
    }
    uv_timeval64_t now;
    uv_gettimeofday(&now);
    return now.tv_sec >= auth->pair_due;
}

// the timer wakes for the renewal of the pair when that comes before the next refresh of the session, which carries
// the renewal. never at once: a pair that is due and could not be renewed is tried again later
static void legacy_wake_for_pair(struct legacy_auth_s *auth) {
    if (auth->pair_due == 0 || auth->cert_req != NULL || auth->session == NULL) {
        return;
    }
    uv_timeval64_t now;
    uv_gettimeofday(&now);
    int64_t until = auth->pair_due - now.tv_sec;
    uint64_t until_ms = until > 30 ? (uint64_t) until * 1000 : 30 * 1000;
    if (!uv_is_active((const uv_handle_t *) &auth->timer) || uv_timer_get_due_in(&auth->timer) > until_ms) {
        uv_timer_start(&auth->timer, legacy_timer_cb, until_ms, 0);
    }
}

// the CSR of the next request: for the key that waits for its first cert, or, for a renewal, for the key the pair
// already has. a CSR that is still waiting from a request that failed is reused
static int legacy_prepare_csr(struct legacy_auth_s *auth) {
    const bool renewal = auth->pair.cert != NULL;
    tlsuv_private_key_t *key = renewal ? &auth->pair.key : &auth->pending_key;
    if (!renewal && auth->pending_key == NULL) {
        FREE(auth->csr_pem); // a CSR is only good for the key it was made for
    }
    if (auth->csr_pem != NULL) {
        return 0;
    }

    uv_timeval64_t now;
    uv_gettimeofday(&now);
    char common_name[65]; // X509.CN has a limit of 64 chars
    snprintf(common_name, sizeof(common_name), "ziti-sdk-%" PRId64, (int64_t) now.tv_sec);
    AUTH_LOG(DEBUG, "creating session CSR with CN=%s", common_name);
    if (zt_session_cert_csr(auth->tls, key, common_name, &auth->csr_pem) != 0) {
        AUTH_LOG(ERROR, "failed to generate the key or the CSR for the session certificate");
        return -1;
    }
    return 0;
}

// the controller issued `cert` for our CSR: pair it with the key the CSR was made for. a renewal keeps the key and
// retires only the cert it replaces. the context that presents it is the receiver's business: this method does not
// touch the TLS context it was given. `cert` is taken
static bool legacy_pair_cert(struct legacy_auth_s *auth, tlsuv_certificate_t cert) {
    const bool renewal = auth->pair.cert != NULL;
    tlsuv_private_key_t key = renewal ? auth->pair.key : auth->pending_key;
    if (key == NULL) {
        AUTH_LOG(WARN, "the controller returned a session certificate, but no CSR was submitted: ignoring it");
        cert->free(cert);
        return false;
    }

    // for the expiration only: a borrowed credential owns nothing
    ziti_credential_t view;
    zt_credential_from_x509(key, cert, &view);

    if (renewal) {
        zt_x509_drop(&auth->retired);
        auth->retired = (zt_x509){.cert = auth->pair.cert};
        auth->pair.cert = cert;
    } else {
        auth->pair = (zt_x509){.key = key, .cert = cert};
        auth->pending_key = NULL;
    }
    FREE(auth->csr_pem); // a CSR is only good for its key
    auth->pair_due = zt_session_cert_due_at(view.expiration);
    if (auth->pair_due == 0) {
        AUTH_LOG(WARN, "cannot tell when the session certificate expires: it will not be renewed");
    }
    return true;
}

// the answer to the request for a session cert. the session that waited for it is delivered now, with the pair if
// there is one, else without (a session that was delivered before stays as it is): the next refresh asks again
static void legacy_cert_cb(tlsuv_http_resp_t *resp, const char *err, json_object *json, void *ctx) {
    struct legacy_auth_s *auth = ctx;
    if (auth->cert_req == resp->req) {
        auth->cert_req = NULL;
    }
    if (resp->code == UV_ECANCELED) {
        return; // the session is gone, or the method is stopping
    }

    bool paired = false;
    tlsuv_certificate_t cert = NULL;
    if (resp->code / 100 == 2 && json != NULL && zt_session_cert_from_response(auth->tls, json, &cert) == 0) {
        paired = legacy_pair_cert(auth, cert);
    } else {
        AUTH_LOG(WARN, "the request for a session certificate failed: %d %s [%s]",
                 resp->code, resp->status, err ? err : "");
    }

    if (!paired && auth->pair.cert != NULL) {
        // a renewal that failed is tried again later, not at once: two thirds of what is left of the cert
        ziti_credential_t view;
        zt_credential_from_x509(auth->pair.key, auth->pair.cert, &view);
        auth->pair_due = zt_session_cert_due_at(view.expiration);
    }

    if (auth->session != NULL && (paired || auth->cert_deliver)) {
        auth->cert_deliver = false;
        legacy_deliver(auth);
    }
    legacy_wake_for_pair(auth);
}

// asks the controller for a session cert for the session, with its token. false if the request cannot be made
static bool legacy_request_cert(struct legacy_auth_s *auth) {
    if (legacy_prepare_csr(auth) != 0) {
        return false;
    }

    size_t body_len = 0;
    char *body = zt_session_cert_request_body(auth->csr_pem, &body_len);
    if (body == NULL) {
        AUTH_LOG(ERROR, "failed to build the request for a session certificate");
        return false;
    }

    AUTH_LOG(DEBUG, "requesting a session certificate for session[%s]", auth->session->id);
    legacy_present_identity(auth, false);
    tlsuv_http_req_t *req = ziti_json_request(&auth->http, "POST", "/current-api-session/certificates",
                                              legacy_cert_cb, auth);
    if (req == NULL) {
        AUTH_LOG(DEBUG, "no session certificate request: the client is closed");
        free(body);
        return false;
    }
    tlsuv_http_req_header(req, HTTP_ZT_SESSION, auth->session->token);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    tlsuv_http_req_data(req, body, body_len, free_body_cb);
    tlsuv_http_req_timeout(req, CERT_REQUEST_TIMEOUT);
    auth->cert_req = req;
    return true;
}

static void legacy_session_cb(tlsuv_http_resp_t *resp, const char *err, json_object *json, void *ctx) {
    struct legacy_auth_s *auth = ctx;
    auth->refreshing = false;
    const char *delay_type = "refresh";
    uint64_t delay = 0;
    json_object *session_json = json_object_object_get(json, "data");
    ziti_api_session *session = NULL;

    switch(resp->code) {
    case UV_ECANCELED:
        // shutting down
        return;
    case HTTP_STATUS_UNAUTHORIZED:
        if (auth->session) {
            AUTH_LOG(DEBUG, "session is no longer valid: %s", resp->status);
            free_ziti_api_session_ptr(auth->session);
            auth->session = NULL;
            legacy_forget_pair(auth);
            AUTH_LOG(DEBUG, "restarting authentication flow");
        } else {
            auth->fail_count++;
            AUTH_LOG(DEBUG, "authentication failed");
            legacy_report_failed(auth, &(ziti_error){
                         .err = ZITI_AUTHENTICATION_FAILED,
                         .code = resp->status,
                         .message = "authentication failed",
                     });
            delay = next_backoff(&auth->fail_count, MAX_BACKOFF, BACKOFF_BASE_DELAY);
            delay_type = "backoff";
        }
        break;

    case HTTP_STATUS_OK:
        if (session_json == NULL || ziti_api_session_ptr_from_json(&session, session_json) != 0 || session == NULL ||
            session->id == NULL || session->token == NULL || session->token[0] == '\0') {
            // this should never happen but handle it just in case: an api session without an id or a token is no use
            AUTH_LOG(ERROR, "failed to parse api session from response");
            free_ziti_api_session_ptr(session);
            auth->fail_count++;
            delay = auth->session ? refresh_delay(auth, auth->session)
                                  : next_backoff(&auth->fail_count, MAX_BACKOFF, BACKOFF_BASE_DELAY);
            delay_type = auth->session ? "refresh" : "backoff";
        } else if (session_is_expired(auth, session)) {
            // handing it on would only get it thrown out again by the first check of the context,
            // followed by another authentication, so it is a failed authentication
            AUTH_LOG(ERROR, "controller issued api session[%s] that is already expired", session->id);
            free_ziti_api_session_ptr(session);
            free_ziti_api_session_ptr(auth->session);
            auth->session = NULL;
            legacy_forget_pair(auth);
            legacy_report_failed(auth, &(ziti_error){
                         .err = ZITI_AUTHENTICATION_FAILED,
                         .code = "EXPIRED_API_SESSION",
                         .message = "controller issued an expired api session",
                     });
            // not a transient failure: wait as long as for the refresh of any other session
            delay = next_backoff(&auth->fail_count, MAX_BACKOFF, BACKOFF_BASE_DELAY);
            delay = MAX(delay, API_SESSION_MINIMUM_REFRESH_DELAY_SECONDS * 1000);
            delay_type = "backoff";
        } else {
            auth->fail_count = 0;
            ziti_api_session *old_session = auth->session;
            auth->session = session;

            const bool replaced = old_session != NULL && strcmp(old_session->id, session->id) != 0;
            if (replaced) {
                legacy_forget_pair(auth); // the pair was for the session that is gone
            }
            const ziti_auth_query_mfa *ziti_mfa = get_mfa(session);
            if (ziti_mfa) {
                AUTH_LOG(DEBUG, "received api session with pending MFA query type[%s] provider[%s]",
                         ziti_auth_query_types.name(ziti_mfa->type_id), ziti_mfa->provider);
                // no session cert until the MFA is cleared. the client carries its requests one at a time, in the
                // order they were made, so a request that is still waiting was made after the request of this answer
                // (from the answer to another refresh): it is dropped, as its answer would complete the login. the
                // refresh that clears the query asks again
                legacy_cancel_cert_req(auth);
                auth->cb(auth->ctx, ZitiAuthStatePartiallyAuthenticated, ziti_mfa);
            } else {
                const ziti_auth_query_mfa *old_mfa = old_session ? get_mfa(old_session) : NULL;
                // if new session or current session had pending MFA notify as fully authenticated
                const bool fresh = old_session == NULL || replaced || old_mfa;
                if (fresh) {
                    AUTH_LOG(DEBUG, "logged in successfully => api_session[%s]", auth->session->id);
                } else {
                    AUTH_LOG(DEBUG, "refreshed api session[%s]", session->id);
                }
                // every refresh is reported, as the OIDC auth method does with its tokens: the context looks at the
                // api session of the controller each time (it is how the controller asks to extend the identity cert)
                if (legacy_needs_cert(auth) && auth->cert_req == NULL) {
                    // the identity has no cert: the session is delivered with the pair, when the answer is in, a
                    // refresh that renews the pair included
                    auth->cert_deliver = true;
                    if (!legacy_request_cert(auth)) {
                        auth->cert_deliver = false; // cannot ask: the session alone
                        legacy_deliver(auth);
                    }
                } else if (auth->cert_req == NULL) {
                    auth->cert_deliver = false;
                    legacy_deliver(auth);
                }
            }
            free_ziti_api_session_ptr(old_session);
            delay = refresh_delay(auth, auth->session);
        }
        break;

    default:  // non-auth related error, usually means controller cannot be reached
        auth->fail_count++;
        if (auth->session && auth->cert_deliver && auth->cert_req == NULL) {
            // the session was never delivered (a refresh dropped its cert request): it is tried again as a login
            // would be, not at the refresh time of a session the receiver has
            AUTH_LOG(WARN, "failed[%d] to refresh undelivered session: %d %s",
                     auth->fail_count, resp->code, resp->status);
            delay = next_backoff(&auth->fail_count, MAX_BACKOFF, BACKOFF_BASE_DELAY);
            delay_type = "backoff";
        } else if (auth->session) {
            AUTH_LOG(WARN, "failed[%d] to refresh session: %d %s", auth->fail_count, resp->code, resp->status);
            delay = refresh_delay(auth, auth->session);
        } else {
            AUTH_LOG(WARN, "failed[%d] to acquire response: %d %s", auth->fail_count, resp->code, resp->status);
            delay = next_backoff(&auth->fail_count, MAX_BACKOFF, BACKOFF_BASE_DELAY);
            delay_type = "backoff";
        }
        break;
    }

    AUTH_LOG(INFO, "%s in %" PRIu64 " s", delay_type, delay / 1000);
    uv_timer_start(&auth->timer, legacy_timer_cb, delay, 0);
    legacy_wake_for_pair(auth);
}

static void legacy_refresh_session(struct legacy_auth_s *auth) {
    AUTH_LOG(DEBUG, "refreshing session[%s]", auth->session->id);
    auth->refreshing = true;
    legacy_present_identity(auth, false);
    tlsuv_http_req_t *req = ziti_json_request(&auth->http, "GET", "/current-api-session", legacy_session_cb, auth);
    if (req == NULL) {
        // as a refresh that the close cancelled
        auth->refreshing = false;
        return;
    }
    tlsuv_http_req_header(req, HTTP_ZT_SESSION, auth->session->token);
}

void legacy_timer_cb(uv_timer_t *t) {
    struct legacy_auth_s *auth = container_of(t, struct legacy_auth_s, timer);
    auth->refreshing = true;

    if (auth->session) {
        uv_timeval64_t now;
        if (uv_gettimeofday(&now) == 0 && auth->session->expires.tv_sec < now.tv_sec) {
            AUTH_LOG(WARN, "session expired according to local clock");
            free_ziti_api_session_ptr(auth->session);
            auth->session = NULL;
            legacy_forget_pair(auth);
        } else {
            legacy_refresh_session(auth);
            return;
        }
    }

    if (cstr_is_empty(&auth->primary_jwt) && !auth->has_x509) {
        AUTH_LOG(ERROR, "no primary x509 or JWT credentials available for authentication");
        legacy_report_failed(auth, &(ziti_error){
                     .err = ZITI_AUTHENTICATION_FAILED,
                     .code = 0,
                     .message = "no primary x509 or JWT credentials available for authentication",
                 });
        auth->refreshing = false;
        return;
    }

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
    };

    size_t body_len;
    char *body = ziti_auth_req_to_json(&authreq, 0, &body_len);

    legacy_present_identity(auth, auth->has_x509);
    tlsuv_http_req_t *req = ziti_json_request(&auth->http, "POST", "/authenticate", legacy_session_cb, auth);
    if (req == NULL) {
        // as a login that the close cancelled
        free(body);
        auth->refreshing = false;
        return;
    }

    if (auth->has_x509) {
        tlsuv_http_req_query(req, 1, &(tlsuv_http_pair){"method", "cert"});
    } else {
        cstr bearer = cstr_from_fmt(HTTP_BEARER_FMT, cstr_str(&auth->primary_jwt));
        tlsuv_http_req_header(req, HTTP_AUTHORIZATION, cstr_str(&bearer));
        cstr_drop(&bearer);
        tlsuv_http_req_query(req, 1, &(tlsuv_http_pair){"method", "ext-jwt"});
    }

    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    tlsuv_http_req_data(req, body, body_len, free_body_cb);
}

static const ziti_auth_query_mfa* get_mfa(ziti_api_session *session) {
    const ziti_auth_query_mfa *aq = model_list_head(&session->auth_queries);
    return aq;
}

// The controller sets the expiration of a session on its own clock. A local clock that is off by more than
// the lifetime of the session makes a good session look expired, and the context throws out a session
// token that is past its expiration. So a session that looks expired is judged on the clock of the
// controller: the expiration is shifted by the difference of the clocks, taken from the time the
// controller stamped on the session. Returns true when the session is expired even so.
static bool session_is_expired(struct legacy_auth_s *auth, ziti_api_session *session) {
    uv_timeval64_t now;
    if (uv_gettimeofday(&now) != 0 || session->expires.tv_sec <= 0 || session->expires.tv_sec >= now.tv_sec) {
        return false;
    }

    int64_t stamped = session->cached_last_activity_at.tv_sec > 0 ? session->cached_last_activity_at.tv_sec
                                                                  : session->updated.tv_sec;
    if (stamped > 0) {
        int64_t skew = now.tv_sec - stamped;
        if (skew > 10 || skew < -10) {
            AUTH_LOG(ERROR, "local clock is %" PRId64 " seconds %s UTC (as reported by controller)",
                     skew > 0 ? skew : -skew, skew > 0 ? "ahead" : "behind");
        }
        session->expires.tv_sec += skew;
    }
    return session->expires.tv_sec < now.tv_sec;
}

static uint64_t refresh_delay(struct legacy_auth_s *auth, ziti_api_session *session) {
    uint64_t delay_seconds;
    const char *source;

    uv_timeval64_t now;
    if (uv_gettimeofday(&now) == 0 && session->expires.tv_sec > 0) {
        if (session->expires.tv_sec < now.tv_sec) {
            AUTH_LOG(WARN, "api session is already expired according to local clock");
            return API_SESSION_MINIMUM_REFRESH_DELAY_SECONDS * 1000; // not 0: that would be a loop
        }

        delay_seconds = session->expires.tv_sec - now.tv_sec;
        source = "session->expires";
    } else if (session->expireSeconds > 0) {
        delay_seconds = session->expireSeconds;
        source = "session->expireSeconds";
    } else {
        int64_t time_diff;
        uint64_t time_diff_abs;
        uv_timeval64_t session_received_at;
        int err = uv_gettimeofday(&session_received_at);
        if (err != 0) {
            AUTH_LOG(WARN, "gettimeofday failed: %d(%s)", err, uv_strerror(err));
            delay_seconds = API_SESSION_EXPIRATION_TOO_SMALL_SECONDS; // ensure another attempt
        }

        if (session->cached_last_activity_at.tv_sec > 0) {
            AUTH_LOG(TRACE, "API supports cached_last_activity_at");
            time_diff = session_received_at.tv_sec - session->cached_last_activity_at.tv_sec;
            time_diff_abs =
                    MAX(session_received_at.tv_sec,session->cached_last_activity_at.tv_sec) -
                    MIN(session_received_at.tv_sec, session->cached_last_activity_at.tv_sec);
        } else {
            AUTH_LOG(TRACE, "API doesn't support cached_last_activity_at - using updated");
            time_diff = session_received_at.tv_sec - session->updated.tv_sec;
            time_diff_abs =
                    MAX(session_received_at.tv_sec, session->updated.tv_sec) -
                    MIN(session_received_at.tv_sec, session->updated.tv_sec);
        }
        if (time_diff_abs > 10) {
            AUTH_LOG(ERROR, "local clock is %" PRIu64 " seconds %s UTC (as reported by controller)", time_diff_abs,
                     time_diff > 0 ? "ahead" : "behind");
        }

        // adjust expiration to local time if needed
        session->expires.tv_sec += time_diff;
        delay_seconds = (session->expires.tv_sec - session_received_at.tv_sec);
        source = "calculation";
    }

    // add some jitter and time buffer
    // renew some time between 1/2 and 5/6 of remaining time
    if (delay_seconds >= API_SESSION_MINIMUM_REFRESH_DELAY_SECONDS) {
        uint64_t rando = randombytes_random();
        rando = rando % (delay_seconds / 3);
        delay_seconds = delay_seconds / 2 + rando;
    }


    if (delay_seconds < API_SESSION_MINIMUM_REFRESH_DELAY_SECONDS) {
        delay_seconds = API_SESSION_MINIMUM_REFRESH_DELAY_SECONDS;
        AUTH_LOG(WARN, "api session expiration window is set too small (<%d) and may cause issues with "
                      "connectivity and api session maintenance, defaulting api session refresh delay [%ds]",
                API_SESSION_EXPIRATION_TOO_SMALL_SECONDS, API_SESSION_MINIMUM_REFRESH_DELAY_SECONDS);
    }

    AUTH_LOG(DEBUG, "api session set based on %s, next refresh in %" PRIu64 "s", source, delay_seconds);
    return delay_seconds * 1000;
}