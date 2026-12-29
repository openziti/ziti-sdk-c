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

#ifndef ZITI_SDK_OIDC_H
#define ZITI_SDK_OIDC_H

#include "auth_method.h"
#include "jwt.h"
#include "tlsuv/http.h"
#include <stc/cstr.h>
#include <uv.h>
#include <ziti/ziti_model.h>

#ifdef __cplusplus
extern "C" {
#endif

enum oidc_status {
    OIDC_TOKEN_OK  = 0,
    OIDC_TOTP_NEEDED = 1,
    OIDC_TOTP_FAILED = 2,
    OIDC_TOTP_SUCCESS = 3,
    OIDC_TOKEN_FAILED = 4,
    OIDC_RESTART     = 5,
    OIDC_EXT_JWT_NEEDED = 6,
};

// where the session cert pair that a client holds came from
enum oidc_pair_src {
    OIDC_PAIR_NONE = 0, // none is held
    OIDC_PAIR_LOGIN,    // the controller issued it with the token of a login (or of a refresh that carried a CSR)
    OIDC_PAIR_HTTP,     // the client asked for it itself, over HTTP, because the token response had none
};

typedef struct oidc_client_s oidc_client_t;
typedef void (*oidc_config_cb)(oidc_client_t *, int, const char *);
// data for OIDC_TOKEN_OK is a `const ziti_credential_t *`, the head of a chain: the access token (ZITI_CRED_TYPE_JWT)
// and, linked through `next`, the cert to present (ZITI_CRED_TYPE_X509, key and cert): the session pair the client
// holds, else the identity cert it was lent. the chain is borrowed for the duration of the call, and so are the key and the
// cert: they belong to the client (or to whoever lent the identity cert), which frees a session pair only after the
// callback that replaces it, or the one that reports a failure, has returned. data for OIDC_TOKEN_FAILED is the
// reason string, or NULL.
typedef void (*oidc_token_cb)(oidc_client_t *, enum oidc_status, const void *data);
typedef void (*oidc_close_cb)(oidc_client_t *);

struct oidc_client_s {
    void *data;
    cstr provider_url;
    tlsuv_http_t http;
    tls_context *tls;
    zt_x509 *x509;

    oidc_config_cb config_cb;
    oidc_token_cb token_cb;
    oidc_close_cb close_cb;

    // CSR (PEM) submitted with every full login. owned copy, see oidc_client_set_csr()
    char *csr_pem;
    // also send csr_pem with the next refresh; cleared by the next successful token response
    bool csr_rotate;

    // session certificate. the client wants one when session_cert_enabled is set (new_oidc_auth() sets it: the SDK
    // always asks) or when it has no identity cert to present. every full login then submits a CSR for a key the
    // client generates; if the token response has no cert (a controller that ignores the CSR) the client asks for one
    // itself over HTTP, and the token waits for the answer. the cert is applied to this client's TLS context (refreshes
    // present it), chained with the token, and renewed before it expires. the client owns the pair it pairs with the
    // cert: it presents it on its own TLS context, chains it (borrowed) with every token it delivers, and frees it by
    // the lifetime rule: only after a callback that replaces it, or reports a failure, has returned
    bool session_cert_enabled;
    // the controller rejected the CSR of a login that presented the identity cert, and the client logged in again
    // without one. it asks for no session cert, in a login or over HTTP, until a login of its own starts
    bool csr_rejected;
    bool csr_retry_login;            // set while that second login starts: it is not a login of its own
    tlsuv_private_key_t pending_key; // the key of csr_pem, until the cert issued for it arrives
    zt_x509 session_pair;            // the pair in use: refreshes present it, every delivery chains it
    zt_x509 retired_pair;            // a pair that was replaced or abandoned, freed once the next callback has returned
    enum oidc_pair_src session_pair_src; // where session_pair came from: a LOGIN pair is rotated by a refresh, an HTTP one by a new request
    tlsuv_http_req_t *cert_req;      // the client's own request for a session cert while it is in flight
    uint64_t cert_request_timeout;   // ms; 0 means OIDC_CERT_REQUEST_TIMEOUT_MS (tests shorten it)
    int64_t session_cert_rotate_at;  // seconds since the epoch; 0 if there is no cert to rotate

    void *config;
    zt_jwt current;
    zt_jwt refresh_token;

    uv_timer_t *timer;
    model_map ext_tokens; // map[issuer -> zt_jwt_t]

    bool configuring;
    bool need_refresh;
    struct auth_req *request;
    tlsuv_http_req_t *refresh_req;
    int refresh_failures;
    int server_error_answers;     // consecutive 5xx answers of the controller, see server_error_failover()

    // initial/full auth flow retry state: a freshly enrolled identity may not
    // have replicated to the controller node we reached yet, so the login leg
    // rejects good credentials for a short while. see schedule_auth_retry().
    int auth_failures;            // consecutive auth-flow failures, feeds next_backoff()
    uint64_t auth_retry_until;    // uv_now() ms past which a failure is reported; 0 = no window open
    uint64_t auth_retry_window;   // ms; defaults to OIDC_AUTH_RETRY_WINDOW_MS (tests shorten it)
    bool primary_ok;              // indicates that primary auth succeeded,
                                  // secondary auth failures do not trigger retry

    // auth-method facade (populated only by new_oidc_auth)
    ziti_auth_method_t api;
    uv_loop_t *loop;
    model_list urls;
    model_list_iter cur_url;
    auth_state_cb auth_cb;
    void *auth_cb_ctx;
    auth_next_url_cb next_url; // where to move when the controller cannot be reached, see oidc_failover()
    void *next_url_ctx;
    // what worked before the client moved (the json_object of its configuration, and its provider URL), until the
    // configuration of the controller it moved to arrives: if nothing answers, the client goes back to it
    void *failover_config;
    cstr failover_url;
    auth_mfa_cb mfa_cb;
    struct timeval expiration;
    bool started;
};

// init
int oidc_client_init(uv_loop_t *loop, oidc_client_t *clt,
                     const char *provider, tls_context *tls);
int oidc_client_set_cfg(oidc_client_t *clt, const char *provider);

// configure client
int oidc_client_configure(oidc_client_t *clt, oidc_config_cb);

// acquire access token and start refresh cycle
// oidc_token_cb will be called on first auth and on every refresh
int oidc_client_start(oidc_client_t *clt, oidc_token_cb);

int oidc_client_mfa(oidc_client_t *clt, const char *code);

// CSR (PEM) submitted with every full login so the controller can issue a session
// certificate and bind the tokens to it. rotate=true additionally sends it with the
// next refresh (one time). The string is copied. NULL clears both.
int oidc_client_set_csr(oidc_client_t *clt, const char *csr_pem, bool rotate);

// force token refresh ahead of normal cycle, error if called prior to oidc_client_start
int oidc_client_refresh(oidc_client_t *clt);

// close
int oidc_client_close(oidc_client_t *clt, oidc_close_cb);

#ifdef __cplusplus
};
#endif

#endif //ZITI_SDK_OIDC_H
