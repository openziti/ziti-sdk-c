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

#ifndef ZITI_SDK_AUTH_METHOD_H
#define ZITI_SDK_AUTH_METHOD_H

#include "credentials.h"

#ifdef __cplusplus
extern "C" {
#endif

enum AuthenticationMethod {
    LEGACY,
    OIDC
};

static const ziti_auth_query_mfa ZITI_MFA = {
        .type_id = ziti_auth_query_type_MFA,
        .provider = "ziti",
};

typedef enum {
    ZitiAuthStateUnauthenticated,
    ZitiAuthStateAuthStarted,

    ZitiAuthStatePartiallyAuthenticated,
    ZitiAuthStateFullyAuthenticated,

    ZitiAuthImpossibleToAuthenticate,
} ziti_auth_state;

typedef struct ziti_ctx *ziti_context;
typedef struct ziti_auth_method_s ziti_auth_method_t;
// data depends on the state:
//   ZitiAuthStateFullyAuthenticated:       const ziti_credential_t * - the head of a chain (next) of everything the authentication
//                                          produced: the bearer token (JWT or legacy session) followed by at most
//                                          one X509 credential, the cert the context is to present: the
//                                          session cert pair the method holds, else the identity cert. All of
//                                          it is borrowed for the duration of the call, and the pair stays the
//                                          method's: it is freed only after a callback that replaces or clears
//                                          it has returned, so copy what you keep but not the key or the cert.
//   ZitiAuthStatePartiallyAuthenticated:   const ziti_auth_query_mfa *
//   ZitiAuthStateUnauthenticated,
//   ZitiAuthImpossibleToAuthenticate:      const ziti_error *
typedef void (*auth_state_cb)(void *ctx, ziti_auth_state, const void *data);
typedef void (*auth_mfa_cb)(void *ctx, int status);

// Asked when the controller `current` (the URL the auth method is using) cannot be reached: the origin of another
// controller to move to, or NULL. The pointer is only good until the context's controllers change: copy it.
typedef const char *(*auth_next_url_cb)(void *ctx, const char *current);

struct ziti_auth_method_s {
    enum AuthenticationMethod kind;
    int (*set_ext_jwt)(ziti_auth_method_t *self, const char *token);
    int (*set_endpoint)(ziti_auth_method_t *self, const api_path *api);
    int (*set_ca)(ziti_auth_method_t *self, const char *ca);
    // optional (NULL when the method has nowhere else to go): where to move when its controller cannot be reached
    int (*set_failover)(ziti_auth_method_t *self, auth_next_url_cb cb, void *ctx);
    int (*start)(ziti_auth_method_t *self, auth_state_cb cb, void *ctx);
    int (*force_refresh)(ziti_auth_method_t *self);
    const struct timeval* (*expiration)(ziti_auth_method_t *self);
    int (*enroll_mfa)(ziti_auth_method_t *self, void (*cb)(ziti_mfa_enrollment *mfa_enrollment, const ziti_error *err, void *ctx), void *ctx);
    int (*verify_mfa)(ziti_auth_method_t *self, const char *code, void (*cb)(void *, const ziti_error *, void *), void *ctx);
    int (*submit_mfa)(ziti_auth_method_t *self, const char *code, auth_mfa_cb);
    int (*stop)(ziti_auth_method_t *self);
    void (*free)(ziti_auth_method_t *self);
    void (*dump)(struct ziti_auth_method_s *self, int (*printer)(void *arg, const char *fmt, ...), void *ctx);
};

// The method logs in at the first base URL of the edge client API `api`, with the API's path, and the context moves it
// with set_endpoint. It makes its own TLS context, trusting `ca` (PEM or a file path; NULL or empty: the system CA
// store), and presents the identity there, whatever the ziti context presents. NULL if `api` has no base URL or the
// CA does not load. `identity` is lent and read live, it has to outlive the method: with a key the method logs in with
// the cert (decided here), and with a cert it delivers it with the session. An identity without a key gets a session
// cert: the method asks the controller for one, owns it, and delivers it with the session.
ziti_auth_method_t *new_legacy_auth(uv_loop_t *l, const api_path *api, const char *ca, const zt_x509 *identity);
ziti_auth_method_t *new_oidc_auth(uv_loop_t *l, const api_path *api, const char* ca, zt_x509 *x509);

#ifdef __cplusplus
}
#endif

#endif // ZITI_SDK_AUTH_METHOD_H
