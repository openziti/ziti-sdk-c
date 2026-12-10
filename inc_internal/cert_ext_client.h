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

#ifndef ZITI_SDK_CERT_EXT_CLIENT_H
#define ZITI_SDK_CERT_EXT_CLIENT_H

#include "ziti_ctrl.h"

#ifdef __cplusplus
extern "C" {
#endif

// The client of the controller for the extension of the identity cert: the request for the new cert and the one that
// verifies it, which are the requests that the controller wants the identity cert on.
//
// The controller refuses them unless the identity cert is the TLS client cert of the request. The client of the
// controller (ziti_ctrl.h) presents the session pair when it has one, and a connection keeps the cert it was made with.
// So these two requests go out on a client of their own, on a connection of its own, whose TLS context presents the
// identity cert. It talks to the address and the API path that the controller has when it is opened, and sends the
// tokens that the client of the controller has, as they are when a request is made.
//
// A client is for the extension of one authenticator: it is opened with the id of the authenticator, which is the one
// of both requests, and logs with it.
typedef struct cert_ext_client_s cert_ext_client_t;

typedef void (*cert_ext_client_extend_cb)(ziti_extend_cert_authenticator_resp *resp, const ziti_error *err, void *ctx);
typedef void (*cert_ext_client_verify_cb)(void *unused, const ziti_error *err, void *ctx);

// Opens a client of `ctrl` for the extension of the authenticator `authenticator_id` (the client keeps a copy), on
// `tls`, which has to present the identity cert. Takes `tls` (it is freed with the client, after the last request): on
// failure the caller still owns it. The client must be closed before the controller is.
// ZITI_OK; ZITI_INVALID_STATE for a controller that is closed; ZITI_INVALID_CONFIG for an address the client cannot use,
// or for no authenticator id.
int cert_ext_client_open(ziti_controller *ctrl, tls_context *tls, const char *authenticator_id,
                         cert_ext_client_t **clt);

// POST /current-identity/authenticators/{id}/extend: the new cert for `csr`. The callback gets the response (it is the
// callback's to free) or the error, once, also when the request fails to start or the client is closed under it. A NULL
// client is a closed one.
void cert_ext_client_extend(cert_ext_client_t *clt, const char *csr,
                            cert_ext_client_extend_cb cb, void *ctx);

// POST /current-identity/authenticators/{id}/extend-verify: the new cert, said to be the one that was received.
void cert_ext_client_verify(cert_ext_client_t *clt, const char *client_cert,
                            cert_ext_client_verify_cb cb, void *ctx);

// Closes the client: its requests in flight fail (ZITI_DISABLED) and it is freed after them, with its TLS context.
// Closing a client that is closing is nothing, so a callback may close the client it is called for. The client is freed
// on a later turn of the loop: the owner drops its pointer when it closes it, and does not use it after.
void cert_ext_client_close(cert_ext_client_t *clt);

#ifdef __cplusplus
}
#endif

#endif //ZITI_SDK_CERT_EXT_CLIENT_H
