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

#ifndef ZITI_SDK_SESSION_CERT_REQ_H
#define ZITI_SDK_SESSION_CERT_REQ_H

// What the auth methods share to ask the controller for a session certificate (a certificate for an API session):
// a key and a CSR for it, the body of the request, the certificate in the answer, and when to ask again.
// Sending the request is up to the method: the path is /edge/client/v1/current-api-session/certificates, and the
// session is identified with the credential of the method (OIDC: a bearer token, legacy: the zt-session header).

#include <json-c/json.h>
#include <stddef.h>
#include <stdint.h>
#include <tlsuv/tls_engine.h>

#ifdef __cplusplus
extern "C" {
#endif

// Makes a CSR (O OpenZiti, OU ziti-sdk, CN common_name) for *key; generates the key with `tls` first if *key is NULL.
// On success *csr_pem is a PEM string that the caller frees with free(), and *key is the key the CSR is for (the
// caller's from here on, whether it was given or generated). A key that this call generated is freed and *key is
// NULL again if the CSR cannot be made. Returns 0, ZITI_KEY_GENERATION_FAILED or ZITI_CSR_GENERATION_FAILED.
int zt_session_cert_csr(tls_context *tls, tlsuv_private_key_t *key, const char *common_name, char **csr_pem);

// The JSON body of the request, {"csr": "<csr_pem>"}: malloc'd, the caller frees it. *len is its length.
char *zt_session_cert_request_body(const char *csr_pem, size_t *len);

// The certificate in the answer to the request, {"data": {"certificate": "<PEM>", ...}}, loaded with `tls`: *cert is
// the caller's to free. Returns 0, or ZITI_WTF if the answer has no certificate or it cannot be loaded (*cert is
// not touched then).
int zt_session_cert_from_response(tls_context *tls, const json_object *resp, tlsuv_certificate_t *cert);

// When to ask for the next certificate, in seconds since the epoch: two thirds of what is left of the lifetime of
// a certificate that expires at `expiration`, but not sooner than 30 seconds from now (one that is about to expire,
// or has, is asked for again in 30 seconds, not in a tight loop). 0 if the expiration is 0 (unknown): such a
// certificate is never renewed, and the caller says so.
int64_t zt_session_cert_due_at(uint64_t expiration);

#ifdef __cplusplus
}
#endif

#endif // ZITI_SDK_SESSION_CERT_REQ_H
