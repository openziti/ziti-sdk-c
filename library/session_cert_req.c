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

#include "session_cert_req.h"

#include <stdbool.h>
#include <string.h>
#include <uv.h>
#include <ziti/errors.h>

#include "internal_model.h"

int zt_session_cert_csr(tls_context *tls, tlsuv_private_key_t *key, const char *common_name, char **csr_pem) {
    *csr_pem = NULL;

    bool generated = false;
    if (*key == NULL) {
        if (tls->generate_key(key) != 0) {
            *key = NULL;
            return ZITI_KEY_GENERATION_FAILED;
        }
        generated = true;
    }

    char *csr = NULL;
    size_t csr_len = 0;
    if (tls->generate_csr_to_pem(*key, &csr, &csr_len,
                                 "O", "OpenZiti",
                                 "OU", "ziti-sdk",
                                 "CN", common_name,
                                 NULL) != 0) {
        if (generated) {
            (*key)->free(*key);
            *key = NULL;
        }
        return ZITI_CSR_GENERATION_FAILED;
    }

    *csr_pem = csr;
    return 0;
}

char *zt_session_cert_request_body(const char *csr_pem, size_t *len) {
    ziti_create_api_cert_req req = {
            .client_cert_csr = (char *) csr_pem, // only read, and not freed: req is not dropped
    };
    return ziti_create_api_cert_req_to_json(&req, 0, len);
}

int zt_session_cert_from_response(tls_context *tls, const json_object *resp, tlsuv_certificate_t *cert) {
    struct json_object *data = NULL;
    if (!json_object_object_get_ex(resp, "data", &data)) {
        return ZITI_WTF;
    }

    ziti_create_api_cert_resp parsed = {0};
    if (ziti_create_api_cert_resp_from_json(&parsed, data) != 0) {
        free_ziti_create_api_cert_resp(&parsed);
        return ZITI_WTF;
    }

    int rc = ZITI_WTF;
    if (parsed.client_cert_pem != NULL && parsed.client_cert_pem[0] != '\0') {
        tlsuv_certificate_t loaded = NULL;
        struct tm expiration;
        if (tls->load_cert(&loaded, parsed.client_cert_pem, strlen(parsed.client_cert_pem)) == 0) {
            // win32crypto loads a PEM block that holds no certificate as an empty one: it has no expiration
            if (loaded->get_expiration(loaded, &expiration) == 0) {
                *cert = loaded;
                rc = 0;
            } else {
                loaded->free(loaded);
            }
        }
    }
    free_ziti_create_api_cert_resp(&parsed);
    return rc;
}

int64_t zt_session_cert_due_at(uint64_t expiration) {
    if (expiration == 0) {
        return 0;
    }

    uv_timeval64_t now;
    uv_gettimeofday(&now);
    int64_t left = (int64_t) expiration - now.tv_sec;
    int64_t wait = (left * 2) / 3;
    if (wait < 30) {
        wait = 30; // also what a certificate that has expired gets: left is negative
    }
    return now.tv_sec + wait;
}
