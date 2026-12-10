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

#include "cert_ext_client.h"

#include <ziti/errors.h>

#include "utils.h"

#define CERT_EXT_CLIENT_CONNECT_TIMEOUT 15000
#define CERT_EXT_CLIENT_REQUEST_TIMEOUT 15000

// the log of a client, which is the `clt` in scope (as CTRL_LOG and OIDC_LOG have theirs)
#define EXT_LOG(lvl, fmt, ...) ZITI_LOG(lvl, "cert_ext[%s] " fmt, cstr_str(&clt->authenticator_id), ##__VA_ARGS__)

int code_to_error(const char *code);

struct cert_ext_client_s {
    tlsuv_http_t http; // first: a client that failed to initialize is freed as a tlsuv_http_t
    tls_context *tls;
    ziti_controller *ctrl;
    cstr authenticator_id; // the authenticator that is extended: both requests are for it
    bool closing;
};

// a request in flight: what to call with the answer
struct ext_call {
    cert_ext_client_extend_cb extend_cb; // the answer is a ziti_extend_cert_authenticator_resp
    cert_ext_client_verify_cb verify_cb; // the answer is nothing but its status
    void *ctx;
};

static void deliver(struct ext_call *r, ziti_extend_cert_authenticator_resp *data, const ziti_error *err) {
    if (r->extend_cb) {
        r->extend_cb(data, err, r->ctx);
    } else {
        r->verify_cb(NULL, err, r->ctx);
    }
    free(r);
}

static void fail_with(struct ext_call *r, int err, const char *code, const char *message) {
    ziti_error error = {
            .err = err,
            .code = (char *) code,
            .message = (char *) message,
    };
    deliver(r, NULL, &error);
}

// the error of the answer `resp`: it is delivered as it is, its members are the caller's
static void answer_error(cert_ext_client_t *clt, struct ext_call *r, const tlsuv_http_resp_t *resp, ziti_error *error) {
    error->err = code_to_error(error->code);
    error->http_code = resp->code;
    EXT_LOG(ERROR, "API request[%s] failed code[%s] message[%s]", resp->req->path, error->code, error->message);
    deliver(r, NULL, error);
}

// the answer `resp` is not what was asked for: `message` says why, and is not copied (it is good for this call)
static void invalid_response(cert_ext_client_t *clt, struct ext_call *r, const tlsuv_http_resp_t *resp,
                             const char *message) {
    ziti_error error = {
            .code = (char *) "INVALID_CONTROLLER_RESPONSE",
            .message = (char *) message,
    };
    answer_error(clt, r, resp, &error);
}

// the answer of the controller, or the lack of it
static void ext_call_done(tlsuv_http_resp_t *resp, const char *err, json_object *content, void *ctx) {
    struct ext_call *r = ctx;
    // the request is one of the client, which is not freed before its requests are done
    cert_ext_client_t *clt = resp->req->client->data;

    if (resp->code < 0) {
        // a request that is cancelled is one of a client that is closed: not an error to log
        if (resp->code == UV_ECANCELED) {
            fail_with(r, ZITI_DISABLED, ziti_errorstr(ZITI_DISABLED), ziti_errorstr(ZITI_DISABLED));
            return;
        }

        // tlsuv sets the status to what it knows about the failure (a TLS handshake that fails is always
        // UV_ECONNABORTED, the status says why)
        const char *reason = (err != NULL && err[0] != '\0') ? err : uv_strerror(resp->code);
        EXT_LOG(WARN, "request[%s] failed: %d(%s)", resp->req->path, resp->code, reason);
        fail_with(r, ZITI_CONTROLLER_UNAVAILABLE, "CONTROLLER_UNAVAILABLE", reason);
        return;
    }

    const bool ok = resp->code / 100 == 2;
    if (ok && r->extend_cb == NULL) {
        deliver(r, NULL, NULL);
        return;
    }

    if (content == NULL) {
        invalid_response(clt, r, resp, err != NULL ? err : "unexpected response");
        return;
    }

    json_object *err_json = json_object_object_get(content, "error");
    if (err_json) {
        ziti_error error = {};
        if (ziti_error_from_json(&error, err_json) == 0 && error.code != NULL) {
            answer_error(clt, r, resp, &error);
        } else {
            invalid_response(clt, r, resp, json_object_get_string(err_json));
        }
        free_ziti_error(&error);   // what the parser allocated, if it did
        return;
    }

    if (!ok) {
        invalid_response(clt, r, resp, resp->status != NULL ? resp->status : "unexpected response");
        return;
    }

    ziti_extend_cert_authenticator_resp *data = NULL;
    json_object *data_json = json_object_object_get(content, "data");
    if (data_json == NULL || ziti_extend_cert_authenticator_resp_ptr_from_json(&data, data_json) < 0) {
        invalid_response(clt, r, resp, "unexpected response JSON");
        return;
    }
    // the cert is what the extension is for, and its caller takes it to be there
    if (data->client_cert_pem == NULL) {
        free_ziti_extend_cert_authenticator_resp_ptr(data);
        invalid_response(clt, r, resp, "no certificate in the response");
        return;
    }
    deliver(r, data, NULL);
}

// the tokens of the client of the controller as they are now, put on the request in the order that its own requests
// have them (tlsuv adds a header to the front of the list, and a request takes the list of its client the same way)
static void set_token_headers(const ziti_controller *ctrl, tlsuv_http_req_t *req) {
    tlsuv_http_hdr *h;
    LIST_FOREACH(h, &ctrl->client->headers, _next) {
        if (strcasecmp(h->name, HTTP_AUTHORIZATION) == 0 || strcasecmp(h->name, HTTP_ZT_SESSION) == 0) {
            tlsuv_http_req_header(req, h->name, h->value);
        }
    }
}

// whether a request can go out: if it cannot, `r` has its answer
static bool ready(cert_ext_client_t *clt, struct ext_call *r) {
    // no client, or one that is closed (the context is stopped), or a controller that is closed
    if (clt == NULL || clt->closing || clt->ctrl->client == NULL) {
        fail_with(r, ZITI_DISABLED, ziti_errorstr(ZITI_DISABLED), ziti_errorstr(ZITI_DISABLED));
        return false;
    }
    if (!clt->ctrl->has_token) {
        EXT_LOG(WARN, "no API session");
        fail_with(r, ZITI_AUTHENTICATION_FAILED, "UNAUTHORIZED", "no api session token set for ziti_controller");
        return false;
    }
    return true;
}

static void on_init_failed(tlsuv_http_t *http) {
    free(http);
}

static void on_closed(tlsuv_http_t *http) {
    cert_ext_client_t *clt = http->data;
    clt->tls->free_ctx(clt->tls);
    cstr_drop(&clt->authenticator_id);
    free(clt);
}

int cert_ext_client_open(ziti_controller *ctrl, tls_context *tls, const char *authenticator_id,
                         cert_ext_client_t **out) {
    if (ctrl->client == NULL) {
        return ZITI_INVALID_STATE;
    }
    if (authenticator_id == NULL || authenticator_id[0] == '\0') {
        return ZITI_INVALID_CONFIG;
    }

    cert_ext_client_t *clt = calloc(1, sizeof(*clt));
    if (tlsuv_http_init(ctrl->loop, &clt->http, cstr_str(&ctrl->url)) != 0) {
        if (tlsuv_http_close(&clt->http, on_init_failed) != 0) {
            free(clt);
        }
        return ZITI_INVALID_CONFIG;
    }

    clt->http.data = clt;
    clt->tls = tls;
    clt->ctrl = ctrl;
    clt->authenticator_id = cstr_from(authenticator_id);
    tlsuv_http_set_ssl(&clt->http, tls);
    tlsuv_http_connect_timeout(&clt->http, CERT_EXT_CLIENT_CONNECT_TIMEOUT);
    tlsuv_http_request_timeout(&clt->http, CERT_EXT_CLIENT_REQUEST_TIMEOUT);
    const api_path *path = ctrl->version.api_versions ? model_map_get(&ctrl->version.api_versions->edge, "v1") : NULL;
    tlsuv_http_set_path_prefix(&clt->http, path ? path->path : "");

    *out = clt;
    return ZITI_OK;
}

void cert_ext_client_extend(cert_ext_client_t *clt, const char *csr,
                            cert_ext_client_extend_cb cb, void *ctx) {
    struct ext_call *r = calloc(1, sizeof(*r));
    r->extend_cb = cb;
    r->ctx = ctx;

    if (!ready(clt, r)) {
        return;
    }

    ziti_extend_cert_authenticator_req extend_req;
    extend_req.client_cert_csr = csr;
    cstr path = cstr_from_fmt("/current-identity/authenticators/%s/extend", cstr_str(&clt->authenticator_id));
    EXT_LOG(DEBUG, "starting POST[%s]", cstr_str(&path));
    tlsuv_http_req_t *req = ziti_json_post_model(&clt->http, cstr_str(&path), ziti_extend_cert_authenticator_req,
                                                 &extend_req, ext_call_done, r);
    cstr_drop(&path);
    if (req == NULL) {
        fail_with(r, ZITI_INVALID_STATE, ziti_errorstr(ZITI_INVALID_STATE), "the request cannot be written");
        return;
    }
    set_token_headers(clt->ctrl, req);
}

void cert_ext_client_verify(cert_ext_client_t *clt, const char *client_cert,
                            cert_ext_client_verify_cb cb, void *ctx) {
    struct ext_call *r = calloc(1, sizeof(*r));
    r->verify_cb = cb;
    r->ctx = ctx;

    if (!ready(clt, r)) {
        return;
    }

    ziti_verify_extend_cert_authenticator_req verify_req;
    verify_req.client_cert = client_cert;
    cstr path = cstr_from_fmt("/current-identity/authenticators/%s/extend-verify", cstr_str(&clt->authenticator_id));
    EXT_LOG(DEBUG, "starting POST[%s]", cstr_str(&path));
    tlsuv_http_req_t *req = ziti_json_post_model(&clt->http, cstr_str(&path),
                                                 ziti_verify_extend_cert_authenticator_req, &verify_req,
                                                 ext_call_done, r);
    cstr_drop(&path);
    if (req == NULL) {
        fail_with(r, ZITI_INVALID_STATE, ziti_errorstr(ZITI_INVALID_STATE), "the request cannot be written");
        return;
    }
    set_token_headers(clt->ctrl, req);
}

void cert_ext_client_close(cert_ext_client_t *clt) {
    if (clt == NULL || clt->closing) {
        return;
    }
    clt->closing = true;
    tlsuv_http_close(&clt->http, on_closed);
}
