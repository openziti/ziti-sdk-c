// Copyright (c) 2022-2026.  NetFoundry Inc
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

#include <ctype.h>
#include <inttypes.h>
#include <stdlib.h>

#include "utils.h"
#include "zt_internal.h"
#include <ziti_ctrl.h>
#include <tlsuv/http.h>
#include <assert.h>


#define DEFAULT_PAGE_SIZE 25
#define ZITI_CTRL_KEEPALIVE 0
#define ZITI_CTRL_TIMEOUT 15000
// one minute in millis
#define ONE_MINUTE (1 * 60 * 1000)

const char *const ERROR_CODE_UNAUTHORIZED = "UNAUTHORIZED";
const char *const ERROR_MSG_NO_API_SESSION_TOKEN = "no api session token set for ziti_controller";

#undef MODEL_API
#define MODEL_API static

#define PAGINATION_MODEL(XX, ...) \
XX(limit, model_number, none, limit, __VA_ARGS__) \
XX(offset, model_number, none, offset, __VA_ARGS__) \
XX(total, model_number, none, totalCount, __VA_ARGS__) \

DECLARE_MODEL(resp_pagination, PAGINATION_MODEL)

#define RESP_META_MODEL(XX, ...) \
XX(pagination,resp_pagination,none,pagination, __VA_ARGS__)

DECLARE_MODEL(resp_meta, RESP_META_MODEL)

IMPL_MODEL(resp_pagination, PAGINATION_MODEL)

IMPL_MODEL(resp_meta, RESP_META_MODEL)

int code_to_error(const char *code) {

#define CODE_MAP(XX) \
XX(NOT_FOUND, ZITI_NOT_FOUND)                           \
XX(CONTROLLER_UNAVAILABLE, ZITI_CONTROLLER_UNAVAILABLE) \
XX(NO_ROUTABLE_INGRESS_NODES, ZITI_GATEWAY_UNAVAILABLE) \
XX(NO_EDGE_ROUTERS_AVAILABLE, ZITI_GATEWAY_UNAVAILABLE) \
XX(INVALID_AUTHENTICATION, ZITI_AUTHENTICATION_FAILED)  \
XX(REQUIRES_CERT_AUTH, ZITI_AUTHENTICATION_FAILED)      \
XX(UNAUTHORIZED, ZITI_AUTHENTICATION_FAILED)            \
XX(INVALID_POSTURE, ZITI_INVALID_POSTURE)               \
XX(INVALID_AUTH, ZITI_AUTHENTICATION_FAILED)            \
XX(MFA_INVALID_TOKEN, ZITI_MFA_INVALID_TOKEN)           \
XX(MFA_EXISTS, ZITI_MFA_EXISTS)                         \
XX(MFA_NOT_ENROLLED, ZITI_MFA_NOT_ENROLLED)             \
XX(INVALID_ENROLLMENT_TOKEN, ZITI_JWT_INVALID)          \
XX(INVALID_CONTROLLER_RESPONSE, ZITI_INVALID_STATE)     \
XX(NOT_IMPLEMENTED, ZITI_NOT_SUPPORTED)                 \
XX(CERT_IN_USE, ZITI_CERT_IN_USE)                       \
XX(CERT_FAILED_VALIDATION, ZITI_CERT_FAILED_VALIDATION) \
XX(MISSING_CERT_CLAIM, ZITI_MISSING_CERT_CLAIM)         \
XX(COULD_NOT_VALIDATE, ZITI_NOT_AUTHORIZED)             \
XX(ENROLLMENT_IDENTITY_ALREADY_ENROLLED, ZITI_ALREADY_ENROLLED) \
XX(INVALID_ENROLLMENT_NOT_ALLOWED, ZITI_ENROLLMENT_NOT_ALLOWED)


#define CODE_MATCH(c, err) if (strcmp(code,#c) == 0) return err;

    if (code == NULL) { return ZITI_OK; }

    CODE_MAP(CODE_MATCH)

    ZITI_LOG(WARN, "unmapped error code: %s", code);
    return ZITI_WTF;
}

#define CTRL_LOG(lvl, fmt, ...) ZITI_LOG(lvl, "ctrl[%s] " fmt, \
cstr_str(&ctrl->url), ##__VA_ARGS__)

#define MAKE_RESP(ctrl, cb, parser, ctx) prepare_resp(ctrl, (ctrl_resp_cb_t)(cb), (body_parse_fn)(parser), ctx)

typedef struct ctrl_resp ctrl_resp_t;
typedef void (*ctrl_cb_t)(void *, const ziti_error *, ctrl_resp_t *);
typedef void (*ctrl_resp_cb_t)(void *, const ziti_error *, void *);
typedef int (*body_parse_fn)(void *, json_object *);

enum ctrl_content_type {
    ctrl_content_text,
    ctrl_content_json,
};

struct ctrl_resp {
    int status;
    enum ctrl_content_type resp_content;
    void *content_proc;
    void *content;
    json_object *resp_json;

    uv_timeval64_t start;
    uv_timeval64_t all_start;

    bool paging;
    cstr base_path;
    unsigned int limit;
    unsigned int total;
    unsigned int recd;

    body_parse_fn body_parse_func;
    ctrl_resp_cb_t resp_cb;

    void *ctx;

    char *new_address;
    ziti_controller *ctrl;

    ctrl_cb_t ctrl_cb;
};

static void internal_version_cb(ziti_ctrl_version *v, ziti_error *e, struct ctrl_resp *resp);
static void internal_get_version(ziti_controller *ctrl);

static void ctrl_set_auth_headers(ziti_controller *ctrl);

static struct ctrl_resp *prepare_resp(ziti_controller *ctrl, ctrl_resp_cb_t cb, body_parse_fn parser, void *ctx);

static void ctrl_paging_req(struct ctrl_resp *resp);

static void ctrl_default_cb(void *s, const ziti_error *e, struct ctrl_resp *resp);

static void ctrl_body_cb(tlsuv_http_req_t *req, char *b, ssize_t len);

static tlsuv_http_req_t *
start_request(tlsuv_http_t *http, const char *method, const char *path, tlsuv_http_resp_cb cb, struct ctrl_resp *resp) {
    ziti_controller *ctrl = resp->ctrl;
    uv_gettimeofday(&resp->start);
    CTRL_LOG(DEBUG, "starting %s[%s]", method, path);
    // a closed client (or none, after ziti_ctrl_close) starts no request: it fails now, as the close fails the
    // requests it cancels, and `resp` is gone when this returns
    tlsuv_http_req_t *req = http ? tlsuv_http_req(http, method, path, cb, resp) : NULL;
    if (req == NULL) {
        CTRL_LOG(DEBUG, "%s[%s] not started: the client is closed", method, path);
        ziti_error err = {
                .err = ZITI_DISABLED,
                .code = (char *) ziti_errorstr(ZITI_DISABLED),
                .message = (char *) uv_strerror(UV_ECANCELED),
        };
        (resp->ctrl_cb ? resp->ctrl_cb : ctrl_default_cb)(NULL, &err, resp);
        return NULL;
    }
    ctrl->active_reqs++;
    return req;
}

static const char *find_header(tlsuv_http_resp_t *r, const char *name) {
    tlsuv_http_hdr *h;
    LIST_FOREACH(h, &r->headers, _next) {
        if (strcasecmp(h->name, name) == 0) {
            return h->value;
        }
    }
    return NULL;
}

static void ctrl_resp_cb(tlsuv_http_resp_t *r, void *data) {
    struct ctrl_resp *resp = data;
    ziti_controller *ctrl = resp->ctrl;

    assert(ctrl->active_reqs > 0);
        ctrl->active_reqs--;

    resp->status = r->code;
    if (r->code < 0) {
        int e = ZITI_CONTROLLER_UNAVAILABLE;
        const char *code = "CONTROLLER_UNAVAILABLE";

        // tlsuv sets the status to what it knows about the failure: a failed TLS handshake is always
        // UV_ECONNABORTED, the status says why (e.g. the certificate is not trusted)
        const char *reason = (r->status != NULL && r->status[0] != '\0') ? r->status : uv_strerror(r->code);

        // cancellation is cased by closing of ziti context
        // do not log error
        if (r->code == UV_ECANCELED) {
            e = ZITI_DISABLED;
            code = ziti_errorstr(ZITI_DISABLED);
        } else {
            CTRL_LOG(WARN, "request[%s] failed: %d(%s)", r->req->path, r->code, reason);

            if (ctrl->active_reqs == 0) {
                CTRL_LOG(INFO, "attempting to switch endpoint");
                const char *next_ep = ziti_ctrl_next_ep(ctrl, cstr_str(&ctrl->url), ZITI_CTRL_API_EDGE);
                if (next_ep != NULL) {
                    CTRL_LOG(INFO, "switching to endpoint[%s]", next_ep);
                    cstr_assign(&ctrl->url, next_ep);
                    tlsuv_http_set_url(ctrl->client, next_ep);
                    internal_get_version(ctrl);
                }
            }
        }

        ziti_error err = {
                .err = e,
                .code = (char *) code,
                .message = (char *) reason,
        };

        (resp->ctrl_cb ? resp->ctrl_cb : ctrl_default_cb)(NULL, &err, resp);
    } else {
        CTRL_LOG(VERBOSE, "received headers %s[%s]", r->req->method, r->req->path);
        r->body_cb = ctrl_body_cb;

        const char *hv;
        if ((hv = find_header(r, HTTP_CONTENT_TYPE)) != NULL &&
            strncmp(hv, APPLICATION_JSON, strlen(APPLICATION_JSON)) == 0) {
            resp->resp_content = ctrl_content_json;
            resp->content_proc = json_tokener_new();
        } else {
            resp->resp_content = ctrl_content_text;
            resp->content_proc = new_string_buf();
            if (resp->body_parse_func) {
                CTRL_LOG(ERROR, "received unexpected content: %s", hv);
            }
        }

        const char *new_addr = find_header(r, "ziti-ctrl-address");
        if (new_addr) {
            FREE(resp->new_address);
            resp->new_address = strdup(new_addr);
        }

        const char *instance_id = find_header(r, "ziti-instance-id");
        if (instance_id) {
            if (!cstr_equals(&ctrl->instance_id, instance_id) &&
                resp->ctrl_cb != (ctrl_cb_t)internal_version_cb) {
                CTRL_LOG(DEBUG, "controller restart detected. requesting version information");
                internal_get_version(ctrl);
            }
            cstr_assign(&ctrl->instance_id, instance_id);
        }
    }
}

// The key of an endpoint is the origin of its URL in one canonical form, so that every URL of a controller (the one
// of an identity file, the edge API address the controller lists, the address it redirects to) finds the same entry:
// the scheme and the host in lower case, and no port that is the default of the scheme. It is a URL that can be
// connected to. A URL that cannot be parsed is its own key.
static cstr endpoint_key(const char *url) {
    struct tlsuv_url_s u = {0};
    if (tlsuv_parse_url(&u, url) != 0 || u.scheme_len == 0 || u.hostname_len == 0) {
        return cstr_from(url);
    }

    cstr key = cstr_from_fmt("%.*s://%.*s", (int) u.scheme_len, u.scheme, (int) u.hostname_len, u.hostname);
    for (char *c = cstr_data(&key); *c != '\0'; c++) {
        *c = (char) tolower((unsigned char) *c);
    }

    const bool plain = u.scheme_len == 4 && strncasecmp(u.scheme, "http", 4) == 0;
    if (u.port != 0 && u.port != (plain ? 80 : 443)) {
        cstr_append_fmt(&key, ":%d", u.port);
    }
    return key;
}

static void ctrl_default_cb(void *s, const ziti_error *e, struct ctrl_resp *resp) {
    ziti_controller *ctrl = resp->ctrl;

    // The address is the one the controller is configured with, "https://host:443" for one on the default port,
    // and is compared as the origin that it is: it is a move only if it is another endpoint than the current one.
    cstr new_key = resp->new_address ? endpoint_key(resp->new_address) : cstr_init();
    cstr old_key = resp->new_address ? endpoint_key(cstr_str(&ctrl->url)) : cstr_init();
    if (resp->new_address && !cstr_equals(&old_key, cstr_str(&new_key))) {
        CTRL_LOG(INFO, "controller supplied new address[%s]", resp->new_address);

        ziti_controller_detail *detail = model_map_remove(&ctrl->endpoints, cstr_str(&old_key));
        if (model_map_get(&ctrl->endpoints, cstr_str(&new_key)) != NULL) {
            // the list of controllers has it already, with its id and its state
            if (detail != NULL) {
                free_ziti_controller_detail_ptr(detail);
            }
        } else {
            if (detail == NULL) {
                detail = alloc_ziti_controller_detail();
            }
            FREE(detail->name);
            detail->name = strdup(resp->new_address);
            model_map_set(&ctrl->endpoints, cstr_str(&new_key), detail);
        }

        cstr_assign(&ctrl->url, cstr_str(&new_key));
        tlsuv_http_set_url(ctrl->client, cstr_str(&ctrl->url));

        if (ctrl->redirect_cb) {
            ctrl->redirect_cb(resp->new_address, ctrl->cb_ctx);
        }
    }
    cstr_drop(&new_key);
    cstr_drop(&old_key);

    if (resp->resp_cb) {
        resp->resp_cb(s, e, resp->ctx);
    }

    FREE(resp->new_address);
    cstr_drop(&resp->base_path);
    if (resp->resp_json != NULL) {
        json_object_put(resp->resp_json);
    }
    if (resp->content_proc != NULL) {
        if (resp->resp_content == ctrl_content_json)
            json_tokener_free(resp->content_proc);
        else {
            string_buf_free(resp->content_proc);
            FREE(resp->content_proc);
        }
    }
    free(resp);
}

// the controllers the controller lists replace the endpoints, when the list differs from them
void ziti_ctrl_set_endpoints(ziti_controller *ctrl, ziti_controller_detail_array arr) {
    ziti_controller_detail *d;
    bool change = false;
    model_map new_eps = {0};

    FOR (d, arr) {
        api_address *addr = NULL;
        MODEL_LIST_FOREACH(addr, d->apis.edge) {
            CTRL_LOG(VERBOSE, "%s/%s", addr->version, addr->url);
            if (addr->version && strcmp(addr->version, "v1") == 0) {
                break;
            }
            addr = NULL;
        }

        if (addr != NULL) {
            cstr key = endpoint_key(addr->url);
            ziti_controller_detail *same = model_map_set(&new_eps, cstr_str(&key), d);
            if (same != NULL) { // listed at one origin: one endpoint, the later one
                CTRL_LOG(DEBUG, "two controllers are listed at %s, using the later one", cstr_str(&key));
                free_ziti_controller_detail_ptr(same);
            }

            ziti_controller_detail *old_detail = model_map_get(&ctrl->endpoints, cstr_str(&key));
            cstr_drop(&key);
            if (old_detail == NULL) { // new controller discovered
                change = true;
            } else {
                change = change || (old_detail->is_online != d->is_online);
            }
        } else {
            CTRL_LOG(DEBUG, "ctrl[%s] has no edge/v1 endpoint", d->name);
            free_ziti_controller_detail_ptr(d);
        }
    }

    if (model_map_size(&new_eps) == 0) {
        CTRL_LOG(WARN, "empty new controller list");
    } else if (change || (model_map_size(&new_eps) != model_map_size(&ctrl->endpoints))) {
        model_map old = ctrl->endpoints;
        ctrl->endpoints = new_eps;
        model_map_clear(&old, (void (*)(void *)) free_ziti_controller_detail_ptr);
        if (ctrl->capabilities.ha && ctrl->change_cb) {
            ctrl->change_cb(ctrl->cb_ctx, &ctrl->endpoints);
        }
    } else {
        CTRL_LOG(VERBOSE, "no ctrl list change");
        model_map_clear(&new_eps, (void (*)(void *)) free_ziti_controller_detail_ptr);
    }
    free(arr);
}

static void internal_ctrl_list_cb(ziti_controller_detail_array arr, const ziti_error *err, void *ctx) {
    ziti_controller *ctrl = ctx;

    if (err) {
        CTRL_LOG(WARN, "failed to get list of HA controllers: %s", err->message);
        return;
    }

    ziti_ctrl_set_endpoints(ctrl, arr);
}

static void internal_version_cb(ziti_ctrl_version *v, ziti_error *e, struct ctrl_resp *resp) {
    ziti_controller *ctrl = resp->ctrl;
    if (e) {
        CTRL_LOG(WARN, "%s(%s)", e->code, e->message);
    }

    if (v) {
        if (ctrl->version.version != NULL && v->version != NULL &&
            strcmp(ctrl->version.version, v->version) != 0) {
            CTRL_LOG(INFO, "controller updated to %s(%s)[%s]",
                     v->version, v->revision, v->build_date);
        }
        model_map_clear(&ctrl->build_flags, NULL);
        for (int idx = 0; v->build_flags != NULL && v->build_flags[idx] != NULL; idx++) {
            CTRL_LOG(DEBUG, "controller build flag: %s", v->build_flags[idx]);
            model_map_set(&ctrl->build_flags, v->build_flags[idx], (void*)1);
        }
        free_ziti_ctrl_version(&ctrl->version);
        ctrl->version = *v;

        api_path *path = NULL;
        api_path *oidc_path = NULL;
        if (v->api_versions) {
            path = model_map_get(&v->api_versions->edge, "v1");
            oidc_path = model_map_get(&ctrl->version.api_versions->oidc, "v1");
        }

        if (path) {
            tlsuv_http_set_path_prefix(resp->ctrl->client, path->path);
        } else {
            CTRL_LOG(WARN, "controller did not provide expected(v1) API version path");
        }
        memset(&ctrl->capabilities, 0, sizeof(ctrl->capabilities));
        for (int idx = 0; ctrl->version.capabilities != NULL && ctrl->version.capabilities[idx] != NULL; idx++) {
            model_string name = ctrl->version.capabilities[idx];
            ziti_ctrl_cap cap = ziti_ctrl_caps.value_of(name);
            switch (cap) {
            case ziti_ctrl_cap_OIDC_AUTH:
                if (oidc_path) {
                    ctrl->capabilities.oidc_auth = true;
                } else {
                    CTRL_LOG(WARN, "controller reported OIDC_AUTH capability without OIDC API version");
                }
                break;
            case ziti_ctrl_cap_OIDC_AUTH_WITH_CSR:
                ctrl->capabilities.oidc_auth_csr = true;
                break;
            case ziti_ctrl_cap_HA_CONTROLLER:
                ctrl->capabilities.ha = true;
                break;
            case ziti_ctrl_cap_Unknown: 
            default:
                CTRL_LOG(WARN, "controller provided unknown capability: %s", name);
                break;
            }
        }

        // data was moved to ctrl.version
        free(v);
        v = &ctrl->version;
    }

    if (ctrl->version_cb) {
        ctrl->version_cb(v, e, ctrl->version_cb_ctx);
    }

    ctrl->version_req = NULL;
    ctrl->version_cb = NULL;
    ctrl->version_cb_ctx = NULL;

    ctrl_default_cb(NULL, e, resp);
}

void ziti_ctrl_set_legacy(ziti_controller *ctrl, bool legacy) {
    ctrl->legacy = legacy;
}

void ziti_ctrl_clear_auth(ziti_controller *ctrl) {
    ctrl->has_token = false;
    cstr_clear(&ctrl->token);
    model_map_clear(&ctrl->ext_tokens, free);
    if (ctrl->client) {
        CTRL_LOG(DEBUG, "clearing api session token for ziti_controller");
        ctrl_set_auth_headers(ctrl);
    }
}

static void ctrl_service_cb(ziti_service **services, ziti_error *e, struct ctrl_resp *resp) {
    ziti_service *s = services != NULL ? services[0] : NULL;
    ctrl_default_cb(s, e, resp);
    free(services);
}

static void free_body_cb(tlsuv_http_req_t * UNUSED(req), char *body, ssize_t UNUSED(len)) {
    free(body);
}

// `body` (allocated) is the request's from here: if the request does not take it (there is none, its client being
// closed), it is freed now
static void ctrl_req_body(tlsuv_http_req_t *req, char *body, size_t len) {
    if (tlsuv_http_req_data(req, body, len, free_body_cb) != 0) {
        free(body);
    }
}

static void ctrl_body_cb(tlsuv_http_req_t *req, char *b, ssize_t len) {
    struct ctrl_resp *resp = req->data;
    ziti_controller *ctrl = resp->ctrl;

    if (len > 0) {
        if (resp->resp_content == ctrl_content_json) {
            if (resp->content == NULL) {
                CTRL_LOG(VERBOSE, "HTTP RESPONSE: %.*s", (int)len, b);
                resp->content = json_tokener_parse_ex(resp->content_proc, b, (int) len);
                if (resp->content == NULL && json_tokener_get_error(resp->content_proc) != json_tokener_continue) {
                    CTRL_LOG(WARN, "parsing error: %s",
                             json_tokener_error_desc(json_tokener_get_error(resp->content_proc)));
                }
            } else {
                CTRL_LOG(WARN, "dropping unexpected extra data after JSON payload: %.*s",
                         (int)len, b);
            }
        } else {
            string_buf_appendn(resp->content_proc, b, len);
        }
    } else if (len == UV_EOF) {
        void *resp_obj = NULL;
        uv_timeval64_t now;
        uv_gettimeofday(&now);

        ziti_error error = {};
        if (resp->resp_content == ctrl_content_text) {
            if (resp->body_parse_func) {
                error.code = strdup("INVALID_CONTROLLER_RESPONSE");
                error.message = strdup("received non-JSON response");
            } else {
                resp_obj = string_buf_to_string(resp->content_proc, NULL);
            }
            string_buf_free(resp->content_proc);
            FREE(resp->content_proc);
        } else {
            json_object *err_json = json_object_object_get(resp->content, "error");
            if (err_json) {
                if (ziti_error_from_json(&error, err_json) != 0) {
                    error.code = strdup("INVALID_CONTROLLER_RESPONSE");
                    error.message = strdup(json_object_get_string(err_json));
                }
            } else if (req->resp.code == 501) {
                // a controller that has the operation in its API and no handler for it answers with a plain string
                error.code = strdup("NOT_IMPLEMENTED");
                error.message = strdup(json_object_is_type(resp->content, json_type_string) ?
                                       json_object_get_string(resp->content) : "operation is not implemented");
            }
            resp_meta meta = {0};
            resp_meta_from_json(&meta, json_object_object_get(resp->content, "meta"));
            json_object *data = json_object_object_get(resp->content, "data");
            data = json_object_get(data);
            json_object_put(resp->content);
            resp->content = NULL;

            if (resp->paging) {
                bool last_page = meta.pagination.total <=
                                 meta.pagination.offset + meta.pagination.limit;
                if (json_object_get_type(data) == json_type_array) {
                    resp->recd += json_object_array_length(data);
                    if (resp->resp_json == NULL) {
                        resp->resp_json = data;
                    } else {
                        for (int idx = 0; idx < json_object_array_length(data); idx++) {
                            json_object *o = json_object_array_get_idx(data, idx);
                            json_object_array_add(resp->resp_json, json_object_get(o));
                        }
                        json_object_put(data);
                        data = NULL;
                    }
                    CTRL_LOG(DEBUG, "received %d/%d for paging request GET[%s]",
                             resp->recd, (int)meta.pagination.total, cstr_str(&resp->base_path));
                }
                if (!last_page) {
                    json_tokener_free(resp->content_proc);
                    resp->content_proc = NULL;
                    ctrl_paging_req(resp);
                    return;
                }
                uint64_t elapsed = (now.tv_sec * 1000000 + now.tv_usec) - (resp->all_start.tv_sec * 1000000 + resp->all_start.tv_usec);
                CTRL_LOG(DEBUG, "completed paging request GET[%s] in %" PRIu64 ".%03" PRIu64 " s",
                         cstr_str(&resp->base_path), elapsed / 1000000, (elapsed / 1000) % 1000);

            } else {
                uint64_t elapsed = (now.tv_sec * 1000000 + now.tv_usec) - (resp->start.tv_sec * 1000000 + resp->start.tv_usec);
                CTRL_LOG(DEBUG, "completed %s[%s] in %" PRIu64 ".%03" PRIu64 " s",
                         req->method, req->path, elapsed / 1000000, (elapsed / 1000) % 1000);
                resp->resp_json = data;
            }
            
            if (resp->body_parse_func && resp->resp_json != NULL) {
                if (resp->body_parse_func(&resp_obj, resp->resp_json) < 0) {
                    CTRL_LOG(ERROR, "error parsing response data for req[%s]", req->path);
                    error.code = strdup("INVALID_CONTROLLER_RESPONSE");
                    error.message = strdup("unexpected response JSON");
                }
                json_object_put(resp->resp_json);
                resp->resp_json = NULL;
                json_tokener_free(resp->content_proc);
                resp->content_proc = NULL;
            }
        }

        if (error.code) {
            error.err = code_to_error(error.code);
            error.http_code = req->resp.code;

            CTRL_LOG(ERROR, "API request[%s] failed code[%s] message[%s]",
                     req->path, error.code, error.message);
        }
        if (error.err != ZITI_OK) {
            resp->ctrl_cb(NULL, &error, resp);
        } else {
            resp->ctrl_cb(resp_obj, NULL, resp);
        }
        free_ziti_error(&error);
    } else {
        CTRL_LOG(WARN, "failed to read response body: %zd[%s]", len, uv_strerror(len));
        if (resp->resp_content == ctrl_content_json) {
            json_tokener_free(resp->content_proc);
            json_object_put(resp->content);
            resp->content = NULL;
            json_object_put(resp->resp_json);
            resp->resp_json = NULL;
        } else {
            string_buf_free(resp->content_proc);
            FREE(resp->content_proc);
        }
        resp->content_proc = NULL;
        ziti_error err = {
                .err = ZITI_CONTROLLER_UNAVAILABLE,
                .code = "CONTROLLER_UNAVAILABLE",
                .message = (char *) uv_strerror((int)len),
        };

        if (len == UV_ECANCELED) {
            err.err = ZITI_DISABLED;
            err.code = "CONTEXT_DISABLED";
        }
        resp->ctrl_cb(NULL, &err, resp);
    }
}

// Whether the controller serves the v1 of `api`. One known only by the URL it was configured with has no list of
// APIs yet, and not knowing is no reason to leave it out; one the list shows without the API is left out.
static bool serves_api(ziti_controller_detail *d, ziti_ctrl_api api) {
    if (d == NULL || model_list_size(&d->apis.edge) == 0) {
        return true;
    }
    model_list apis = api == ZITI_CTRL_API_OIDC ? d->apis.oidc : d->apis.edge;
    api_address *addr;
    MODEL_LIST_FOREACH(addr, apis) {
        if (addr->version && strcmp(addr->version, "v1") == 0) {
            return true;
        }
    }
    return false;
}

// pick next random endpoint, among the ones that serve `api`
const char* ziti_ctrl_next_ep(ziti_controller *ctrl, const char *current, ziti_ctrl_api api) {
    if(model_map_size(&ctrl->endpoints) == 0) {
        CTRL_LOG(WARN, "empty endpoints map");
        return NULL;
    }
    uint64_t now = uv_now(ctrl->loop);
    ziti_controller_detail *curr = NULL;
    if (current) {
        cstr current_key = endpoint_key(current);
        curr = model_map_get(&ctrl->endpoints, cstr_str(&current_key));
        cstr_drop(&current_key);
    }

    if (curr) {
        // Every failed request reports its endpoint. One that fails while the cooldown runs does not
        // restart it: at the speed a failing loop spins, the minute would never be over and the
        // endpoint never tried again. A failure after the minute is the answer to that new try.
        if (curr->is_online || curr->offline_time == 0 || curr->offline_time + ONE_MINUTE < now) {
            curr->offline_time = (model_number)now;
        }
        curr->is_online = false;
    }

    model_list online = {};
    model_list check = {};
    const char *url;
    ziti_controller_detail *d;
    MODEL_MAP_FOREACH(url, d, &ctrl->endpoints) {
        if (!serves_api(d, api)) {
            continue;
        }
        if (d == NULL || d->is_online) {
            model_list_append(&online, (void*)url);
        } else if (d->offline_time == 0 || d->offline_time + ONE_MINUTE < now) {
            model_list_append(&check, (void*)url);
        }
    }
    const char *next = NULL;
    if (model_list_size(&online) > 0) {
        int rand = (int) (uv_now(ctrl->loop) % model_list_size(&online));
        model_list_iter it = model_list_iterator(&online);
        for (int i = 0; i < rand; i++) {
            it = model_list_it_next(it);
        }
        next = model_list_it_element(it);
    } else if (model_list_size(&check) > 0) {
        model_list_iter it = model_list_iterator(&check);

        // no controller is online just try random one from the list
        int rand = (int) (uv_now(ctrl->loop) % model_list_size(&check));
        for (int i = 0; i < rand; i++) {
            it = model_list_it_next(it);
        }
        next = model_list_it_element(it);
    } else {
        CTRL_LOG(WARN, "no controllers are online");
    }
    model_list_clear(&online, NULL);
    model_list_clear(&check, NULL);
    return next;
}

int ziti_ctrl_init(uv_loop_t *loop, ziti_controller *ctrl, model_list *urls, tls_context *tls) {
    *ctrl = (ziti_controller){0};
    if (model_list_size(urls) == 0) {
        ZITI_LOG(ERROR, "no ziti controller endpoints");
        return ZITI_INVALID_CONFIG;
    }
    ctrl->page_size = DEFAULT_PAGE_SIZE;
    ctrl->loop = loop;
    memset(&ctrl->version, 0, sizeof(ctrl->version));

    const char *ep;
    MODEL_LIST_FOREACH(ep, *urls) {
        ziti_controller_detail *detail = alloc_ziti_controller_detail();
        detail->name = strdup(ep);

        // two URLs of one controller are one endpoint
        cstr key = endpoint_key(ep);
        ziti_controller_detail *replaced = model_map_set(&ctrl->endpoints, cstr_str(&key), detail);
        cstr_drop(&key);
        if (replaced != NULL) {
            free_ziti_controller_detail_ptr(replaced);
        }
    }

    const char *initial_ep = ziti_ctrl_next_ep(ctrl, NULL, ZITI_CTRL_API_EDGE);
    if (initial_ep == NULL) {
        return ZITI_INVALID_CONFIG;
    }
    cstr_assign(&ctrl->url, initial_ep);

    ctrl->client = calloc(1, sizeof(tlsuv_http_t));
    if (tlsuv_http_init(loop, ctrl->client, cstr_str(&ctrl->url)) != 0) {
        if (tlsuv_http_close(ctrl->client, (tlsuv_http_close_cb) free) != 0) {
            free(ctrl->client);
        }
        ctrl->client = NULL;
        return ZITI_INVALID_CONFIG;
    }
    CTRL_LOG(INFO, "controller initialized");

    tlsuv_http_set_path_prefix(ctrl->client, "");
    ctrl->client->data = ctrl;
    tlsuv_http_set_ssl(ctrl->client, tls);
    tlsuv_http_idle_keepalive(ctrl->client, ZITI_CTRL_KEEPALIVE);
    tlsuv_http_connect_timeout(ctrl->client, ZITI_CTRL_TIMEOUT);
    tlsuv_http_header(ctrl->client, HTTP_ACCEPT, APPLICATION_JSON);
    ctrl->has_token = false;
    ctrl->token = cstr_init();
    ctrl->instance_id = cstr_init();

    CTRL_LOG(DEBUG, "ziti controller client initialized");
    internal_get_version(ctrl);
    return ZITI_OK;
}

// Setting a header adds a value to the ones the client has, it does not replace them, and the controller
// takes the first token of a signer that it finds in the Authorization headers: so when any token changes
// the whole set is removed and put back.
static void ctrl_set_auth_headers(ziti_controller *ctrl) {
    if (ctrl->client == NULL) {
        return;
    }

    tlsuv_http_header(ctrl->client, HTTP_ZT_SESSION, NULL);
    tlsuv_http_header(ctrl->client, HTTP_AUTHORIZATION, NULL);

    if (ctrl->has_token) {
        if (ctrl->legacy) {
            tlsuv_http_header(ctrl->client, HTTP_ZT_SESSION, cstr_str(&ctrl->token));
        } else {
            c_with(cstr bearer = cstr_from_fmt(HTTP_BEARER_FMT, cstr_str(&ctrl->token)), cstr_drop(&bearer)) {
                tlsuv_http_header(ctrl->client, HTTP_AUTHORIZATION, cstr_str(&bearer));
            }
        }
    }

    const char *issuer;
    const char *jwt;
    MODEL_MAP_FOREACH(issuer, jwt, &ctrl->ext_tokens) {
        c_with(cstr bearer = cstr_from_fmt(HTTP_BEARER_FMT, jwt), cstr_drop(&bearer)) {
            tlsuv_http_header(ctrl->client, HTTP_AUTHORIZATION, cstr_str(&bearer));
        }
    }
}

int ziti_ctrl_set_ext_token(ziti_controller *ctrl, const zt_jwt *jwt) {
    assert(jwt);

    free(model_map_set(&ctrl->ext_tokens, cstr_str(&jwt->issuer), strdup(cstr_str(&jwt->encoded))));
    ctrl_set_auth_headers(ctrl);
    return 0;
}


int ziti_ctrl_set_token(ziti_controller *ctrl, const char *token) {
    if (token == NULL) {
        cstr_clear(&ctrl->token);
        ctrl->has_token = false;
        ctrl_set_auth_headers(ctrl);
        return 0;
    }

    cstr_assign(&ctrl->token, token);
    ctrl->has_token = true;
    ctrl_set_auth_headers(ctrl);

    if (!ctrl->legacy && ctrl->capabilities.ha) {
        ziti_ctrl_list_controllers(ctrl, internal_ctrl_list_cb, ctrl);
    }
    return ZITI_OK;
}

void ziti_ctrl_set_page_size(ziti_controller *ctrl, unsigned int size) {
    ctrl->page_size = size;
}

void ziti_ctrl_set_callbacks(ziti_controller *ctrl, void *ctx,
                             ziti_ctrl_redirect_cb redirect_cb,
                             ziti_ctrl_change_cb change_cb) {
    ctrl->change_cb = change_cb;
    ctrl->redirect_cb = redirect_cb;
    ctrl->cb_ctx = ctx;
}

static void on_http_close(tlsuv_http_t *clt) {
    free(clt);
}

int ziti_ctrl_cancel(ziti_controller *ctrl) {
    if (ctrl->client == NULL) {
        return ZITI_OK;
    }
    return tlsuv_http_cancel_all(ctrl->client);
}

int ziti_ctrl_close(ziti_controller *ctrl) {
    free_ziti_ctrl_version(&ctrl->version);
    model_map_clear(&ctrl->build_flags, NULL);
    model_map_clear(&ctrl->endpoints, (void (*)(void *)) free_ziti_controller_detail_ptr);
    model_map_clear(&ctrl->ext_tokens, free);
    if (ctrl->client) {
        tlsuv_http_close(ctrl->client, on_http_close);
    }
    cstr_drop(&ctrl->token);
    ctrl->token = cstr_init();
    cstr_drop(&ctrl->url);
    ctrl->url = cstr_init();
    cstr_drop(&ctrl->instance_id);
    ctrl->instance_id = cstr_init();
    ctrl->client = NULL;
    return ZITI_OK;
}

static void internal_get_version(ziti_controller *ctrl) {
    struct ctrl_resp *resp = MAKE_RESP(ctrl, NULL, ziti_ctrl_version_ptr_from_json, NULL);
    resp->ctrl_cb = (ctrl_cb_t) internal_version_cb;

    ctrl->version_req = start_request(ctrl->client, "GET", "/version", ctrl_resp_cb, resp);
}

void ziti_ctrl_get_version(ziti_controller *ctrl, ctrl_version_cb cb, void *ctx) {
    // already received version just callback with it
    if (ctrl->version.version != NULL) {
        cb(&ctrl->version, NULL, ctx);
        return;
    }
    ctrl->version_cb = cb;
    ctrl->version_cb_ctx = ctx;

    // if no version present and no active request,
    // /version might have failed previously, so try requesting it again
    if (ctrl->version_req == NULL) {
        internal_get_version(ctrl);
    }
}

static bool verify_api_session(ziti_controller *ctrl, ctrl_resp_cb_t cb, void *ctx) {
    if(!ctrl->has_token) {
        CTRL_LOG(WARN, "no API session");
        ziti_error err = {
                .err = ZITI_AUTHENTICATION_FAILED,
                .code = ERROR_CODE_UNAUTHORIZED,
                .message = ERROR_MSG_NO_API_SESSION_TOKEN,
        };
        if (cb) cb(NULL, &err, ctx);
        return false;
    }

    return true;
}

void ziti_ctrl_current_identity(ziti_controller *ctrl, void(*cb)(ziti_identity_data *, const ziti_error *, void *), void *ctx) {
    if(!verify_api_session(ctrl, (void (*)(void *, const ziti_error *, void *)) cb, ctx)) return;

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_identity_data_ptr_from_json, ctx);
    start_request(ctrl->client, "GET", "/current-identity", ctrl_resp_cb, resp);
}

void ziti_ctrl_current_api_session(ziti_controller *ctrl, void(*cb)(ziti_api_session *, const ziti_error *, void *), void *ctx) {
    if(!verify_api_session(ctrl, (void (*)(void *, const ziti_error *, void *)) cb, ctx)) return;

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_api_session_ptr_from_json, ctx);
    resp->ctrl_cb = (ctrl_cb_t)ctrl_default_cb;

    start_request(ctrl->client, "GET", "/current-api-session", ctrl_resp_cb, resp);
}

void ziti_ctrl_list_terminators(ziti_controller *ctrl, const char *service_id,
                               void (*cb)(ziti_terminator_array, const ziti_error*, void *ctx), void *ctx) {
    if(!verify_api_session(ctrl, (ctrl_resp_cb_t) cb, ctx)) return;

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_terminator_array_from_json, ctx);
    resp->paging = true;
    resp->base_path = cstr_from_fmt("/services/%s/terminators", service_id);
    ctrl_paging_req(resp);
}

void ziti_ctrl_list_controllers(ziti_controller *ctrl,
                                void (*cb)(ziti_controller_detail_array, const ziti_error*, void *ctx), void *ctx) {
    if(!verify_api_session(ctrl, (void (*)(void *, const ziti_error *, void *)) cb, ctx)) return;

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_controller_detail_array_from_json, ctx);
    resp->paging = true;
    resp->base_path = cstr_lit("/controllers");
    ctrl_paging_req(resp);
}

void ziti_ctrl_list_ext_jwt_signers(
        ziti_controller *ctrl,
        void (*cb)(ziti_jwt_signer_array, const ziti_error*, void *ctx), void *ctx) {
    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_jwt_signer_array_from_json, ctx);
    resp->paging = true;
    resp->base_path = cstr_lit("/external-jwt-signers");
    ctrl_paging_req(resp);
}

void ziti_ctrl_get_network_jwt(ziti_controller *ctrl, void(*cb)(ziti_network_jwt_array, const ziti_error*, void *ctx), void *ctx) {
    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_network_jwt_array_from_json, ctx);
    resp->paging = true;
    resp->base_path = cstr_lit("/network-jwts");
    ctrl_paging_req(resp);
}

void ziti_ctrl_get_services_update(ziti_controller *ctrl, void (*cb)(ziti_service_update *, const ziti_error *, void *), void *ctx) {
    if(!verify_api_session(ctrl, (void (*)(void *, const ziti_error *, void *)) cb, ctx)) return;

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_service_update_ptr_from_json, ctx);
    start_request(ctrl->client, "GET", "/current-api-session/service-updates", ctrl_resp_cb, resp);
}

void ziti_ctrl_get_services(ziti_controller *ctrl, void (*cb)(ziti_service_array, const ziti_error *, void *), void *ctx) {
    if(!verify_api_session(ctrl, (void (*)(void *, const ziti_error *, void *)) cb, ctx)) return;

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_service_array_from_json, ctx);

    resp->paging = true;
    resp->base_path = cstr_lit("/services?configTypes=all");
    ctrl_paging_req(resp);
}

void ziti_ctrl_current_edge_routers(ziti_controller *ctrl, void (*cb)(ziti_edge_router_array, const ziti_error *, void *),
                                    void *ctx) {
    if(!verify_api_session(ctrl, (void (*)(void *, const ziti_error *, void *)) cb, ctx)) return;

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_edge_router_array_from_json, ctx);
    resp->paging = true;
    resp->base_path = cstr_lit("/current-identity/edge-routers");
    ctrl_paging_req(resp);

    // piggyback controller list request
    if (ctrl->capabilities.ha) {
        ziti_ctrl_list_controllers(ctrl, internal_ctrl_list_cb, ctrl);
    }
}

void
ziti_ctrl_get_service(ziti_controller *ctrl, const char *service_name, void (*cb)(ziti_service *, const ziti_error *, void *),
                      void *ctx) {
    if(!verify_api_session(ctrl, (void (*)(void *, const ziti_error *, void *)) cb, ctx)) return;

    cstr name_clause = cstr_from_fmt("name=\"%s\"", service_name);

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_service_array_from_json, ctx);
    resp->ctrl_cb = (ctrl_cb_t) ctrl_service_cb;

    tlsuv_http_req_t *req = start_request(ctrl->client, "GET", "/services", ctrl_resp_cb, resp);
    HTTP_REQ_QUERY(req,
              {"filter", cstr_str(&name_clause)},
              {"configTypes", "all"},
    );
    cstr_drop(&name_clause);
}

void ziti_ctrl_list_service_routers(ziti_controller *ctrl, const ziti_service *srv, routers_cb cb, void *ctx) {
    if(!verify_api_session(ctrl, (void (*)(void *, const ziti_error *, void *)) cb, ctx)) return;

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_service_routers_ptr_from_json, ctx);
    resp->ctrl_cb = (ctrl_cb_t) ctrl_default_cb;

    char path[512];
    snprintf(path, sizeof(path), "/services/%s/edge-routers", srv->id);
    tlsuv_http_req_t *req = start_request(ctrl->client, "GET", path, ctrl_resp_cb, resp);

    HTTP_REQ_QUERY(req,
                   { "offset", "0" },
                   { "limit", "100" },
    );
}

void ziti_ctrl_get_session(
        ziti_controller *ctrl, const char *session_id,
        void (*cb)(ziti_session *, const ziti_error *, void *), void *ctx) {

    if (!verify_api_session(ctrl, (void (*)(void *, const ziti_error *, void *)) cb, ctx)) return;

    char req_path[128];
    snprintf(req_path, sizeof(req_path), "/sessions/%s", session_id);

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_session_ptr_from_json, ctx);
    tlsuv_http_req_t *req = start_request(ctrl->client, "GET", req_path, ctrl_resp_cb, resp);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
}

void ziti_ctrl_create_session(
        ziti_controller *ctrl, const char *service_id, ziti_session_type type,
        void (*cb)(ziti_session *, const ziti_error *, void *), void *ctx) {

    if (!verify_api_session(ctrl, (void (*)(void *, const ziti_error *, void *)) cb, ctx)) return;

    ziti_session_req session_req = {.service_id = (char *) service_id, .type = type};
    size_t len;
    char *content = ziti_session_req_to_json(&session_req, MODEL_JSON_COMPACT, &len);

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_session_ptr_from_json, ctx);
    resp->ctrl = ctrl;
    tlsuv_http_req_t *req = start_request(ctrl->client, "POST", "/sessions", ctrl_resp_cb, resp);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    ctrl_req_body(req, content, len);
}

void
ziti_ctrl_enroll(ziti_controller *ctrl, ziti_enrollment_method method, const char *token, const char *csr,
                 const char *name,
                 void (*cb)(ziti_enrollment_resp *, const ziti_error *, void *),
                 void *ctx) {
    char *csr_copy = csr ? strdup(csr) : NULL;

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_enrollment_resp_ptr_from_json, ctx);

    tlsuv_http_req_t *req = start_request(ctrl->client, "POST", "/enroll", ctrl_resp_cb, resp);
    size_t q_count = method == ziti_enrollment_method_ca ? 1 : 2;
    const tlsuv_http_pair q_params[] = {
        { "method", ziti_enrollment_methods.name(method)},
        { "token",  token },
    };
    tlsuv_http_req_query(req, q_count, q_params);

    if (csr_copy) {
        tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, TEXT_PLAIN);
        ctrl_req_body(req, csr_copy, strlen(csr_copy));
    } else {
        tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
        if (name != NULL) {
            ziti_identity id = {.name = name};
            size_t body_len;
            char *body = ziti_identity_to_json(&id, MODEL_JSON_COMPACT, &body_len);
            ctrl_req_body(req, body, body_len);
        }
    }
}

void
ziti_ctrl_get_well_known_certs(ziti_controller *ctrl, void (*cb)(char *, const ziti_error *, void *), void *ctx) {
    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, NULL, ctx);
    resp->resp_content = ctrl_content_text;   // Make no attempt in ctrl_resp_cb to parse response as JSON
    tlsuv_http_req_t *req = start_request(ctrl->client, "GET", "/.well-known/est/cacerts", ctrl_resp_cb, resp);
    tlsuv_http_req_header(req, HTTP_ACCEPT, "application/pkcs7-mime");
}

void ziti_pr_post(ziti_controller *ctrl, char *body, size_t body_len,
                  void(*cb)(ziti_pr_response *, const ziti_error *, void *), void *ctx) {
    if (!verify_api_session(ctrl, (ctrl_resp_cb_t) cb, ctx)) { return; }

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_pr_response_ptr_from_json, ctx);

    tlsuv_http_req_t *req = start_request(ctrl->client, "POST", "/posture-response", ctrl_resp_cb, resp);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    char *copy = strdup(body);
    ctrl_req_body(req, copy, body_len);
}

void ziti_pr_post_bulk(ziti_controller *ctrl, char *body, size_t body_len,
                       void(*cb)(ziti_pr_response *, const ziti_error *, void *), void *ctx) {
    if (!verify_api_session(ctrl, (ctrl_resp_cb_t) cb, ctx)) { return; }

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_pr_response_ptr_from_json, ctx);

    tlsuv_http_req_t *req = start_request(ctrl->client, "POST", "/posture-response-bulk", ctrl_resp_cb, resp);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    char *copy = strdup(body);
    ctrl_req_body(req, copy, body_len);
}

static void ctrl_paging_req(struct ctrl_resp *resp) {
    ziti_controller *ctrl = resp->ctrl;
    if (resp->limit == 0) {
        resp->limit = ctrl->page_size;
    }
    if (resp->recd == 0) {
        uv_gettimeofday(&resp->all_start);
        CTRL_LOG(DEBUG, "starting paging request GET[%s]", cstr_str(&resp->base_path));
    }
    const char *base_path = cstr_str(&resp->base_path);
    char query = strchr(base_path, '?') ? '&' : '?';
    char path[128];
    snprintf(path, sizeof(path), "%s%climit=%d&offset=%d", base_path, query, resp->limit, resp->recd);
    CTRL_LOG(VERBOSE, "requesting %s", path);
    start_request(resp->ctrl->client, "GET", path, ctrl_resp_cb, resp);
}

void ziti_ctrl_post_mfa(ziti_controller *ctrl, void(*cb)(void *, const ziti_error *, void *), void *ctx) {
    if (!verify_api_session(ctrl, cb, ctx)) { return; }

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, NULL, ctx);
    tlsuv_http_req_t *req = start_request(ctrl->client, "POST", "/current-identity/mfa", ctrl_resp_cb, resp);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    // no body, tlsuv sends Content-Length: 0 itself; an empty body chunk is a zero-length TLS write that leaks
}

void ziti_ctrl_get_mfa(ziti_controller *ctrl, void(*cb)(ziti_mfa_enrollment *, const ziti_error *, void *), void *ctx) {
    if (!verify_api_session(ctrl, (ctrl_resp_cb_t) cb, ctx)) { return; }

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_mfa_enrollment_ptr_from_json, ctx);

    tlsuv_http_req_t *req = start_request(ctrl->client, "GET", "/current-identity/mfa", ctrl_resp_cb, resp);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
}

void ziti_ctrl_delete_mfa(ziti_controller *ctrl, const char *code, void(*cb)(void *, const ziti_error *, void *), void *ctx) {
    if (!verify_api_session(ctrl, cb, ctx)) { return; }

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, NULL, ctx);
    tlsuv_http_req_t *req = start_request(ctrl->client, "DELETE", "/current-identity/mfa", ctrl_resp_cb, resp);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    tlsuv_http_req_header(req, "mfa-validation-code", code);
}

void ziti_ctrl_post_mfa_verify(ziti_controller *ctrl, const char *code, void(*cb)(void *, const ziti_error *, void *), void *ctx) {
    if (!verify_api_session(ctrl, cb, ctx)) { return; }

    ziti_mfa_code_req code_req = {.code = code};
    size_t body_len;
    char *body = ziti_mfa_code_req_to_json(&code_req, MODEL_JSON_COMPACT, &body_len);

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, NULL, ctx);
    tlsuv_http_req_t *req = start_request(ctrl->client, "POST", "/current-identity/mfa/verify", ctrl_resp_cb, resp);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    ctrl_req_body(req, body, body_len);
}

void ziti_ctrl_get_mfa_recovery_codes(ziti_controller *ctrl, const char *code, void(*cb)(ziti_mfa_recovery_codes *, const ziti_error *, void *), void *ctx) {
    if (!verify_api_session(ctrl, (ctrl_resp_cb_t) cb, ctx)) { return; }

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_mfa_recovery_codes_ptr_from_json, ctx);

    tlsuv_http_req_t *req = start_request(ctrl->client, "GET", "/current-identity/mfa/recovery-codes", ctrl_resp_cb,
                                          resp);
    tlsuv_http_req_header(req, "mfa-validation-code", code);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
}

void ziti_ctrl_post_mfa_recovery_codes(ziti_controller *ctrl, const char *code, void(*cb)(void *, const ziti_error *, void *), void *ctx) {
    if (!verify_api_session(ctrl, cb, ctx)) { return; }

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, NULL, ctx);
    ziti_mfa_code_req code_req = {.code = code};
    size_t body_len;
    char *body = ziti_mfa_code_req_to_json(&code_req, MODEL_JSON_COMPACT, &body_len);

    tlsuv_http_req_t *req = start_request(ctrl->client, "POST", "/current-identity/mfa/recovery-codes", ctrl_resp_cb,
                                          resp);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    ctrl_req_body(req, body, body_len);
}

void ziti_ctrl_get_totp_token(ziti_controller *ctrl, const char *code,
                              void (*cb)(totp_token *, const ziti_error *, void *), void *ctx) {
    if (!verify_api_session(ctrl, (void (*)(void*, const ziti_error*, void*))cb, ctx)) { return; }

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, totp_token_ptr_from_json, ctx);
    tlsuv_http_req_t *req = start_request(ctrl->client, "POST", "/current-api-session/totp-token",
                                          ctrl_resp_cb, resp);

    ziti_mfa_code_req mfa = { .code = code, };
    size_t body_len;
    char *body = ziti_mfa_code_req_to_json(&mfa, MODEL_JSON_COMPACT, &body_len);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    ctrl_req_body(req, body, body_len);
}

void ziti_ctrl_extend_cert_authenticator(ziti_controller *ctrl, const char *authenticatorId, const char *csr, void(*cb)(ziti_extend_cert_authenticator_resp*, const ziti_error *, void *), void *ctx) {
    if(!verify_api_session(ctrl, (ctrl_resp_cb_t) cb, ctx)) return;

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_extend_cert_authenticator_resp_ptr_from_json, ctx);

    char path[128];
    snprintf(path, sizeof(path), "/current-identity/authenticators/%s/extend", authenticatorId);

    ziti_extend_cert_authenticator_req extend_req;
    extend_req.client_cert_csr = csr;

    size_t body_len;
    char *body = ziti_extend_cert_authenticator_req_to_json(&extend_req, 0, &body_len);

    tlsuv_http_req_t *req = start_request(ctrl->client, "POST", path, ctrl_resp_cb, resp);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    ctrl_req_body(req, body, body_len);
}

void ziti_ctrl_verify_extend_cert_authenticator(ziti_controller *ctrl, const char *authenticatorId, const char *client_cert, void(*cb)(void *, const ziti_error *, void *), void *ctx) {
    if(!verify_api_session(ctrl, cb, ctx)) return;

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, NULL, ctx);

    char path[256];
    snprintf(path, sizeof(path), "/current-identity/authenticators/%s/extend-verify", authenticatorId);

    ziti_verify_extend_cert_authenticator_req verify_req;
    verify_req.client_cert = client_cert;

    size_t body_len;
    char *body = ziti_verify_extend_cert_authenticator_req_to_json(&verify_req, 0, &body_len);

    tlsuv_http_req_t *req = start_request(ctrl->client, "POST", path, ctrl_resp_cb, resp);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    ctrl_req_body(req, body, body_len);
}

void ziti_ctrl_create_api_certificate(ziti_controller *ctrl, const char *csr_pem,
                                      void(*cb)(ziti_create_api_cert_resp *, const ziti_error *, void *), void *ctx) {

    if(!verify_api_session(ctrl, (ctrl_resp_cb_t) cb, ctx)) return;

    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_create_api_cert_resp_ptr_from_json, ctx);

    const char *path = "/current-api-session/certificates";

    ziti_create_api_cert_req cert_req = {
            .client_cert_csr = (char*)csr_pem
    };

    size_t body_len;
    char *body = ziti_create_api_cert_req_to_json(&cert_req, 0, &body_len);

    tlsuv_http_req_t *req = start_request(ctrl->client, "POST", path, ctrl_resp_cb, resp);
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    ctrl_req_body(req, body, body_len);
}

static struct ctrl_resp *prepare_resp(ziti_controller *ctrl, ctrl_resp_cb_t cb, body_parse_fn parser, void *ctx) {
    struct ctrl_resp *resp = calloc(1, sizeof(struct ctrl_resp));
    assert(resp);
    resp->body_parse_func = parser;
    resp->resp_cb = cb;
    resp->ctx = ctx;
    resp->ctrl = ctrl;
    resp->ctrl_cb = ctrl_default_cb;
    return resp;
}

void ziti_ctrl_enroll_token(ziti_controller *ctrl, const char *token, const char *csr,
                            void (*cb)(ziti_enrollment_cert_resp *, const ziti_error *, void *), void *ctx) {
    assert(token != NULL);
    struct ctrl_resp *resp = MAKE_RESP(ctrl, cb, ziti_enrollment_cert_resp_ptr_from_json, ctx);
    cstr auth_header = cstr_from_fmt(HTTP_BEARER_FMT, token);

    tlsuv_http_req_t *req = start_request(ctrl->client, "POST", "/enroll/token", ctrl_resp_cb, resp);
    tlsuv_http_req_header(req, HTTP_AUTHORIZATION, cstr_str(&auth_header));
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    json_object *body = json_object_new_object();
    if (csr) {
        json_object_object_add(body, "clientCsr", json_object_new_string(csr));
    }
    char *body_str = strdup(json_object_to_json_string(body));
    ctrl_req_body(req, body_str, strlen(body_str));

    json_object_put(body);
    cstr_drop(&auth_header);
}

bool ziti_ctrl_has_capability(ziti_controller *ctrl, ziti_ctrl_cap cap) {
    switch (cap) {
    case ziti_ctrl_cap_HA_CONTROLLER: return ctrl->capabilities.ha;
    case ziti_ctrl_cap_OIDC_AUTH: return ctrl->capabilities.oidc_auth;
    case ziti_ctrl_cap_OIDC_AUTH_WITH_CSR: return ctrl->capabilities.oidc_auth_csr;
    default:
        CTRL_LOG(ERROR, "TODO: add capability %d", cap);
        assert(false);
    }
    return false;
}

bool ziti_ctrl_has_build_flag(ziti_controller *ctrl, const char *flag) {
    return model_map_get(&ctrl->build_flags, flag) != NULL;
}
