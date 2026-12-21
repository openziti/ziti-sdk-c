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


#ifndef ZITI_SDK_CONNECT_H
#define ZITI_SDK_CONNECT_H

#ifdef __cplusplus
extern "C" {
#endif

#include <ziti/ziti.h>
#include "buffer.h"
#include "crypto.h"
#include "deadline.h"
#include "internal_model.h"
#include "message.h"

#include <stc/cstr.h>

#define conn_states(XX) \
    XX(Initial)\
    XX(Connecting)\
    XX(Connected)\
    XX(Accepting)\
    XX(CloseWrite)\
    XX(Timedout)\
    XX(Disconnected)\
    XX(Closed)

enum conn_state {
#define state_enum(ST) ST,
    conn_states(state_enum)
};

typedef struct ziti_channel ziti_channel_t;

enum ziti_conn_type {
    None,
    Transport,
    Server,
};

struct ziti_conn {
    struct ziti_ctx *ziti_ctx;
    enum ziti_conn_type type;
    cstr service;
    cstr source_identity;
    uint32_t conn_id;
    uint32_t rt_conn_id;
    void *data;

    int (*disposer)(struct ziti_conn *self);
    // controller requests (service, session, routers) whose callbacks still point at this connection:
    // a disposed connection stays allocated until all of them complete
    unsigned int pending_reqs;

    ziti_close_cb close_cb;
    bool close;
    // closed and released, only the memory is left: see conn_free()
    bool disposed;
    bool encrypted;

    union {
        struct {
            char *identity;
            uint16_t cost;
            uint8_t precedence;
            int max_bindings;

            ziti_listen_cb listen_cb;
            ziti_client_cb client_cb;

            bool srv_routers_api_missing;
            model_list routers;
            char *token;
            ziti_session *session;
            model_map bindings;
            model_map children;
            deadline_t rebinder;
            unsigned int attempt;
            uint8_t listener_id[32];
        } server;

        struct {
            e2ee_t *e2ee;
            struct ziti_conn_req *conn_req;
            cstr circuit_id;

            uint32_t edge_msg_seq;
            uint32_t in_msg_seq;
            uint32_t flags;

            ziti_channel_t *channel;
            ziti_data_cb data_cb;
            enum conn_state state;
            bool fin_sent;
            int fin_recv; // 0 - not received, 1 - received, 2 - called app data cb
            int end_err; // the conn ended while there was no data cb: reported once one is set
            bool disconnecting;

            deadline_t flusher;
            TAILQ_HEAD(, message_s) in_q;
            buffer *inbound;
            TAILQ_HEAD(, ziti_write_req_s) wreqs;
            TAILQ_HEAD(, ziti_write_req_s) pending_wreqs;

            struct ziti_conn *parent;
            uint32_t dial_req_seq;

            // stats
            bool bridged;
            uint64_t start;
            uint64_t connect_time;
            uint64_t last_activity;
            uint64_t sent;
            uint64_t received;
        };
    };


};

// a pending dial: the options it was started with and the state of its connect attempts
struct ziti_conn_req {
    ziti_session_type session_type;
    ziti_conn_cb cb;
    cstr service_id;

    // dial options
    int connect_timeout_seconds;
    bool stream;
    cstr app_data;
    cstr group;
    cstr identity;
    cstr local_addr;  // formatted by fmt_underlay_addr(), empty when not set
    cstr remote_addr;

    int retry_count;
    struct waiter_s *waiter;
    bool failed;
    // the posture data was sent for this attempt: process_connect() runs again for the service, the session and the router
    bool posture_sent;

    deadline_t deadline;
};

int conn_bridge_info(ziti_connection conn, char *buf, size_t buflen);

// fits any address fmt_underlay_addr() writes
#define UNDERLAY_ADDR_BUF_LEN 64

// formats an AF_INET or AF_INET6 address as "ip:port" or "[ip]:port", the form Go's net.Addr uses
// for the router tunneler's addresses; returns the length, or 0 (and an empty buf) for NULL or any
// other family
size_t fmt_underlay_addr(const struct sockaddr *sa, char *buf, size_t buflen);

// appends a header for each of local and remote that is set (non-NULL, non-empty) to hdrs[n..],
// value without the terminating NUL; returns the new header count
int add_underlay_addr_headers(hdr_t *hdrs, int n, int local_id, const char *local,
                              int remote_id, const char *remote);

void process_connect(struct ziti_conn *conn, ziti_session *session);

// last step of a disposer, after close_cb: frees the connection, or, while controller requests made
// for it are in flight, leaves the memory to be freed by the callback of the last one
void conn_free(struct ziti_conn *conn);

// first step of the callback of a controller request made for conn.
// returns true if the connection was closed in the meantime: the callback must drop the response
// and leave conn alone, it may be gone
bool conn_req_done(struct ziti_conn *conn);

int ziti_bind(ziti_connection conn, const char *service, const ziti_listen_opts *listen_opts,
              ziti_listen_cb listen_cb, ziti_client_cb on_clt_cb);

void conn_inbound_data_msg(ziti_connection conn, message *msg);

// appends the parts of a multipart payload (2-byte little-endian length, then the part) to out.
// returns the bytes appended, or -1 with nothing appended when a length runs past the payload
ssize_t conn_parse_multipart(buffer *out, const uint8_t *data, size_t len);

void on_write_completed(struct ziti_conn *conn, struct ziti_write_req_s *req, int status);

void conn_update_bindings(struct ziti_conn *conn, bool force_rebind);
const char *ziti_conn_state(ziti_connection conn);

int establish_crypto(ziti_connection conn, message *msg);

void init_transport_conn(struct ziti_conn *conn);

int ziti_close_server(struct ziti_conn *conn);

#ifdef __cplusplus
}
#endif

#endif //ZITI_SDK_CONNECT_H
