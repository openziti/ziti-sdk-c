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

// A socket bound to a service is a real listening socket on the loopback. For every client of the service the library
// connects to it and bridges the Ziti connection to its end of that connection, so the application takes the client
// with accept(), or with Ziti_accept, which also gives the caller id. The library remembers the address of each of its
// own ends: anything else that connects to the socket is not from Ziti, and Ziti_accept drops it.

#include "zl.h"

#include <ziti/ziti_log.h>

#include "utils.h"

#include <tlsuv/queue.h>

// How long (ms) a connection of the library waits for the socket to take it: a loopback connection completes at once,
// unless the backlog of the socket is full. The router waits as long for the client to be accepted, and gives up on the
// circuit after that without a word to the SDK; the system's own connect timeout is much longer (minutes on Linux).
#define PEER_CONNECT_TIMEOUT 5000

// the address of the library's end of a connection to a listening socket
struct peer_key {
    uint16_t family;
    uint16_t port;
    uint8_t addr[16];
};

// a client of a service, on its way to the application (loop thread only)
struct zl_peer_s {
    struct peer_key key;
    bool registered;         // in `peers`: Ziti_accept can find it
    ziti_socket_t server;    // the listening socket it connects to
    cstr caller_id;
    ziti_connection conn;    // the client, until it is bridged
    uv_tcp_t tcp;            // the library's end
    ziti_sock_t *accepted;   // the socket Ziti_accept gave the application, freed with the peer

    uv_connect_t connect_req;
    uv_timer_t *timer;       // bounds the connect: NULL once it is over
    bool connecting;         // in `connecting_peers`
    LIST_ENTRY(zl_peer_s) _connecting;
};

struct accept_req_s {
    ziti_socket_t server;
    ziti_socket_t fd;
    struct sockaddr_storage peer;
    char *caller;
    int caller_len;

    bool ours;  // the connection is from Ziti
    int err;    // the server cannot accept (any more)
};

struct bind_req_s {
    ziti_socket_t fd;

    ziti_handle_t ziti_handle;
    cstr service;
    cstr terminator;
};

// the library's ends of connections to listening sockets, by address (loop thread only)
static model_map peers;

// the peers whose connection to the socket is not complete: their client is not accepted yet, so nothing would tell
// if its context went away (loop thread only)
static LIST_HEAD(connecting_list, zl_peer_s) connecting_peers;

static void do_ziti_bind(struct bind_req_s *req, future_t *f, uv_loop_t *l);
static void bind_req_drop(struct bind_req_s *req);

static bool peer_key_init(struct peer_key *k, const struct sockaddr *addr) {
    memset(k, 0, sizeof(*k));
    switch (addr->sa_family) {
    case AF_INET: {
        const struct sockaddr_in *in4 = (const struct sockaddr_in *) addr;
        k->family = AF_INET;
        k->port = in4->sin_port;
        memcpy(k->addr, &in4->sin_addr, sizeof(in4->sin_addr));
        return true;
    }
    case AF_INET6: {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *) addr;
        k->family = AF_INET6;
        k->port = in6->sin6_port;
        memcpy(k->addr, &in6->sin6_addr, sizeof(in6->sin6_addr));
        return true;
    }
    default:
        return false;
    }
}

// the loopback address of the family, any port
static int loopback_addr(int af, struct sockaddr_storage *addr, socklen_t *len) {
    memset(addr, 0, sizeof(*addr));
    switch (af) {
    case AF_INET: {
        struct sockaddr_in *in4 = (struct sockaddr_in *) addr;
        in4->sin_family = AF_INET;
        in4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        *len = sizeof(*in4);
        return 0;
    }
    case AF_INET6: {
        struct sockaddr_in6 *in6 = (struct sockaddr_in6 *) addr;
        in6->sin6_family = AF_INET6;
        in6->sin6_addr = in6addr_loopback;
        *len = sizeof(*in6);
        return 0;
    }
    default:
        return EAFNOSUPPORT;
    }
}

int Ziti_bind(ziti_socket_t socket, ziti_handle_t zh, const char *service, const char *terminator) {
    if (!zl_check_daemon()) {
        set_errno(err(EINVAL));
        return -1;
    }
    if (zh == ZITI_INVALID_HANDLE) {
        set_errno(err(EINVAL));
        return -1;
    }
    if (service == NULL) {
        set_errno(err(EINVAL));
        return -1;
    }

    struct bind_req_s req = {
        .fd = socket,
        .ziti_handle = zh,
        .service = cstr_from(service),
        .terminator = terminator ? cstr_from(terminator) : cstr_init(),
    };

    future_t *f = schedule_on_loop((loop_work_cb) do_ziti_bind, &req, true);
    int err = await_future(f, NULL);
    destroy_future(f);
    bind_req_drop(&req);
    if (err != 0) {
        set_errno(err);
    }
    return err ? -1 : 0;
}

struct listen_req_s {
    ziti_socket_t fd;
    int backlog;
};

static void do_ziti_listen(void *arg, future_t *f, uv_loop_t *l) {
    struct listen_req_s *req = arg;
    ziti_sock_t *zs = model_map_get_key(&ziti_sockets, &req->fd, sizeof(req->fd));
    if (zs == NULL) {
        fail_future(f, EBADF);
        return;
    }
    if (!zs->bound) {
        fail_future(f, EINVAL);
        return;
    }
    if (listen(zs->fd, req->backlog) != 0) {
        int err = sock_error();
        ZITI_LOG(WARN, "fd[%d] cannot listen: %d/%s", zs->fd, err, strerror(err));
        fail_future(f, err);
        return;
    }
    zs->server = true;
    complete_future(f, NULL, 0);
}

int Ziti_listen(ziti_socket_t socket, int backlog) {
    if (!zl_check_daemon()) {
        zl_set_error(ZITI_INVALID_STATE);
        return -1;
    }

    if (backlog <= 0) {
        set_errno(err(EINVAL));
        return -1;
    }

    struct listen_req_s req = {.fd = socket, .backlog = backlog};
    future_t *f = schedule_on_loop(do_ziti_listen, &req, true);

    int err = await_future(f, NULL);
    destroy_future(f);
    if (err != 0) {
        set_errno(err);
    }
    return err ? -1 : 0;
}

// the server socket can accept: it is a ziti socket that listens, and its server connection did not fail
static void do_accept_check(void *arg, future_t *f, uv_loop_t *l) {
    struct accept_req_s *req = arg;
    ziti_sock_t *zs = model_map_get_key(&ziti_sockets, &req->server, sizeof(req->server));
    if (zs == NULL) {
        ZITI_LOG(WARN, "fd[%d] is not a ziti socket", req->server);
        fail_future(f, EINVAL);
    } else if (!zs->server) {
        ZITI_LOG(WARN, "fd[%d] cannot accept on non-server socket", req->server);
        fail_future(f, EBADF);
    } else if (zs->error != 0) {
        fail_future(f, zs->error);
    } else {
        complete_future(f, NULL, 0);
    }
}

// the connection the server socket accepted is one of the library's: hand its client to the application
static void do_accept_lookup(void *arg, future_t *f, uv_loop_t *l) {
    struct accept_req_s *req = arg;
    struct peer_key key;
    struct zl_peer_s *p = NULL;
    if (peer_key_init(&key, (struct sockaddr *) &req->peer)) {
        p = model_map_get_key(&peers, &key, sizeof(key));
    }

    if (p == NULL || p->server != req->server) {
        ziti_sock_t *zs = model_map_get_key(&ziti_sockets, &req->server, sizeof(req->server));
        req->err = zs == NULL ? EINVAL : zs->error;
        ZITI_LOG(WARN, "fd[%d] accepted fd[%d], a connection that is not from ziti: dropping it", req->server, req->fd);
        complete_future(f, NULL, 0);
        return;
    }

    model_map_remove_key(&peers, &p->key, sizeof(p->key));
    p->registered = false;

    NEWP(zs, ziti_sock_t);
    zs->fd = req->fd;
    p->accepted = zs;
    // an entry for the same fd belongs to a socket that was closed without Ziti_close
    ziti_sock_t *stale = model_map_set_key(&ziti_sockets, &zs->fd, sizeof(zs->fd), zs);
    if (stale) {
        zl_socket_forget(stale);
    }

    if (req->caller != NULL && req->caller_len > 0) {
        snprintf(req->caller, req->caller_len, "%s", cstr_str(&p->caller_id));
    }
    ZITI_LOG(DEBUG, "fd[%d] accepted fd[%d] for client[%s]", req->server, req->fd, cstr_str(&p->caller_id));
    req->ours = true;
    complete_future(f, NULL, 0);
}

static int run_on_loop(loop_work_cb cb, struct accept_req_s *req) {
    future_t *f = schedule_on_loop(cb, req, true);
    int err = await_future(f, NULL);
    destroy_future(f);
    return err;
}

// A child forked after Ziti_listen has no loop, but the parent still connects every client of the service to the
// socket: the system accept() takes them. The caller is not known here, and a connection that is not from Ziti is not
// told apart.
static ziti_socket_t forked_accept(ziti_socket_t server, char *caller, int caller_len) {
    int err = 0;
    switch (Ziti_check_socket(server)) {  // as the parent had it at fork()
    case 0: err = EINVAL; break;
    case 1: err = EBADF; break;
    default: break;
    }

    if (err == 0) {
        ziti_socket_t clt = accept(server, NULL, NULL);
        if (clt != SOCKET_ERROR) {
            if (caller != NULL && caller_len > 0) {
                caller[0] = '\0';
            }
            zl_set_error(0);
            return clt;
        }
        err = sock_error();
    }

    zl_set_error(err);
    set_errno(err);
    return SOCKET_ERROR;
}

ziti_socket_t Ziti_accept(ziti_socket_t server, char *caller, int caller_len) {
    if (zl_forked()) {
        return forked_accept(server, caller, caller_len);
    }

    struct accept_req_s req = {
        .server = server,
        .caller = caller,
        .caller_len = caller_len,
    };

    int err = run_on_loop(do_accept_check, &req);
    while (err == 0) {
        socklen_t len = sizeof(req.peer);
        ziti_socket_t clt = accept(server, (struct sockaddr *) &req.peer, &len);
        if (clt == SOCKET_ERROR) {
            err = sock_error();
#if _WIN32
            // Ziti_last_error() has said EWOULDBLOCK for this on all platforms
            if (err == WSAEWOULDBLOCK) err = EWOULDBLOCK;
#endif
            zl_set_error(err);
            return SOCKET_ERROR;
        }

        req.fd = clt;
        req.ours = false;
        req.err = 0;
        run_on_loop(do_accept_lookup, &req);
        if (req.ours) {
            zl_set_error(0);
            return clt;
        }

        close(clt);
        err = req.err;
    }

    zl_set_error(err);
    set_errno(err);
    return SOCKET_ERROR;
}

// the peer is gone, and with it the socket Ziti_accept gave the application: however it ended (the bridge closed, or
// the client failed after Ziti_accept returned)
static void on_peer_closed(uv_handle_t *h) {
    struct zl_peer_s *p = h->data;
    ziti_sock_t *zs = p->accepted;
    if (zs) {
        // Ziti_close (or a reuse of the fd) took it out of ziti_sockets already, and left it to be freed here
        if (zs->fd != SOCKET_ERROR &&
            model_map_get_key(&ziti_sockets, &zs->fd, sizeof(zs->fd)) == zs) {
            model_map_remove_key(&ziti_sockets, &zs->fd, sizeof(zs->fd));
        }
        free(zs);
    }
    cstr_drop(&p->caller_id);
    free(p);
}

static void peer_unregister(struct zl_peer_s *p) {
    if (p->registered) {
        model_map_remove_key(&peers, &p->key, sizeof(p->key));
        p->registered = false;
    }
}

// the connection to the socket is over, whichever way: the timer goes
static void peer_connect_over(struct zl_peer_s *p) {
    if (p->connecting) {
        LIST_REMOVE(p, _connecting);
        p->connecting = false;
    }
    if (p->timer) {
        uv_close((uv_handle_t *) p->timer, (uv_close_cb) free);
        p->timer = NULL;
    }
}

// the client does not make it to the application: close what there is of it
static void peer_fail(struct zl_peer_s *p, const char *what, int err) {
    ZITI_LOG(WARN, "fd[%d] client[%s]: %s failed: %d", p->server, cstr_str(&p->caller_id), what, err);
    peer_connect_over(p);
    peer_unregister(p);
    if (p->conn) {
        ziti_conn_set_data(p->conn, NULL);
        ziti_close(p->conn, NULL);
        p->conn = NULL;
    }
    if (!uv_is_closing((uv_handle_t *) &p->tcp)) {
        uv_close((uv_handle_t *) &p->tcp, on_peer_closed);
    }
}

// the bridge is over: the library's end goes
static void on_peer_bridge_close(uv_handle_t *h) {
    struct zl_peer_s *p = h->data;
    ZITI_LOG(DEBUG, "fd[%d] client[%s]: closed", p->server, cstr_str(&p->caller_id));
    peer_unregister(p);
    uv_close(h, on_peer_closed);
}

static void on_peer_accepted(ziti_connection conn, int status) {
    struct zl_peer_s *p = ziti_conn_data(conn);
    if (p == NULL) {
        return;
    }

    if (status != ZITI_OK) {
        peer_fail(p, "ziti accept", status);
        return;
    }

    int rc = ziti_conn_bridge(conn, (uv_handle_t *) &p->tcp, on_peer_bridge_close);
    if (rc != ZITI_OK) {
        ziti_conn_set_data_cb(conn, NULL);
        peer_fail(p, "bridge", rc);
        return;
    }
    // the bridge has it now
    p->conn = NULL;
}

// the socket took the connection: accept the client, whose end is now in place
static void on_peer_connected(uv_connect_t *req, int status) {
    struct zl_peer_s *p = req->data;
    if (status == UV_ECANCELED) {
        // peer_fail closed the handle
        return;
    }

    peer_connect_over(p);
    if (status != 0) {
        peer_fail(p, "connect", status);
        return;
    }

    int rc = ziti_accept(p->conn, on_peer_accepted, NULL);
    if (rc != ZITI_OK) {
        peer_fail(p, "ziti accept", rc);
    }
}

static void on_peer_connect_timeout(uv_timer_t *t) {
    struct zl_peer_s *p = t->data;
    peer_fail(p, "connect", UV_ETIMEDOUT);
}

// The library's end is bound to a port of its own before it connects, so Ziti_accept knows it by its address.
static int peer_bind(struct zl_peer_s *p, int af) {
    struct sockaddr_storage local;
    socklen_t len;
    int rc = loopback_addr(af, &local, &len);
    if (rc != 0) {
        return rc;
    }
    if ((rc = uv_tcp_bind(&p->tcp, (struct sockaddr *) &local, 0)) != 0) {
        return rc;
    }
    int namelen = sizeof(local);
    if ((rc = uv_tcp_getsockname(&p->tcp, (struct sockaddr *) &local, &namelen)) != 0) {
        return rc;
    }
    return peer_key_init(&p->key, (struct sockaddr *) &local) ? 0 : UV_EAFNOSUPPORT;
}

// connect to the listening socket for the client, accept the client once the socket took the connection
static void peer_start(ziti_sock_t *zs, ziti_connection client, const ziti_client_ctx *clt_ctx) {
    NEWP(p, struct zl_peer_s);
    p->server = zs->fd;
    p->conn = client;
    p->caller_id = clt_ctx && clt_ctx->caller_id ? cstr_from(clt_ctx->caller_id) : cstr_init();
    ZITI_LOG(DEBUG, "incoming client[%s] for service[%s]/fd[%d]", cstr_str(&p->caller_id), cstr_str(&zs->service),
             zs->fd);

    int rc = uv_tcp_init(zs->loop, &p->tcp);
    if (rc != 0) {
        ZITI_LOG(WARN, "fd[%d] client[%s]: cannot connect to the socket: %d", zs->fd, cstr_str(&p->caller_id), rc);
        ziti_close(client, NULL);
        cstr_drop(&p->caller_id);
        free(p);
        return;
    }
    p->tcp.data = p;
    ziti_conn_set_data(client, p);

    if ((rc = peer_bind(p, zs->listen_addr.ss_family)) != 0) {
        peer_fail(p, "connect", rc);
        return;
    }

    p->timer = calloc(1, sizeof(*p->timer));
    uv_timer_init(zs->loop, p->timer);
    p->timer->data = p;
    uv_timer_start(p->timer, on_peer_connect_timeout, PEER_CONNECT_TIMEOUT, 0);
    LIST_INSERT_HEAD(&connecting_peers, p, _connecting);
    p->connecting = true;

    model_map_set_key(&peers, &p->key, sizeof(p->key), p);
    p->registered = true;

    p->connect_req.data = p;
    rc = uv_tcp_connect(&p->connect_req, &p->tcp, (struct sockaddr *) &zs->listen_addr, on_peer_connected);
    if (rc != 0) {
        peer_fail(p, "connect", rc);
    }
}

// The library shuts the contexts down: a client that is not accepted yet goes first, while its context is there to
// close it. The contexts the library shuts down at other times (enrollment, a load that timed out) have no binds.
void zl_bind_shutdown(void) {
    while (!LIST_EMPTY(&connecting_peers)) {
        peer_fail(LIST_FIRST(&connecting_peers), "connect", ZITI_DISABLED);
    }
}

static void on_wake_connected(uv_connect_t *req, int status) {
    if (!uv_is_closing((uv_handle_t *) req->handle)) {
        uv_close((uv_handle_t *) req->handle, (uv_close_cb) free);
    }
    free(req);
}

// a connection that is not from Ziti, for an accept that waits on the socket of a failed server: Ziti_accept drops
// it and reports the failure
static void wake_accept(ziti_sock_t *zs) {
    NEWP(tcp, uv_tcp_t);
    NEWP(req, uv_connect_t);
    if (uv_tcp_init(zs->loop, tcp) != 0) {
        free(tcp);
        free(req);
        return;
    }
    if (uv_tcp_connect(req, tcp, (struct sockaddr *) &zs->listen_addr, on_wake_connected) != 0) {
        uv_close((uv_handle_t *) tcp, (uv_close_cb) free);
        free(req);
    }
}

// The server connection failed: nothing will be accepted from it any more. The SDK keeps a failed server connection, and
// goes on reporting to on_ziti_client, until the application closes it. So close it, and take the socket out of its data
// before the socket is freed.
static void close_server(ziti_connection server) {
    ziti_conn_set_data(server, NULL);
    ziti_close(server, NULL);
}

void zl_socket_forget(ziti_sock_t *zs) {
    zs->fd = SOCKET_ERROR;
    if (!zs->bound) {
        // an accepted socket belongs to its peer, which frees it when it closes
        return;
    }
    if (zs->conn) {
        close_server(zs->conn);
        zs->conn = NULL;
    }
    cstr_drop(&zs->service);
    free(zs);
}

static void on_ziti_client(ziti_connection server, ziti_connection client, int status, const ziti_client_ctx *clt_ctx) {
    ziti_sock_t *server_sock = ziti_conn_data(server);

    // the socket was freed with the server connection that failed
    if (server_sock == NULL) {
        if (client != NULL) ziti_close(client, NULL);
        return;
    }

    if (status != ZITI_OK) {
        ZITI_LOG(ERROR, "closing server fd[%d]: failed to accept client [%d/%s]", server_sock->fd, status, ziti_errorstr(status));
        close_server(server);
        server_sock->conn = NULL;
        server_sock->error = status;
        if (server_sock->server) {
            wake_accept(server_sock);
        }
        return;
    }

    if (!server_sock->server) {
        ZITI_LOG(DEBUG, "fd[%d] does not listen yet: client[%s] rejected", server_sock->fd,
                 clt_ctx && clt_ctx->caller_id ? clt_ctx->caller_id : "");
        ziti_close(client, NULL);
        return;
    }

    peer_start(server_sock, client, clt_ctx);
}

static uint16_t *addr_port(struct sockaddr_storage *addr) {
    switch (addr->ss_family) {
    case AF_INET: return &((struct sockaddr_in *) addr)->sin_port;
    case AF_INET6: return &((struct sockaddr_in6 *) addr)->sin6_port;
    default: return NULL;
    }
}

static bool addr_is_loopback(const struct sockaddr_storage *addr) {
    if (addr->ss_family == AF_INET) {
        return (ntohl(((const struct sockaddr_in *) addr)->sin_addr.s_addr) >> 24) == 127;
    }
    if (addr->ss_family == AF_INET6) {
        const struct in6_addr *in6 = &((const struct sockaddr_in6 *) addr)->sin6_addr;
        return IN6_IS_ADDR_LOOPBACK(in6) || (IN6_IS_ADDR_V4MAPPED(in6) && in6->s6_addr[12] == 127);
    }
    return false;
}

static bool addr_is_any(const struct sockaddr_storage *addr) {
    if (addr->ss_family == AF_INET) {
        return ((const struct sockaddr_in *) addr)->sin_addr.s_addr == htonl(INADDR_ANY);
    }
    if (addr->ss_family == AF_INET6) {
        return IN6_IS_ADDR_UNSPECIFIED(&((const struct sockaddr_in6 *) addr)->sin6_addr);
    }
    return false;
}

// The socket listens on a port of the loopback, where the library connects to it for every client. A socket the
// application bound already keeps its address: on the loopback that is all the same; anywhere else it listens for more
// than the library, which is an error of the application, logged, and the library connects to it there (through the
// loopback, for the wildcard address).
static int set_listen_addr(ziti_sock_t *zs) {
    struct sockaddr_storage addr;
    socklen_t len = sizeof(addr);
    uint16_t *port = NULL;
    // an unbound socket: port 0, or an error (Windows)
    if (getsockname(zs->fd, (struct sockaddr *) &addr, &len) == 0) {
        port = addr_port(&addr);
    }

    if (port == NULL || *port == 0) {
        int rc = loopback_addr(zl_socket_af(zs->fd), &addr, &len);
        if (rc != 0) {
            return rc;
        }
        if (bind(zs->fd, (struct sockaddr *) &addr, len) != 0) {
            return sock_error();
        }
        len = sizeof(addr);
        if (getsockname(zs->fd, (struct sockaddr *) &addr, &len) != 0) {
            return sock_error();
        }
    } else if (!addr_is_loopback(&addr)) {
        char ip[INET6_ADDRSTRLEN] = "";
        const void *a = addr.ss_family == AF_INET ? (const void *) &((struct sockaddr_in *) &addr)->sin_addr
                                                  : (const void *) &((struct sockaddr_in6 *) &addr)->sin6_addr;
        uv_inet_ntop(addr.ss_family, a, ip, sizeof(ip));
        ZITI_LOG(ERROR, "fd[%d] was bound to %s port %d before Ziti_bind: it listens there, open to more than Ziti clients",
                 zs->fd, ip, ntohs(*port));
        if (addr_is_any(&addr)) {
            uint16_t p = *port;
            loopback_addr(addr.ss_family, &addr, &len);
            *addr_port(&addr) = p;
        }
    }
    zs->listen_addr = addr;
    return 0;
}

static void on_ziti_bind(ziti_connection server, int status) {
    ziti_sock_t *zs = ziti_conn_data(server);

    if (status == ZITI_OK) {
        int rc = set_listen_addr(zs);
        if (rc != 0) {
            ZITI_LOG(WARN, "fd[%d] cannot listen on the loopback: %d/%s", zs->fd, rc, strerror(rc));
            status = rc;
        }
    }

    if (status != ZITI_OK) {
        ZITI_LOG(WARN, "failed to bind fd[%d] to service[%s] err[%d/%s]", zs->fd, cstr_str(&zs->service), status, ziti_errorstr(status));
        close_server(server);
        fail_future(zs->f, status);
        cstr_drop(&zs->service);
        free(zs);
    } else {
        zs->bound = true;
        model_map_set_key(&ziti_sockets, &zs->fd, sizeof(zs->fd), zs);

        ZITI_LOG(DEBUG, "successfully bound fd[%d] to service[%s]", zs->fd, cstr_str(&zs->service));
        complete_future(zs->f, server, 0);
    }
}

static void do_ziti_bind(struct bind_req_s *req, future_t *f, uv_loop_t *l) {
    ztx_wrap_t *wrap = zl_find_wrap(req->ziti_handle);
    if (wrap == NULL) {
        ZITI_LOG(WARN, "ziti handle[%d] not found", req->ziti_handle);
        fail_future(f, EINVAL);
        return;
    }

    ziti_sock_t *zs = model_map_get_key(&ziti_sockets, &req->fd, sizeof(req->fd));
    if (zs) {
        fail_future(f, EALREADY);
        return;
    }

    zs = calloc(1, sizeof(*zs));
    zs->fd = req->fd;
    zs->loop = l;
    cstr_copy(&zs->service, req->service);
    zs->f = f;

    ZITI_LOG(DEBUG, "requesting bind fd[%d] to service[%s@%s]", zs->fd, cstr_str(&req->terminator), cstr_str(&req->service));
    ziti_listen_opts opts = {
        .identity = cstr_is_empty(&req->terminator) ? NULL : (char*)cstr_str(&req->terminator),
    };
    ziti_conn_init(wrap->ztx, &zs->conn, zs);
    ziti_listen_with_options(zs->conn, cstr_str(&req->service), &opts, on_ziti_bind, on_ziti_client);
}

static void bind_req_drop(struct bind_req_s *req) {
    cstr_drop(&req->service);
    cstr_drop(&req->terminator);
}
