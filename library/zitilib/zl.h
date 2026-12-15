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

//
//

#ifndef ZITI_SDK_ZL_H
#define ZITI_SDK_ZL_H

#ifdef __cplusplus
extern "C" {
#endif

#include <ziti/zitilib.h>
#include <ziti/ziti.h>

#include "util/future.h"

#include <stc/cstr.h>

#if _WIN32
typedef uint32_t in_addr_t;
typedef uint16_t in_port_t;
#if !defined(__MINGW32__)
#pragma comment(lib, "ws2_32.lib")
#include <afunix.h>
#endif
#include <WinSock2.h>
#define close(s) closesocket(s)
#define poll(f,d,t) WSAPoll(f,d,t)
static inline void set_errno(int e) {
    switch(e) {
    case EINVAL: WSASetLastError(WSAEINVAL); break;
    case EALREADY: WSASetLastError(WSAEALREADY); break;
    case EWOULDBLOCK: WSASetLastError(WSAEWOULDBLOCK); break;
    case EPROTOTYPE: WSASetLastError(WSAEPROTOTYPE); break;
    case EAFNOSUPPORT: WSASetLastError(WSAEAFNOSUPPORT); break;
    case EADDRNOTAVAIL: WSASetLastError(WSAEADDRNOTAVAIL); break;
    case EBADF: WSASetLastError(WSAENOTSOCK); break;
    default:
        WSASetLastError(e);
    }
}
#define sock_error() WSAGetLastError()
#ifndef THREAD_LOCAL
#if defined(_MSC_VER)
#define THREAD_LOCAL __declspec(thread)
#elif defined(__GNUC__)
#define THREAD_LOCAL __thread
#else
#define THREAD_LOCAL
#endif
#endif
static THREAD_LOCAL char wsa_err_buf[256];
static const char *wsa_error(int err) {
    wsa_err_buf[0] = 0;
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   NULL, err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                   wsa_err_buf, sizeof(wsa_err_buf), NULL);
    if (wsa_err_buf[0] == 0) {
        snprintf(wsa_err_buf, sizeof(wsa_err_buf), "Unknown error %d", err);
    }
    return wsa_err_buf;
}
#define err(e) (WSA ## e)
#define strerror(e) wsa_error(e)
#else
#include <poll.h>
#include <unistd.h>
#define SOCKET_ERROR (-1)
#define set_errno(e) errno = (e)
#define sock_error() errno
#define err(e) e
#endif

typedef struct ztx_wrap {
    ziti_options opts;
    ziti_context ztx;
    future_t *auth_future;
    future_t *wait_future;  // auth_future, when it is that of a Ziti_wait_for_auth and not of the load of the context
    int services_error;     // the initial services could not be loaded (the SDK reports that once, whoever is waiting)
    future_t *login_future; // Ziti_login_external waits for the login url (loop thread only)
    future_t *enroll_future;
    ziti_enroll_mode enroll_mode;
    const char *signer_name;
    const char *ext_token; // external token to enroll with, instead of a login: owned by the caller of the enroll
    bool can_pend;         // the caller can take a pending enrollment, i.e. an interactive login
    bool enroll_over;      // the enrollment has ended (result handed over, or canceled)
    struct pending_enroll *pending; // set while the enrollment waits for the interactive login

    bool services_loaded;
    future_t *services_loaded_f;
    model_map intercepts;
    char **signers;
} ztx_wrap_t;

// an enrollment that waits for the user to log in (loop thread only), see Ziti_enroll_with_idp
struct pending_enroll {
    ziti_enroll_handle_t handle;
    ztx_wrap_t *wrap;       // the enrollment in progress, NULL once it is over
    char *login_url;
    bool done;              // the outcome is known
    int err;                // the outcome
    char *cfg_json;         // the identity, owned here, if the outcome is ZITI_OK
    future_t *wait_f;       // Ziti_enroll_continue waits for the outcome
    uv_timer_t *wait_timer; // ... for this long
};

// a socket bound to a service (and the socket Ziti_accept gave for a client of it)
typedef struct ziti_sock_s {
    ziti_socket_t fd;
    future_t *f;            // the bind in progress
    uv_loop_t *loop;
    ziti_connection conn;   // the server connection, NULL once it failed

    cstr service;
    bool bound;             // bound to a service: owned by ziti_sockets (an accepted socket is owned by its peer)
    bool server;            // listening
    int error;              // the server connection failed with it
    struct sockaddr_storage listen_addr; // where the library connects to the socket (a port of the loopback)
} ziti_sock_t;

extern model_map ziti_contexts;

// ends the pending enrollment, if any: the library is shutting down (runs on the loop thread)
void zl_enroll_shutdown(void);

// drops the clients of bound sockets that are not accepted yet: the library is shutting down (runs on the loop thread)
void zl_bind_shutdown(void);

extern model_map ziti_sockets;

typedef void (*loop_work_cb)(void *arg, future_t *f, uv_loop_t *l);
future_t *schedule_on_loop(loop_work_cb cb, void *arg, bool wait);

ztx_wrap_t *zl_find_wrap(ziti_handle_t handle);

// the socket was taken out of ziti_sockets: the fd is closed, or is a new socket now (loop thread only)
void zl_socket_forget(ziti_sock_t *zs);
int zl_socket_af(ziti_socket_t s);
void zl_set_error(int err);
bool zl_check_daemon();

// The process is a child forked from one that ran the library (e.g. a worker of a prefork server). fork() copies only
// the thread that calls it, so there is no loop thread here, and the library state is a copy of the parent's: it is
// never run or changed here. A listening Ziti socket still takes the clients the parent connects to it (Ziti_accept),
// and plain sockets keep working; Ziti calls fail.
bool zl_forked(void);

ZITI_FUNC
const char *Ziti_lookup(in_addr_t addr);

#ifdef __cplusplus
}
#endif

#endif // ZITI_SDK_ZL_H
