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

// A socket bound to a service with Ziti_bind (library/zitilib/zl_bind.c) and put in the listening state with Ziti_listen
// is a real listening socket on the loopback: a plain accept() takes the Ziti clients from it, and Ziti_accept drops
// what connects to it without coming from Ziti.

#include <catch2/catch_all.hpp>

#include "fixtures.h"
#include <ziti/zitilib.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <memory>
#include <set>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <WinSock2.h>
#define close(s) closesocket(s)
#define poll(f, d, t) WSAPoll(f, d, t)
#define would_block(e) ((e) == WSAEWOULDBLOCK || (e) == EWOULDBLOCK)
#else
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#define would_block(e) ((e) == EWOULDBLOCK || (e) == EAGAIN)
#endif

#define INVALID_ZITI_SOCKET ((ziti_socket_t) -1)

namespace {

void set_non_blocking(ziti_socket_t s) {
#if _WIN32
    u_long opt = 1;
    REQUIRE(ioctlsocket(s, FIONBIO, &opt) == 0);
#else
    int flags = fcntl(s, F_GETFL);
    REQUIRE(flags != -1);
    REQUIRE(fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0);
#endif
}

bool readable(ziti_socket_t s, int timeout_ms) {
    pollfd pfd{};
    pfd.fd = s;
    pfd.events = POLLIN;
    return poll(&pfd, 1, timeout_ms) == 1 && (pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0;
}

// a plain TCP connection to the address the server socket listens on, i.e. not one from Ziti
ziti_socket_t connect_plain(ziti_socket_t server) {
    sockaddr_storage addr{};
    socklen_t len = sizeof(addr);
    REQUIRE(getsockname(server, (sockaddr *) &addr, &len) == 0);

    ziti_socket_t s = socket(addr.ss_family, SOCK_STREAM, 0);
    REQUIRE(s != INVALID_ZITI_SOCKET);
    int rc = connect(s, (sockaddr *) &addr, len);
    if (rc != 0) {
        close(s);
    }
    REQUIRE(rc == 0);
    return s;
}

// Ziti_connect returns before the dial is done: a dial that fails only closes the socket later
ziti_socket_t dial(ziti_handle_t ztx, const char *service) {
    ziti_socket_t s = Ziti_socket(SOCK_STREAM);
    REQUIRE(s != INVALID_ZITI_SOCKET);
    int rc = Ziti_connect(s, ztx, service, nullptr);
    if (rc != 0) {
        int err = Ziti_last_error();
        close(s);
        FAIL("dial " << service << ": " << ziti_errorstr(err));
    }
    return s;
}

bool past(std::chrono::steady_clock::time_point deadline) {
    return std::chrono::steady_clock::now() > deadline;
}

// what `from` sends arrives at `to`
void check_transfer(ziti_socket_t from, ziti_socket_t to, const std::string &msg) {
    REQUIRE(send(from, msg.data(), (int) msg.size(), 0) == (int) msg.size());

    std::string got;
    char buf[256];
    while (got.size() < msg.size()) {
        REQUIRE(readable(to, 10000));
        auto n = recv(to, buf, (int) sizeof(buf), 0);
        REQUIRE(n > 0);
        got.append(buf, n);
    }
    CHECK(got == msg);
}

// the other side closed the connection
void check_closed(ziti_socket_t s) {
    REQUIRE(readable(s, 10000));
    char b;
    CHECK(recv(s, &b, 1, 0) <= 0);
}

// Ziti_socket() makes an IPv4 socket: an IPv6 one is the application's own
ziti_socket_t server_socket(int af) {
    ziti_socket_t s = af == AF_INET ? Ziti_socket(SOCK_STREAM) : socket(af, SOCK_STREAM, 0);
    REQUIRE(s != INVALID_ZITI_SOCKET);
    return s;
}

// the socket is bound to the loopback address of its family
void check_loopback(ziti_socket_t s, int af) {
    sockaddr_storage addr{};
    socklen_t len = sizeof(addr);
    REQUIRE(getsockname(s, (sockaddr *) &addr, &len) == 0);
    REQUIRE(addr.ss_family == af);
    if (af == AF_INET) {
        auto in4 = (sockaddr_in *) &addr;
        CHECK(in4->sin_addr.s_addr == htonl(INADDR_LOOPBACK));
        CHECK(in4->sin_port != 0);
    } else {
        auto in6 = (sockaddr_in6 *) &addr;
        CHECK(IN6_IS_ADDR_LOOPBACK(&in6->sin6_addr));
        CHECK(in6->sin6_port != 0);
    }
}

} // namespace

TEST_CASE_METHOD(ZitilibTestCase, "zitilib: a bound socket listens on the loopback", "[zl-listen]") {
    auto srv = checkENV("test_service");
    auto ztx = loadContext(checkENV("test_server"));
    auto af = GENERATE(AF_INET, AF_INET6);
    INFO("address family: " << (af == AF_INET ? "IPv4" : "IPv6"));

    ziti_socket_t server = server_socket(af);
    DEFER {
        Ziti_close(server);
    };

    REQUIRE(Ziti_bind(server, ztx, srv, nullptr) == 0);
    REQUIRE(Ziti_listen(server, 5) == 0);
    CHECK(Ziti_check_socket(server) == 2);

#if !defined(__APPLE__) // macOS has no getsockopt(SO_ACCEPTCONN), not even for a socket of its own
    int listening = 0;
    socklen_t len = sizeof(listening);
    REQUIRE(getsockopt(server, SOL_SOCKET, SO_ACCEPTCONN, (char *) &listening, &len) == 0);
    CHECK(listening != 0);
#endif

    check_loopback(server, af);

    // what connects to it, the accept() of the system takes
    ziti_socket_t other = connect_plain(server);
    DEFER {
        close(other);
    };
    REQUIRE(readable(server, 5000));
    ziti_socket_t accepted = accept(server, nullptr, nullptr);
    REQUIRE(accepted != INVALID_ZITI_SOCKET);
    close(accepted);
}

TEST_CASE_METHOD(ZitilibTestCase, "zitilib: Ziti_accept drops a connection that is not from ziti", "[zl-listen]") {
    auto srv = checkENV("test_service");
    auto ztx = loadContext(checkENV("test_server"));
    auto af = GENERATE(AF_INET, AF_INET6);
    INFO("address family: " << (af == AF_INET ? "IPv4" : "IPv6"));

    ziti_socket_t server = server_socket(af);
    DEFER {
        Ziti_close(server);
    };
    REQUIRE(Ziti_bind(server, ztx, srv, nullptr) == 0);
    REQUIRE(Ziti_listen(server, 5) == 0);
    set_non_blocking(server);

    ziti_socket_t other = connect_plain(server);
    DEFER {
        close(other);
    };
    REQUIRE(readable(server, 5000));

    char caller[128] = "";
    CHECK(Ziti_accept(server, caller, sizeof(caller)) == INVALID_ZITI_SOCKET);
    int err = Ziti_last_error();
    INFO("Ziti_last_error: " << err);
    CHECK(would_block(err));
    check_closed(other);
}

namespace {
class ZlAcceptTestCase : public ZitilibTestCase {
protected:
    void accept_clients(int af);
};

// The router takes the bind once it knows the identity, which can take a while (see waitForTerminators in
// e2e_tests.cpp), and a dial fails until it does. The library connects to the socket before the dial is done, so the
// first client that shows up on the socket tells the bind works: its dialed socket is returned, and the connection
// waits on the server socket.
ziti_socket_t first_client(ziti_socket_t server, ziti_handle_t client_ztx, const char *srv) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(90);
    while (true) {
        ziti_socket_t s = dial(client_ztx, srv);
        if (readable(server, 2000)) {
            return s;
        }
        close(s);
        if (past(deadline)) FAIL("no client made it to the server socket");
    }
}
} // namespace

namespace {
sockaddr_storage local_addr(ziti_socket_t s) {
    sockaddr_storage addr{};
    socklen_t len = sizeof(addr);
    REQUIRE(getsockname(s, (sockaddr *) &addr, &len) == 0);
    return addr;
}

bool same_addr(const sockaddr_storage &a, const sockaddr_storage &b) {
    if (a.ss_family != b.ss_family) return false;
    if (a.ss_family == AF_INET) {
        auto a4 = (const sockaddr_in *) &a, b4 = (const sockaddr_in *) &b;
        return a4->sin_port == b4->sin_port && a4->sin_addr.s_addr == b4->sin_addr.s_addr;
    }
    auto a6 = (const sockaddr_in6 *) &a, b6 = (const sockaddr_in6 *) &b;
    return a6->sin6_port == b6->sin6_port && memcmp(&a6->sin6_addr, &b6->sin6_addr, sizeof(a6->sin6_addr)) == 0;
}
} // namespace

// A socket the application bound before Ziti_bind keeps its address: on the loopback that is all the same, on the
// wildcard address it listens for more than the library (an error is logged), and the library reaches it through the
// loopback.
TEST_CASE_METHOD(ZitilibTestCase, "zitilib: a socket bound before Ziti_bind keeps its address", "[zl-listen]") {
    auto srv = checkENV("test_service");
    auto server_ztx = loadContext(checkENV("test_server"));
    auto client_ztx = loadContext(checkENV("test_client"));
    auto af = GENERATE(AF_INET, AF_INET6);
    auto wildcard = GENERATE(false, true);
    INFO("address family: " << (af == AF_INET ? "IPv4" : "IPv6") << ", bound to " << (wildcard ? "any" : "loopback"));

    ziti_socket_t server = server_socket(af);
    DEFER {
        Ziti_close(server);
    };
    sockaddr_storage addr{};
    socklen_t len;
    if (af == AF_INET) {
        auto in4 = (sockaddr_in *) &addr;
        in4->sin_family = AF_INET;
        in4->sin_addr.s_addr = htonl(wildcard ? INADDR_ANY : INADDR_LOOPBACK);
        len = sizeof(*in4);
    } else {
        auto in6 = (sockaddr_in6 *) &addr;
        in6->sin6_family = AF_INET6;
        in6->sin6_addr = wildcard ? in6addr_any : in6addr_loopback;
        len = sizeof(*in6);
    }
    REQUIRE(bind(server, (sockaddr *) &addr, len) == 0);
    auto bound = local_addr(server);

    int rc = Ziti_bind(server, server_ztx, srv, nullptr);
    INFO("Ziti_bind: " << rc << " errno " << errno);
    REQUIRE(rc == 0);
    REQUIRE(Ziti_listen(server, 5) == 0);
    CHECK(same_addr(local_addr(server), bound));

    ziti_socket_t clt = first_client(server, client_ztx, srv);
    DEFER {
        close(clt);
    };
    char caller[128]{};
    ziti_socket_t accepted = Ziti_accept(server, caller, sizeof(caller));
    REQUIRE(accepted != INVALID_ZITI_SOCKET);
    DEFER {
        Ziti_close(accepted);
    };
    check_transfer(clt, accepted, "hello to a socket bound before");
}

// A client the socket cannot take at once (its backlog is full) waits for the application to accept. On a service of
// its own: a bind left by another case could take a dial.
TEST_CASE_METHOD(ZitilibTestCase, "zitilib: clients wait while the backlog is full", "[zl-backlog]") {
#if !defined(__linux__)
    SKIP("only Linux lets a connection wait for room in the backlog (macOS resets it at once)");
#endif
    auto srv = checkENV("test_service");
    auto server_ztx = loadContext(checkENV("test_server"));
    auto client_ztx = loadContext(checkENV("test_client"));

    ziti_socket_t server = Ziti_socket(SOCK_STREAM);
    REQUIRE(server != INVALID_ZITI_SOCKET);
    DEFER {
        Ziti_close(server);
    };
    REQUIRE(Ziti_bind(server, server_ztx, srv, nullptr) == 0);
    REQUIRE(Ziti_listen(server, 1) == 0);

    // the first client tells the bind works, and stays in the backlog
    std::vector<ziti_socket_t> clients{first_client(server, client_ztx, srv)};
    DEFER {
        for (auto c: clients) close(c);
    };
    for (int i = 1; i < 4; i++) {
        clients.push_back(dial(client_ztx, srv));
    }
    for (size_t i = 0; i < clients.size(); i++) {
        std::string msg = "client " + std::to_string(i);
        REQUIRE(send(clients[i], msg.data(), (int) msg.size(), 0) == (int) msg.size());
    }
    // the application is busy for a while: the backlog stays full
    std::this_thread::sleep_for(std::chrono::milliseconds(500));

    std::set<std::string> got;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (got.size() < clients.size() && !past(deadline)) {
        if (!readable(server, 1000)) continue;
        ziti_socket_t accepted = Ziti_accept(server, nullptr, 0);
        REQUIRE(accepted != INVALID_ZITI_SOCKET);
        char buf[64];
        bool data = readable(accepted, 10000);
        auto n = data ? recv(accepted, buf, sizeof(buf), 0) : -1;
        Ziti_close(accepted);
        REQUIRE(n > 0);
        got.insert(std::string(buf, n));
    }
    CHECK(got.size() == clients.size());
}

// Each family on a service of its own: a bind left by another case could take a dial.
TEST_CASE_METHOD(ZlAcceptTestCase, "zitilib: ziti clients come through accept() and Ziti_accept", "[zl-accept]") {
    accept_clients(AF_INET);
}

TEST_CASE_METHOD(ZlAcceptTestCase, "zitilib: ziti clients come through accept() and Ziti_accept on IPv6", "[zl-accept-ipv6]") {
    accept_clients(AF_INET6);
}

void ZlAcceptTestCase::accept_clients(int af) {
    auto srv = checkENV("test_service");
    auto client_name = checkENV("test_client_name");
    auto server_ztx = loadContext(checkENV("test_server"));
    auto client_ztx = loadContext(checkENV("test_client"));

    ziti_socket_t server = server_socket(af);
    DEFER {
        Ziti_close(server);
    };
    REQUIRE(Ziti_bind(server, server_ztx, srv, nullptr) == 0);
    REQUIRE(Ziti_listen(server, 5) == 0);
    check_loopback(server, af);

    ziti_socket_t clt1 = first_client(server, client_ztx, srv);
    DEFER {
        close(clt1);
    };

    ziti_socket_t accepted1 = accept(server, nullptr, nullptr);
    REQUIRE(accepted1 != INVALID_ZITI_SOCKET);
    DEFER {
        close(accepted1);
    };
    check_transfer(clt1, accepted1, "hello from the first client");
    check_transfer(accepted1, clt1, "hello to the first client");

    // first in the queue: a blocking Ziti_accept drops it and waits for a client from Ziti
    ziti_socket_t other = connect_plain(server);
    DEFER {
        close(other);
    };

    // shared with the thread, which outlives the case if Ziti_accept does not return
    struct accept_result {
        std::atomic<bool> done{false};
        ziti_socket_t fd{INVALID_ZITI_SOCKET};
        int err{0};
        char caller[128]{};
    };
    auto res = std::make_shared<accept_result>();
    std::thread acceptor([res, server] {
        res->fd = Ziti_accept(server, res->caller, sizeof(res->caller));
        res->err = Ziti_last_error();
        res->done = true;
    });

    ziti_socket_t clt2 = dial(client_ztx, srv);
    DEFER {
        close(clt2);
    };
    auto accept_deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!res->done && !past(accept_deadline)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    if (!res->done) {
        acceptor.detach();
        FAIL("Ziti_accept did not return");
    }
    acceptor.join();

    INFO("Ziti_last_error: " << res->err);
    ziti_socket_t accepted2 = res->fd;
    REQUIRE(accepted2 != INVALID_ZITI_SOCKET);
    DEFER {
        Ziti_close(accepted2);
    };
    CHECK(std::string(res->caller) == client_name);
    CHECK(Ziti_check_socket(accepted2) == 1);
    check_closed(other);

    check_transfer(clt2, accepted2, "hello from the second client");
    check_transfer(accepted2, clt2, "hello to the second client");
}

#if !defined(_WIN32)
#if defined(__SANITIZE_ADDRESS__)
#define ZL_TEST_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define ZL_TEST_ASAN 1
#endif
#endif

namespace {
// what the forked child found
enum child_step {
    CHILD_OK = 0,
    CHILD_SOCKET = 10,   // Ziti_socket did not make a plain socket
    CHILD_CONNECT,       // Ziti_connect did not fail with ZITI_INVALID_STATE
    CHILD_RESOLVE,       // Ziti_resolve did not leave the name to the system
    CHILD_NO_CLIENT,     // no client on the server socket
    CHILD_ACCEPT,        // Ziti_accept failed
    CHILD_CALLER,        // Ziti_accept gave a caller id
    CHILD_RECV,
    CHILD_SEND,
    CHILD_CLOSE,         // Ziti_close of the server socket failed
};

// Runs in the child: no Catch2 here.
int forked_child(ziti_socket_t server, ziti_handle_t client_ztx, const char *srv) {
    ziti_socket_t s = Ziti_socket(SOCK_STREAM);
    if (s == INVALID_ZITI_SOCKET) return CHILD_SOCKET;
    int rc = Ziti_connect(s, client_ztx, srv, nullptr);
    int err = Ziti_last_error();
    close(s);
    if (rc == 0 || err != ZITI_INVALID_STATE) return CHILD_CONNECT;

    addrinfo *ai = nullptr;
    if (Ziti_resolve("forked.ziti.test", "80", nullptr, &ai) == 0) return CHILD_RESOLVE;

    if (!readable(server, 15000)) return CHILD_NO_CLIENT;
    char caller[128] = "not cleared";
    ziti_socket_t clt = Ziti_accept(server, caller, sizeof(caller));
    if (clt == INVALID_ZITI_SOCKET) return CHILD_ACCEPT;
    if (caller[0] != '\0') return CHILD_CALLER;

    char buf[256];
    if (!readable(clt, 10000)) return CHILD_RECV;
    auto n = recv(clt, buf, sizeof(buf), 0);
    if (n <= 0) return CHILD_RECV;
    std::string reply = "child got: " + std::string(buf, n);
    if (send(clt, reply.data(), reply.size(), 0) != (ssize_t) reply.size()) return CHILD_SEND;
    close(clt);

    if (Ziti_close(server) != 0) return CHILD_CLOSE;
    Ziti_lib_shutdown();
    return CHILD_OK;
}
} // namespace

// The prefork pattern (e.g. gunicorn): the parent binds and listens, workers forked after that accept.
TEST_CASE_METHOD(ZitilibTestCase, "zitilib: a forked child accepts ziti clients", "[zl-fork]") {
    auto srv = checkENV("test_service");
    auto client_name = checkENV("test_client_name");
    auto server_ztx = loadContext(checkENV("test_server"));
    auto client_ztx = loadContext(checkENV("test_client"));

    ziti_socket_t server = Ziti_socket(SOCK_STREAM);
    REQUIRE(server != INVALID_ZITI_SOCKET);
    DEFER {
        Ziti_close(server);
    };
    REQUIRE(Ziti_bind(server, server_ztx, srv, nullptr) == 0);
    REQUIRE(Ziti_listen(server, 5) == 0);

    // the bind works: take that client in the parent
    {
        ziti_socket_t clt = first_client(server, client_ztx, srv);
        ziti_socket_t accepted = accept(server, nullptr, nullptr);
        CHECK(accepted != INVALID_ZITI_SOCKET);
        close(accepted);
        close(clt);
    }

    int result[2];  // the child's step, apart from its exit code
    REQUIRE(pipe(result) == 0);
    fflush(nullptr);
    pid_t child = fork();
    REQUIRE(child != -1);
    if (child == 0) {
        close(result[0]);
        int step = forked_child(server, client_ztx, srv);
        (void) !write(result[1], &step, sizeof(step));
        close(result[1]);
        // exit() runs libuv's exit handler, which used to abort (macOS) or hang (Linux) in a forked child
        exit(step);
    }
    close(result[1]);
    DEFER {
        close(result[0]);
    };

    ziti_socket_t clt = dial(client_ztx, srv);
    DEFER {
        close(clt);
    };
    REQUIRE(send(clt, "hello", 5, 0) == 5);

    int status = 0;
    pid_t done = 0;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while ((done = waitpid(child, &status, WNOHANG)) == 0 && !past(deadline)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    if (done == 0) {
        kill(child, SIGKILL);
        waitpid(child, &status, 0);
        FAIL("the child did not finish");
    }
    REQUIRE(done == child);
    INFO("child status " << status);
    REQUIRE_FALSE(WIFSIGNALED(status));
    REQUIRE(WIFEXITED(status));
    int step = -1;
    REQUIRE(read(result[0], &step, sizeof(step)) == (ssize_t) sizeof(step));
    CHECK(step == CHILD_OK);
#if !defined(ZL_TEST_ASAN)
    // LeakSanitizer sets the exit code in the child: it takes the parent's thread-local state (e.g. OpenSSL's error
    // queue of the loop thread, a thread the child does not have) for leaks
    CHECK(WEXITSTATUS(status) == step);
#endif

    std::string got;
    char buf[256];
    while (readable(clt, 2000)) {
        auto n = recv(clt, buf, sizeof(buf), 0);
        if (n <= 0) break;
        got.append(buf, n);
    }
    CHECK(got == "child got: hello");

    // the parent goes on serving the bind
    ziti_socket_t clt2 = dial(client_ztx, srv);
    DEFER {
        close(clt2);
    };
    REQUIRE(readable(server, 10000));
    char caller[128]{};
    ziti_socket_t accepted = Ziti_accept(server, caller, sizeof(caller));
    REQUIRE(accepted != INVALID_ZITI_SOCKET);
    DEFER {
        Ziti_close(accepted);
    };
    CHECK(std::string(caller) == client_name);
    check_transfer(clt2, accepted, "hello to the parent");
}

namespace {
enum restart_step {
    RESTART_OK = 0,
    RESTART_INIT = 10,   // Ziti_lib_init failed
    RESTART_LOAD,        // the context did not load
};

// Runs in the child: no Catch2 here.
int restarted_child(const char *identity) {
    Ziti_lib_init();
    if (Ziti_last_error() != ZITI_OK) return RESTART_INIT;
    ziti_handle_t ztx = ZITI_INVALID_HANDLE;
    if (Ziti_load_context_with_timeout(&ztx, identity, 5000) != ZITI_OK) return RESTART_LOAD;
    Ziti_lib_shutdown();
    return RESTART_OK;
}
} // namespace

// A process that shut the library down before it forked (e.g. a daemon that checks its config, then daemonizes) leaves
// no loop behind: the child starts the library of its own.
TEST_CASE_METHOD(ZitilibTestCase, "zitilib: a child forked after shutdown starts the library", "[zl-fork]") {
    auto identity = checkENV("test_client");
    loadContext(identity);
    Ziti_lib_shutdown();

    int result[2];  // the child's step, apart from its exit code
    REQUIRE(pipe(result) == 0);
    fflush(nullptr);
    pid_t child = fork();
    REQUIRE(child != -1);
    if (child == 0) {
        close(result[0]);
        int step = restarted_child(identity);
        (void) !write(result[1], &step, sizeof(step));
        close(result[1]);
        exit(step);
    }
    close(result[1]);
    DEFER {
        close(result[0]);
    };

    int status = 0;
    pid_t done = 0;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while ((done = waitpid(child, &status, WNOHANG)) == 0 && !past(deadline)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    if (done == 0) {
        kill(child, SIGKILL);
        waitpid(child, &status, 0);
        FAIL("the child did not finish");
    }
    REQUIRE(done == child);
    INFO("child status " << status);
    REQUIRE_FALSE(WIFSIGNALED(status));
    REQUIRE(WIFEXITED(status));
    int step = -1;
    REQUIRE(read(result[0], &step, sizeof(step)) == (ssize_t) sizeof(step));
    CHECK(step == RESTART_OK);
#if !defined(ZL_TEST_ASAN)
    CHECK(WEXITSTATUS(status) == step);
#endif
}
#endif
