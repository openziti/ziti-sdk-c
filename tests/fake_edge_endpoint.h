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

#pragma once

// A loopback HTTP endpoint that plays the controller for the auth methods: the OIDC login (discovery, authorize, login,
// code, token), the login and the session refresh of a legacy controller, and the request a method makes for a session
// cert. It records every request (body and headers,
// per path) and can script replies. Plain HTTP, one thread per connection.
//
// Include it before any SDK header: ziti/model_support.h defines a function-like macro map(t), which breaks libc++'s
// <map> if that is first included after it.

#include <map>

#include "catch2_includes.hpp"
#include "issue_cert.h"

#include <json-c/json.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define FAKE_EDGE_INVALID_SOCK ((int) INVALID_SOCKET)
#define FAKE_EDGE_CLOSESOCK closesocket
#define FAKE_EDGE_SHUT_SEND SD_SEND
#define FAKE_EDGE_SHUT_BOTH SD_BOTH
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#define FAKE_EDGE_INVALID_SOCK (-1)
#define FAKE_EDGE_CLOSESOCK close
#define FAKE_EDGE_SHUT_SEND SHUT_WR
#define FAKE_EDGE_SHUT_BOTH SHUT_RDWR
#endif

// where a method asks for a session cert
constexpr const char *SESSION_CERTS_PATH = "/edge/client/v1/current-api-session/certificates";
// the routes of a legacy controller: the login, and the session that a refresh asks for
constexpr const char *LEGACY_AUTH_PATH = "/edge/client/v1/authenticate";
constexpr const char *LEGACY_SESSION_PATH = "/edge/client/v1/current-api-session";
// the routes of the OIDC login: discovery (any path that ends with DISCOVERY_SUFFIX), authorize, the login of either
// leg, the redirect with the code, and the token
constexpr const char *AUTHORIZE_PATH = "/authorize";
constexpr const char *LOGIN_JWT_PATH = "/oidc/login/ext-jwt";
constexpr const char *LOGIN_CERT_PATH = "/oidc/login/cert";
constexpr const char *CODE_PATH = "/oidc/redirect";
constexpr const char *TOKEN_PATH = "/token";
constexpr const char *DISCOVERY_SUFFIX = ".well-known/openid-configuration";

// the access and the refresh token the token route hands out, and an ext-JWT a test can log in with:
// payload {"iss":"test","exp":4000000000}; the signature is never verified
constexpr const char *FAKE_JWT =
    "eyJhbGciOiJub25lIn0.eyJpc3MiOiJ0ZXN0IiwiZXhwIjo0MDAwMDAwMDAwfQ.sig";

// every value of the header `name` in a request's headers, in order (the names compare without regard to case)
inline std::vector<std::string> fakeEdgeHeaderValues(const std::string &headers, const std::string &name) {
    std::vector<std::string> values;
    size_t pos = headers.find("\r\n"); // the request line comes first
    while (pos != std::string::npos) {
        pos += 2;
        size_t end = headers.find("\r\n", pos);
        std::string line = headers.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
        size_t colon = line.find(':');
        if (colon != std::string::npos && colon == name.size() &&
            std::equal(name.begin(), name.end(), line.begin(),
                       [](char a, char b) { return std::tolower((unsigned char) a) == std::tolower((unsigned char) b); })) {
            size_t value = line.find_first_not_of(" \t", colon + 1);
            values.push_back(value == std::string::npos ? "" : line.substr(value));
        }
        pos = end;
    }
    return values;
}

// the value of the header `name` in a request's headers (the first one, if there are several), or ""
inline std::string fakeEdgeHeaderValue(const std::string &headers, const std::string &name) {
    auto values = fakeEdgeHeaderValues(headers, name);
    return values.empty() ? "" : values.front();
}

inline std::string fakeEdgeUrlDecode(const std::string &in) {
    std::string out;
    for (size_t i = 0; i < in.size(); i++) {
        if (in[i] == '+') {
            out += ' ';
        } else if (in[i] == '%' && i + 2 < in.size()) {
            out += (char) std::stoi(in.substr(i + 1, 2), nullptr, 16);
            i += 2;
        } else {
            out += in[i];
        }
    }
    return out;
}

// the value of `name` in an application/x-www-form-urlencoded body, or ""
inline std::string fakeEdgeFormValue(const std::string &form, const std::string &name) {
    size_t pos = 0;
    while (pos < form.size()) {
        size_t end = form.find('&', pos);
        if (end == std::string::npos) end = form.size();
        std::string pair = form.substr(pos, end - pos);
        size_t eq = pair.find('=');
        if (eq != std::string::npos && pair.substr(0, eq) == name) return fakeEdgeUrlDecode(pair.substr(eq + 1));
        pos = end + 1;
    }
    return "";
}

inline std::string fakeEdgeIso8601(time_t t) {
    struct tm tm = {};
#if _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    char buf[40];
    strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S.000000Z", &tm);
    return buf;
}

class FakeEdgeEndpoint {
public:
    uint16_t port{};

    FakeEdgeEndpoint() {
#if _WIN32
        WSADATA wsaData;
        WSAStartup(MAKEWORD(2, 2), &wsaData);
#endif
        listen_fd_ = (int) ::socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, (const char *) &one, sizeof(one));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        REQUIRE(::bind(listen_fd_, (sockaddr *) &addr, sizeof(addr)) == 0);

        socklen_t len = sizeof(addr);
        REQUIRE(getsockname(listen_fd_, (sockaddr *) &addr, &len) == 0);
        port = ntohs(addr.sin_port);

        listen(listen_fd_, 16);
        accept_thread_ = std::thread([this] { acceptLoop(); });
    }

    ~FakeEdgeEndpoint() {
        stop_ = true;
        shutdown(listen_fd_, FAKE_EDGE_SHUT_BOTH);
        FAKE_EDGE_CLOSESOCK(listen_fd_);
        if (accept_thread_.joinable()) accept_thread_.join();
        for (auto &t: workers_) {
            if (t.joinable()) t.join();
        }
#if _WIN32
        WSACleanup();
#endif
    }

    std::string url(const char *path) const {
        return "http://127.0.0.1:" + std::to_string(port) + path;
    }

    // added as "session_cert" to every default token response
    void setSessionCert(const std::string &pem) {
        std::lock_guard<std::mutex> lock(mu_);
        session_cert_ = pem;
    }

    // answer token requests that are about a CSR (a code exchange after a login that submitted one, or a refresh
    // that carries one) with a session_cert issued for that CSR, valid for `seconds`. 0 stops it
    void issueCerts(long seconds) {
        std::lock_guard<std::mutex> lock(mu_);
        issue_seconds_ = seconds;
    }

    // each scripted reply answers exactly one login (either leg) or one token request, then the default resumes
    void scriptLogin(const std::string &statusLine, const std::string &body = "") {
        std::lock_guard<std::mutex> lock(mu_);
        login_script_.push_back({statusLine, body});
    }

    void scriptToken(const std::string &statusLine, const std::string &body = "") {
        std::lock_guard<std::mutex> lock(mu_);
        token_script_.push_back({statusLine, body});
    }

    // answer a request for a session cert (POST SESSION_CERTS_PATH) with a cert issued for the CSR in its body, valid
    // for `seconds`. 0 stops it: the request is then answered 404, like any unknown path
    void issueHttpCerts(long seconds) {
        std::lock_guard<std::mutex> lock(mu_);
        http_issue_seconds_ = seconds;
    }

    // the next `count` requests for a session cert are read and never answered, and their connections are kept open
    // until the endpoint stops: what a connection that died without a FIN or an RST looks like to the client
    void holdCertRequests(int count) {
        std::lock_guard<std::mutex> lock(mu_);
        held_certs_ = count;
    }

    // each scripted reply answers exactly one request, then the default resumes
    void scriptCert(const std::string &statusLine, const std::string &body = "") {
        std::lock_guard<std::mutex> lock(mu_);
        cert_script_.push_back({statusLine, body});
    }

    // a legacy controller: POST LEGACY_AUTH_PATH issues session N ("legacy-session-N", token "legacy-token-N"), and
    // GET LEGACY_SESSION_PATH answers with the latest one, unless scripted
    void scriptSession(const std::string &statusLine, const std::string &body = "") {
        std::lock_guard<std::mutex> lock(mu_);
        session_script_.push_back({statusLine, body});
    }

    // the body of session N of the legacy controller, for scriptSession(): with the MFA query of a session that waits
    // for a code if `mfa` is set
    static std::string legacySession(int n, bool mfa = false) {
        static const char *const MFA_QUERY =
                R"([{"id":"mfa-1","typeId":"MFA","provider":"ziti","isTotpEnrolled":true,)"
                R"("httpMethod":"POST","httpUrl":"./authenticate/mfa","minLength":4,"maxLength":8,)"
                R"("format":"numeric"}])";
        return sessionJson(n, mfa ? MFA_QUERY : "[]");
    }

    // request bodies received on `path`, in arrival order
    std::vector<std::string> bodies(const std::string &path) const {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = bodies_.find(path);
        return it == bodies_.end() ? std::vector<std::string>{} : it->second;
    }

    // the value of the header `name` of every request received on `path` ("" for one without), in arrival order
    std::vector<std::string> requestHeaders(const std::string &path, const std::string &name) const {
        std::lock_guard<std::mutex> lock(mu_);
        std::vector<std::string> out;
        auto it = heads_.find(path);
        if (it != heads_.end()) {
            for (const auto &block: it->second) out.push_back(fakeEdgeHeaderValue(block, name));
        }
        return out;
    }

    std::vector<std::string> authorizations(const std::string &path) const {
        return requestHeaders(path, "Authorization");
    }

    // what the requests for a session cert carried: the body, the bearer token of an OIDC client, the session token
    // of a legacy one
    std::vector<std::string> certBodies() const { return bodies(SESSION_CERTS_PATH); }
    std::vector<std::string> certAuth() const { return authorizations(SESSION_CERTS_PATH); }

    // every Authorization header of the requests for a session cert, one list per request, in arrival order: the
    // bearer token and the ext tokens of a client that has them
    std::vector<std::vector<std::string>> certAuthHeaders() const {
        std::lock_guard<std::mutex> lock(mu_);
        std::vector<std::vector<std::string>> out;
        auto it = heads_.find(SESSION_CERTS_PATH);
        if (it != heads_.end()) {
            for (const auto &block: it->second) out.push_back(fakeEdgeHeaderValues(block, "Authorization"));
        }
        return out;
    }
    std::vector<std::string> certSessions() const { return requestHeaders(SESSION_CERTS_PATH, "zt-session"); }

private:
    struct Scripted {
        std::string statusLine;
        std::string body;
    };
    using Headers = std::vector<std::pair<std::string, std::string>>;

    void acceptLoop() {
        while (!stop_) {
            int client = (int) accept(listen_fd_, nullptr, nullptr);
            if (client == FAKE_EDGE_INVALID_SOCK) {
                if (stop_) return;
                continue;
            }
            workers_.emplace_back([this, client] { serve(client); });
        }
    }

    // read headers, then exactly Content-Length body bytes (leaving bytes unread
    // before close() causes an RST on Windows that can eat our response)
    void serve(int client) {
        char buf[8192];
        std::string received;
        size_t headerEnd;
        while ((headerEnd = received.find("\r\n\r\n")) == std::string::npos) {
            auto n = recv(client, buf, sizeof(buf), 0);
            if (n <= 0) { FAKE_EDGE_CLOSESOCK(client); return; }
            received.append(buf, (size_t) n);
        }

        size_t contentLength = 0;
        size_t clPos = received.find("Content-Length:");
        if (clPos != std::string::npos && clPos < headerEnd) {
            contentLength = (size_t) std::strtoul(received.c_str() + clPos + strlen("Content-Length:"), nullptr, 10);
        }
        while (received.size() < headerEnd + 4 + contentLength) {
            auto n = recv(client, buf, sizeof(buf), 0);
            if (n <= 0) { FAKE_EDGE_CLOSESOCK(client); return; }
            received.append(buf, (size_t) n);
        }
        std::string body = received.substr(headerEnd + 4, contentLength);

        std::string requestLine = received.substr(0, received.find("\r\n"));
        size_t targetStart = requestLine.find(' ');
        size_t targetEnd = requestLine.rfind(' ');
        std::string target = (targetStart == std::string::npos || targetEnd <= targetStart)
                                 ? std::string()
                                 : requestLine.substr(targetStart + 1, targetEnd - targetStart - 1);
        std::string path = target.substr(0, target.find('?'));

        {
            std::lock_guard<std::mutex> lock(mu_);
            bodies_[path].push_back(body);
            heads_[path].push_back(received.substr(0, headerEnd));
        }

        bool held = false;
        if (path == SESSION_CERTS_PATH) {
            std::lock_guard<std::mutex> lock(mu_);
            if (held_certs_ > 0) {
                held_certs_--;
                held = true;
            }
        }
        if (held) {
            while (!stop_) std::this_thread::sleep_for(std::chrono::milliseconds(20));
            FAKE_EDGE_CLOSESOCK(client);
            return;
        }

        std::string resp = respondTo(path, body);
        send(client, resp.data(), (int) resp.size(), 0);
        shutdown(client, FAKE_EDGE_SHUT_SEND);
        FAKE_EDGE_CLOSESOCK(client);
    }

    bool pop(std::deque<Scripted> &queue, Scripted &out) {
        std::lock_guard<std::mutex> lock(mu_);
        if (queue.empty()) return false;
        out = queue.front();
        queue.pop_front();
        return true;
    }

    // the answer to a request for a session cert: {"data": {"certificate": <cert issued for the CSR in the body>}}
    std::string certReply(const std::string &request, long valid) {
        const Headers json{{"Content-Type", "application/json"}};
        json_object *b = json_tokener_parse(request.c_str());
        json_object *csr = b ? json_object_object_get(b, "csr") : nullptr;
        std::string pem = csr ? issueCertForCsr(json_object_get_string(csr), valid) : "";
        json_object_put(b);
        if (pem.empty()) {
            return response("400 Bad Request", json, R"({"error":{"message":"invalid CSR"}})");
        }
        json_object *data = json_object_new_object();
        json_object_object_add(data, "certificate", json_object_new_string(pem.c_str()));
        json_object *root = json_object_new_object();
        json_object_object_add(root, "data", data);
        std::string out = json_object_to_json_string(root);
        json_object_put(root);
        return response("201 Created", json, out);
    }

    // the CSR a token request is about: a refresh names it, a code exchange is about the CSR of the login
    std::string csrOf(const std::string &request) {
        std::string csr = fakeEdgeFormValue(request, "csr_pem");
        if (csr.empty() && fakeEdgeFormValue(request, "grant_type") == "authorization_code") {
            std::lock_guard<std::mutex> lock(mu_);
            csr = login_csr_;
        }
        return csr;
    }

    // the default token response: FAKE_JWT as the access and the refresh token, with the session cert if one is set,
    // else one issued for the CSR of the request if issueCerts() says so
    std::string tokenBody(const std::string &request) {
        std::string cert;
        long valid = 0;
        {
            std::lock_guard<std::mutex> lock(mu_);
            cert = session_cert_;
            valid = issue_seconds_;
        }
        std::string csr = csrOf(request);
        if (cert.empty() && valid > 0 && !csr.empty()) {
            cert = issueCertForCsr(csr, valid);
        }
        json_object *o = json_object_new_object();
        json_object_object_add(o, "access_token", json_object_new_string(FAKE_JWT));
        json_object_object_add(o, "refresh_token", json_object_new_string(FAKE_JWT));
        if (!cert.empty()) {
            json_object_object_add(o, "session_cert", json_object_new_string(cert.c_str()));
        }
        std::string out = json_object_to_json_string(o);
        json_object_put(o);
        return out;
    }

    // session N of the legacy controller, which expires an hour from now
    static std::string sessionJson(int n, const std::string &auth_queries = "[]") {
        time_t now = time(nullptr);
        std::string id = "legacy-session-" + std::to_string(n);
        return R"({"data":{"id":")" + id + R"(","token":"legacy-token-)" + std::to_string(n) +
               R"(","identityId":"fake-id","expiresAt":")" + fakeEdgeIso8601(now + 3600) +
               R"(","updatedAt":")" + fakeEdgeIso8601(now) + R"(","cachedLastActivityAt":")" + fakeEdgeIso8601(now) +
               R"(","authQueries":)" + auth_queries + R"(,"identity":{"id":"fake-id","name":"fake"}},"meta":{}})";
    }

    std::string respondTo(const std::string &path, const std::string &body) {
        const Headers json{{"Content-Type", "application/json"}};
        Scripted s;

        if (path.find(DISCOVERY_SUFFIX) != std::string::npos) {
            json_object *o = json_object_new_object();
            json_object_object_add(o, "authorization_endpoint", json_object_new_string(url(AUTHORIZE_PATH).c_str()));
            json_object_object_add(o, "token_endpoint", json_object_new_string(url(TOKEN_PATH).c_str()));
            std::string out = json_object_to_json_string(o);
            json_object_put(o);
            return response("200 OK", json, out);
        }
        if (path == AUTHORIZE_PATH) {
            return response("302 Found", {{"Location", url(LOGIN_JWT_PATH) + "?authRequestID=test-req-1&x=1"}});
        }
        if (path == LOGIN_JWT_PATH || path == LOGIN_CERT_PATH) {
            json_object *b = json_tokener_parse(body.c_str());
            json_object *csr = b ? json_object_object_get(b, "csrPem") : nullptr;
            {
                std::lock_guard<std::mutex> lock(mu_);
                login_csr_ = csr ? json_object_get_string(csr) : "";
            }
            json_object_put(b);
            if (pop(login_script_, s)) return response(s.statusLine, json, s.body);
            return response("302 Found", {{"Location", url(CODE_PATH) + "?state=test-state"}});
        }
        if (path == CODE_PATH) {
            return response("302 Found", {{"Location", url("/auth/callback") + "?code=test-code&state=test-state"}});
        }
        if (path == TOKEN_PATH) {
            if (pop(token_script_, s)) return response(s.statusLine, json, s.body);
            return response("200 OK", json, tokenBody(body));
        }
        if (path == LEGACY_AUTH_PATH || path == LEGACY_SESSION_PATH) {
            if (path == LEGACY_SESSION_PATH && pop(session_script_, s)) return response(s.statusLine, json, s.body);
            int n = 0;
            {
                std::lock_guard<std::mutex> lock(mu_);
                n = path == LEGACY_AUTH_PATH ? ++legacy_sessions_ : legacy_sessions_;
            }
            if (n == 0) return response("401 Unauthorized", json, R"({"error":{"code":"UNAUTHORIZED"}})");
            return response("200 OK", json, sessionJson(n));
        }
        if (path == SESSION_CERTS_PATH) {
            if (pop(cert_script_, s)) return response(s.statusLine, json, s.body);
            long valid = 0;
            {
                std::lock_guard<std::mutex> lock(mu_);
                valid = http_issue_seconds_;
            }
            if (valid > 0) return certReply(body, valid);
        }
        return response("404 Not Found");
    }

    static std::string response(const std::string &statusLine,
                                const Headers &headers = {},
                                const std::string &body = "") {
        std::string out = "HTTP/1.1 " + statusLine + "\r\n";
        for (const auto &h: headers) {
            out += h.first + ": " + h.second + "\r\n";
        }
        out += "Content-Length: " + std::to_string(body.size()) + "\r\n";
        out += "Connection: close\r\n\r\n";
        out += body;
        return out;
    }

    int listen_fd_{};
    std::atomic<bool> stop_{false};
    std::thread accept_thread_;
    std::vector<std::thread> workers_;
    mutable std::mutex mu_;
    int held_certs_ = 0; // requests for a session cert that are still to be held
    long http_issue_seconds_ = 0;
    std::deque<Scripted> cert_script_;
    std::deque<Scripted> session_script_;
    std::string session_cert_; // the session_cert of the default token response, none if empty
    std::deque<Scripted> login_script_;
    std::deque<Scripted> token_script_;
    long issue_seconds_ = 0;
    std::string login_csr_; // the CSR of the last login
    int legacy_sessions_ = 0;
    std::map<std::string, std::vector<std::string>> bodies_;
    std::map<std::string, std::vector<std::string>> heads_; // the request headers, one block per request
};
