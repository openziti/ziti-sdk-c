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

// GH-1163: a controller that hands out an API session which is already expired by the clock of this
// machine (the usual reason is a wrong local clock) used to put the context into a loop that
// authenticated every ~20 ms: the legacy auth method asked for the next refresh in 0 s, and
// ztx_prepare() throws out a session token that is past its expiration on every loop iteration.
//
// These tests drive a real ziti_context against a fake legacy controller: it answers /version without
// the OIDC capability, so the context picks legacy authentication, and /authenticate with a session
// whose times the test chooses.

#include "fake_controller.h"

#include "catch2_includes.hpp"

#include <ctime>

using namespace fake_controller;

// internal (zt_internal.h cannot be included from C++): the api session token, which the context has
// only while it is fully authenticated
extern "C" const char *ziti_get_api_session_token(ziti_context ztx);
extern "C" void ziti_services_refresh(ziti_context ztx, bool now);
extern "C" void ziti_force_api_session_refresh(ziti_context ztx);
// ztx_test_helper.c: what the auth method reports
extern "C" void ztx_test_lose_session(ziti_context ztx);
extern "C" void ztx_test_restart_auth(ziti_context ztx);
extern "C" bool ztx_test_totp_required(ziti_context ztx);
extern "C" void ztx_test_set_totp_required(ziti_context ztx, bool required);

namespace {
    std::string iso8601(time_t t) {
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

    // A legacy (non-OIDC) controller that answers just enough for a context to authenticate.
    class FakeLegacyController {
    public:
        // `clock_offset`: seconds the controller's clock is ahead of ours (negative: behind).
        // `expires_in`: seconds from "now" on the controller's clock to the expiration of the
        // sessions it issues (negative: already expired when issued).
        FakeLegacyController(int64_t clock_offset, int64_t expires_in)
                : server_([this, clock_offset, expires_in](const std::string &, const std::string &path) {
            return respond(path, clock_offset, expires_in);
        }) {}

        // a request that is held unanswered ends now, so that the server can stop
        ~FakeLegacyController() { stalled_release_ = true; }

        std::string url() const { return server_.url(); }

        std::atomic<int> authenticate_count{0};

        // the first `stall_authentications` requests to /authenticate get no answer (until the controller goes away)
        std::atomic<int> stall_authentications{0};

        // the whole response to POST /authenticate/mfa; set before the context runs
        std::string mfa_reply = not_found();

        // the authQueries of the sessions it issues (the MFA query of a login that waits for a code); set before the context runs
        std::string auth_queries = "[]";

        // GET /current-api-session answers with the session of the last login (it is not found until this is set)
        std::atomic<bool> serve_api_session{false};

        // the api session it answers with says that the cert of the identity is to be extended
        std::atomic<bool> extension_requested{false};

        // what is wrong with the sessions it issues from now on
        enum class defect_t { none, empty_token, no_token, no_id };
        std::atomic<defect_t> defect{defect_t::none};

        // the apiBaseUrls it reports for the edge client API, as a JSON array (empty: none); set before the context runs
        std::string edge_base_urls;

        // it reports the edge client API (v1) among its API versions; set before the context runs
        bool report_edge_api = true;

        // the requests whose path ends with `suffix`
        int count(const std::string &suffix) const { return server_.count(suffix); }

    private:
        static bool ends_with(const std::string &s, const std::string &suffix) {
            return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
        }

        std::string respond(const std::string &path, int64_t clock_offset, int64_t expires_in) {
            if (ends_with(path, "/version")) {
                return json_response("200 OK", R"({"data":{"version":"v0.0.0-fake","revision":"fake","buildDate":"never",)"
                                      R"("runtimeVersion":"fake","capabilities":[],"buildFlags":[],)"
                                      R"("apiVersions":{)" +
                                      (report_edge_api ? R"("edge":{"v1":{"path":"/edge/client/v1")" +
                                                         (edge_base_urls.empty() ? "" : R"(,"apiBaseUrls":)" + edge_base_urls) +
                                                         "}}"
                                                       : std::string()) +
                                      R"(}},"meta":{}})");
            }
            if (ends_with(path, "/authenticate")) {
                if (stall_authentications.fetch_sub(1) > 0) {
                    while (!stalled_release_) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    }
                    return std::string();
                }
                int n = ++authenticate_count;
                return json_response("200 OK", session_body(n, clock_offset, expires_in, false));
            }
            if (ends_with(path, "/authenticate/mfa")) {
                return mfa_reply;
            }
            if (serve_api_session && ends_with(path, "/current-api-session")) {
                return json_response("200 OK", session_body(authenticate_count, clock_offset, expires_in,
                                                            extension_requested));
            }
            // what a context that stays logged in asks of it next: whether the services changed, and the services
            if (serve_api_session && ends_with(path, "/current-api-session/service-updates")) {
                return json_response("200 OK", R"({"data":{"lastChangeAt":"2026-10-30T12:00:00.000Z"},"meta":{}})");
            }
            if (serve_api_session && ends_with(path, "/services")) {
                return json_response("200 OK", R"({"data":[],"meta":{}})");
            }
            if (ends_with(path, "/extend")) {
                // the extension is asked for and turned down: nothing of it goes on
                return api_error("400 Bad Request", "COULD_NOT_VALIDATE");
            }
            return not_found();
        }

        std::string id_and_token(int n) const {
            std::string id = R"("id":"fake-session-)" + std::to_string(n) + R"(",)";
            std::string token = R"("token":"fake-token-)" + std::to_string(n) + R"(",)";
            switch (defect.load()) {
                case defect_t::empty_token: token = R"("token":"",)"; break;
                case defect_t::no_token: token.clear(); break;
                case defect_t::no_id: id.clear(); break;
                case defect_t::none: break;
            }
            return id + token;
        }

        std::string session_body(int n, int64_t clock_offset, int64_t expires_in, bool extension) const {
            time_t ctrl_now = time(nullptr) + (time_t) clock_offset;
            return R"({"data":{)" + id_and_token(n) + R"("identityId":"fake-id",)" +
                   (extension ? R"("isCertExtendable":true,"isCertExtendRequested":true,"authenticatorId":"fake-auth",)"
                              : "") +
                   R"("expiresAt":")" + iso8601(ctrl_now + (time_t) expires_in) + R"(",)" +
                   R"("updatedAt":")" + iso8601(ctrl_now) + R"(",)" +
                   R"("cachedLastActivityAt":")" + iso8601(ctrl_now) + R"(",)" +
                   R"("authQueries":)" + auth_queries + R"(,"identity":{"id":"fake-id","name":"fake"}},"meta":{}})";
        }

        std::atomic<bool> stalled_release_{false};
        FakeHttpServer server_;
    };

    struct mfa_result {
        int calls = 0;
        int status = ZITI_WTF;
    };

    void on_mfa(ziti_context, int status, void *ctx) {
        auto *r = static_cast<mfa_result *>(ctx);
        r->calls++;
        r->status = status;
    }
}

// ziti_refresh() asks the controller for the model of the context, which takes an api session: it says
// no when the context has none, instead of starting requests that can only fail
TEST_CASE("ziti-refresh-is-refused-when-the-context-is-not-fully-authenticated", "[legacy-auth][refresh]") {
    FakeLegacyController ctrl(0, -60);  // every session it issues is expired: the authentication fails
    int rc = ZITI_OK;
    run_context(ctrl.url(), 10000, [&](const context_run &run) {
        if (run.auth_failed == 0) {
            return false;
        }
        rc = ziti_refresh(run.ztx);
        return true;
    });

    CHECK(rc == ZITI_INVALID_STATE);
}

TEST_CASE("ziti-refresh-is-accepted-when-the-context-is-fully-authenticated", "[legacy-auth][refresh]") {
    FakeLegacyController ctrl(0, 1800);
    int rc = ZITI_INVALID_STATE;
    run_context(ctrl.url(), 10000, [&](const context_run &run) {
        if (ziti_get_api_session_token(run.ztx) == nullptr) {
            return false;
        }
        rc = ziti_refresh(run.ztx);
        return true;
    });

    CHECK(rc == ZITI_OK);
}

namespace {
    struct refresh_effects {
        int polls;              // requests of the refresh that the controller got
        int session_refreshes;  // requests for the api session after the one that follows the login: a request that
                                // is turned down has the session refreshed
    };

    // A refresh of the services is queued while the context is fully authenticated, and the context has left that
    // state by the time it runs. The context makes none of these requests for any other reason on its own: the
    // fake controller answers nothing else.
    refresh_effects refresh_that_is_due_after_leaving_fully_authenticated(void (*leave)(ziti_context)) {
        FakeLegacyController ctrl(0, 1800);
        int ticks_since_leaving = -1;
        run_context(ctrl.url(), 10000, [&](const context_run &run) {
            if (ticks_since_leaving < 0) {
                if (ziti_get_api_session_token(run.ztx) == nullptr) {
                    return false;
                }
                ziti_services_refresh(run.ztx, true);  // runs on the next pass of the loop
                leave(run.ztx);
                ticks_since_leaving = 0;
                return false;
            }
            return ++ticks_since_leaving >= 6;
        });
        return {ctrl.count("/current-identity/edge-routers") + ctrl.count("/current-api-session/service-updates"),
                ctrl.count("/current-api-session") - 1};
    }
}

// the refresh has nothing to poll with once the api session is gone or the authentication starts over, and the
// authentication starts it again: a refresh that was due before that must not send its requests
TEST_CASE("services-refresh-that-is-due-does-not-poll-a-context-that-left-fully-authenticated",
          "[legacy-auth][refresh]") {
    // the requests have no api session token to go with and are refused before they leave: the 401 they come back
    // with is taken for a lost session, and has the session refreshed again
    SECTION("the api session is lost") {
        auto effects = refresh_that_is_due_after_leaving_fully_authenticated(ztx_test_lose_session);
        CHECK(effects.polls == 0);
        CHECK(effects.session_refreshes == 0);
    }
    SECTION("the authentication starts over") {
        auto effects = refresh_that_is_due_after_leaving_fully_authenticated(ztx_test_restart_auth);
        CHECK(effects.polls == 0);
        CHECK(effects.session_refreshes == 0);
    }
}

// control: nothing is wrong with the clocks or the session
TEST_CASE("legacy-auth-healthy-session", "[legacy-auth][GH-1163]") {
    FakeLegacyController ctrl(0, 1800);
    auto run = run_context(ctrl.url(), 3000);

    CHECK(ctrl.authenticate_count.load() == 1);
    CHECK(run.auth_failed == 0);
}

// the login goes to the edge client API at the path the controller reports, not to the root of the controller, which
// only works while the controller still maps unprefixed paths to that API
TEST_CASE("legacy-auth-logs-in-at-the-path-of-the-edge-client-api", "[legacy-auth]") {
    FakeLegacyController ctrl(0, 1800);
    auto run = run_context(ctrl.url(), 3000);

    CHECK(run.auth_failed == 0);
    CHECK(ctrl.count("/edge/client/v1/authenticate") == 1);
    CHECK(ctrl.count("/authenticate") == 1);
}

// the address the controller advertises is not one the context can reach (NAT, a port mapping, a load balancer): the
// login goes where the context reached the controller, as every other request does
TEST_CASE("legacy-auth-logs-in-where-the-context-reached-the-controller", "[legacy-auth]") {
    FakeLegacyController ctrl(0, 1800);
    ctrl.edge_base_urls = R"(["http://127.0.0.1:1/edge/client/v1"])";
    auto run = run_context(ctrl.url(), 3000);

    CHECK(run.auth_failed == 0);
    CHECK(ctrl.count("/edge/client/v1/authenticate") == 1);
}

// a controller that does not report the edge client API serves it at the standard path: the login goes there
TEST_CASE("legacy-auth-logs-in-at-the-standard-path-when-the-controller-reports-none", "[legacy-auth]") {
    FakeLegacyController ctrl(0, 1800);
    ctrl.report_edge_api = false;
    auto run = run_context(ctrl.url(), 3000);

    CHECK(run.auth_failed == 0);
    CHECK(ctrl.count("/edge/client/v1/authenticate") == 1);
    CHECK(ctrl.count("/authenticate") == 1);
}

// the controller's clock is a day behind ours: its sessions look expired here, they are not,
// and the context carries on with the session
TEST_CASE("legacy-auth-controller-clock-behind", "[legacy-auth][GH-1163]") {
    FakeLegacyController ctrl(-86400, 1800);
    auto run = run_context(ctrl.url(), 3000);

    CHECK(ctrl.authenticate_count.load() == 1);
    CHECK(run.auth_failed == 0);
}

// the controller issues a session that is already expired on its own clock: that is a failed
// authentication, and the next attempt waits instead of asking right away
TEST_CASE("legacy-auth-controller-issues-expired-session", "[legacy-auth][GH-1163]") {
    FakeLegacyController ctrl(0, -60);
    auto run = run_context(ctrl.url(), 3000);

    CHECK(ctrl.authenticate_count.load() == 1);
    CHECK(run.auth_failed == 1);
}

// the controller issues a session the context cannot use, one without an id or a token: it is dropped, the login does
// not complete, and the next attempt backs off. The backoff is random from 0 s (a second attempt can come within the
// run), so the count only rules out a loop
TEST_CASE("legacy-auth-controller-issues-session-without-id-or-token", "[legacy-auth]") {
    using defect_t = FakeLegacyController::defect_t;
    FakeLegacyController ctrl(0, 1800);
    SECTION("empty token") { ctrl.defect = defect_t::empty_token; }
    SECTION("no token") { ctrl.defect = defect_t::no_token; }
    SECTION("no id") { ctrl.defect = defect_t::no_id; }

    auto run = run_context(ctrl.url(), 3000);

    CHECK(ctrl.authenticate_count.load() >= 1);
    CHECK(ctrl.authenticate_count.load() <= 3);
    CHECK(run.fully_authenticated == 0);
}

// a login that the controller takes and never answers (a controller that went away in the middle of it) is given up
// after a while and tried again, instead of waiting for good.
// Hidden: it waits out the real request timeout and a backoff (30-50 s). Run it by hand: all_tests "[request-timeout]"
TEST_CASE("legacy-auth-login-with-no-answer-is-tried-again", "[.][request-timeout]") {
    FakeLegacyController ctrl(0, 1800);
    ctrl.stall_authentications = 1;

    bool authenticated = false;
    auto run = run_context(ctrl.url(), 90000, [&](const context_run &run) {
        authenticated = ziti_get_api_session_token(run.ztx) != nullptr;
        return authenticated;
    });

    CHECK(authenticated);
    CHECK(ctrl.count("/authenticate") == 2);
    CHECK(run.auth_failed == 0);
}

// a refresh that gets such a session drops it too: the context carries on with the session it has
TEST_CASE("legacy-auth-refresh-to-a-session-without-id-or-token-keeps-the-session", "[legacy-auth]") {
    using defect_t = FakeLegacyController::defect_t;
    FakeLegacyController ctrl(0, 1800);
    ctrl.serve_api_session = true;
    defect_t defect = defect_t::none;
    SECTION("empty token") { defect = defect_t::empty_token; }
    SECTION("no token") { defect = defect_t::no_token; }
    SECTION("no id") { defect = defect_t::no_id; }

    bool refreshed = false;
    uint64_t refreshed_at = 0;
    int refreshes_before = 0;
    std::string token_after;
    auto run = run_context(ctrl.url(), 5000, [&](const context_run &run) {
        uint64_t now = uv_now(test_loop());
        if (!refreshed) {
            if (run.fully_authenticated > 0 && ctrl.count("/current-api-session") >= 1) {
                ctrl.defect = defect;
                refreshes_before = ctrl.count("/current-api-session");
                ziti_force_api_session_refresh(run.ztx);
                refreshed = true;
                refreshed_at = now;
            }
            return false;
        }
        if (now - refreshed_at < 1000) {
            return false;
        }
        const char *token = ziti_get_api_session_token(run.ztx);
        token_after = token ? token : "";
        return true;
    });

    REQUIRE(refreshed);
    CHECK(ctrl.count("/current-api-session") > refreshes_before);
    CHECK(token_after == "fake-token-1");
    CHECK(ctrl.authenticate_count.load() == 1);
    CHECK(run.auth_failed == 0);
}

// A code that the controller does not take (a wrong one, or a controller that cannot answer) is reported to the caller,
// and that is all: a session that has no MFA query to answer (it is fully authenticated, a posture check that needs a
// code came later) has nothing to ask for again. The login that waits for a code is asked for it again, from the MFA
// query of its session; with no query the auth method reported "partially authenticated" with nothing to prompt for,
// and the context dereferenced the missing query.
TEST_CASE("legacy-auth-code-turned-down-on-an-authenticated-session", "[legacy-auth][mfa]") {
    auto [reply, status] = GENERATE(table<std::string, int>({
        {api_error("400 Bad Request", "MFA_INVALID_TOKEN"), ZITI_MFA_INVALID_TOKEN},
        {api_error("401 Unauthorized", "INVALID_AUTHENTICATION"), ZITI_MFA_INVALID_TOKEN},
        {json_response("503 Service Unavailable", R"({"error":{"code":"UNAVAILABLE"}})"), ZITI_CONTROLLER_UNAVAILABLE},
        {not_found(), ZITI_CONTROLLER_UNAVAILABLE},
    }));
    CAPTURE(reply);
    FakeLegacyController ctrl(0, 1800);
    ctrl.mfa_reply = reply;

    mfa_result r;
    bool asked = false;
    int polls_after_answer = 0;
    bool authenticated = false;
    run_context(ctrl.url(), 10000, [&](const context_run &run) {
        if (!asked) {
            if (ziti_get_api_session_token(run.ztx) == nullptr) {
                return false;
            }
            asked = true;
            ziti_mfa_auth(run.ztx, "000000", on_mfa, &r);
            return false;
        }
        // a few polls after the answer, what the context does about it has been done
        if (r.calls == 0 || ++polls_after_answer < 4) {
            return false;
        }
        authenticated = ziti_get_api_session_token(run.ztx) != nullptr;
        return true;
    });

    CHECK(r.calls == 1);
    CHECK(r.status == status);
    CHECK(ctrl.count("/authenticate/mfa") == 1);
    // the session is as it was
    CHECK(authenticated);
    CHECK(ctrl.authenticate_count.load() == 1);
}

// the other side of it: the login that waits for a code has the MFA query on its session, and a code that is turned
// down has the app asked for the next one
TEST_CASE("legacy-auth-code-turned-down-on-a-login-that-waits-for-one-asks-again", "[legacy-auth][mfa]") {
    FakeLegacyController ctrl(0, 1800);
    ctrl.mfa_reply = api_error("400 Bad Request", "MFA_INVALID_TOKEN");
    ctrl.auth_queries = R"([{"id":"mfa-1","typeId":"MFA","provider":"ziti","isTotpEnrolled":true,)"
                        R"("httpMethod":"POST","httpUrl":"./authenticate/mfa","minLength":4,"maxLength":8,)"
                        R"("format":"numeric"}])";

    mfa_result r;
    bool asked = false;
    int polls_after_answer = 0;
    bool asked_again = false;
    bool authenticated = true;
    run_context(ctrl.url(), 10000, [&](const context_run &run) {
        if (!asked) {
            // the context asks the app for a code when the login says so
            if (!ztx_test_totp_required(run.ztx)) {
                return false;
            }
            asked = true;
            // forget it, to see that the app is told again
            ztx_test_set_totp_required(run.ztx, false);
            ziti_mfa_auth(run.ztx, "000000", on_mfa, &r);
            return false;
        }
        if (r.calls == 0 || ++polls_after_answer < 4) {
            return false;
        }
        asked_again = ztx_test_totp_required(run.ztx);
        authenticated = ziti_get_api_session_token(run.ztx) != nullptr;
        return true;
    });

    CHECK(r.calls == 1);
    CHECK(r.status == ZITI_MFA_INVALID_TOKEN);
    CHECK(asked_again);
    // the login is not over
    CHECK_FALSE(authenticated);
}

// The controller is asked to extend the cert of an identity that is online: the refresh of its api session says so, and
// the context extends the cert (as it does with an OIDC login, which reports every refresh).
TEST_CASE("legacy-auth-refresh-extends-the-cert-the-controller-asks-to-extend", "[legacy-auth][cert-extension]") {
    FakeLegacyController ctrl(0, 1800);
    ctrl.serve_api_session = true;

    bool refreshed = false;
    int extends_before_refresh = -1;
    run_context(ctrl.url(), 5000, [&](const context_run &run) {
        if (!refreshed) {
            // the login is complete, and its api session said nothing of the extension
            if (run.fully_authenticated > 0 && ctrl.count("/current-api-session") >= 1) {
                extends_before_refresh = ctrl.count("/extend");
                ctrl.extension_requested = true;
                ziti_force_api_session_refresh(run.ztx);
                refreshed = true;
            }
            return false;
        }
        return ctrl.count("/extend") > 0;
    }, ZitiConfigEvent);

    REQUIRE(refreshed);
    CHECK(extends_before_refresh == 0);
    CHECK(ctrl.count("/extend") == 1);
    // one session through all of it
    CHECK(ctrl.authenticate_count.load() == 1);
}

// control: a refresh that asks for nothing extends nothing
TEST_CASE("legacy-auth-refresh-does-not-extend-a-cert-nobody-asked-to-extend", "[legacy-auth][cert-extension]") {
    FakeLegacyController ctrl(0, 1800);
    ctrl.serve_api_session = true;

    bool refreshed = false;
    uint64_t refreshed_at = 0;
    run_context(ctrl.url(), 5000, [&](const context_run &run) {
        uint64_t now = uv_now(test_loop());
        if (!refreshed) {
            if (run.fully_authenticated > 0 && ctrl.count("/current-api-session") >= 1) {
                ziti_force_api_session_refresh(run.ztx);
                refreshed = true;
                refreshed_at = now;
            }
            return false;
        }
        return now - refreshed_at > 1000;
    }, ZitiConfigEvent);

    REQUIRE(refreshed);
    CHECK(ctrl.count("/extend") == 0);
}
