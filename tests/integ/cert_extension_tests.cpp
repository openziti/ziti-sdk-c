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

// The extension of the identity cert against a real controller. The controller is asked to flag the cert authenticator
// of the identity for extension (`ziti edge update authenticator cert <id> --request-extend`, test_integ.py does it
// before this runs), and the context, which is told so by its api session, asks for a new cert and has it verified.
// ZitiConfigEvent is raised after the controller accepted the verification: the new cert is what the application is to
// save. Requires the `test_client` env var, the identity whose cert authenticator is flagged, and `test_service`.

#include "fixtures.h"

#include <string>

namespace {

// the PEM of a cert as the config has it: a "pem:" prefix is the config's, not the cert's
std::string pem_of(const char *cert) {
    std::string pem = cert ? cert : "";
    if (pem.rfind("pem:", 0) == 0) {
        pem.erase(0, 4);
    }
    return pem;
}

class CertExtensionTest : public ZitiTestCase {
protected:
    std::string original;       // the cert of the identity file
    std::string extended;       // the first cert that a config event has and the identity file does not
    unsigned config_events{};

    CertExtensionTest() {
        original = pem_of(config.id.cert);
        options.events |= ZitiConfigEvent;
        options.event_cb = on_event;
        REQUIRE_ZITI_OK(ziti_context_set_options(ztx, &options));
    }

    static void on_event(ziti_context ztx, const ziti_event_t *ev) {
        if (ev->type == ZitiConfigEvent) {
            // the config is the context's: read what the test checks now. Other changes raise this event as
            // well (the controllers that the identity knows), so it is the cert that tells the extension.
            auto self = static_cast<CertExtensionTest *>(ziti_app_ctx(ztx));
            self->config_events++;
            std::string cert = pem_of(ev->cfg.config->id.cert);
            ZITI_LOG(INFO, "got config event: cert %s", cert == self->original ? "is the same" : "is new");
            if (self->extended.empty() && !cert.empty() && cert != self->original) {
                self->extended = cert;
            }
        }
        ZitiTestCase::event_cb(ztx, ev);
    }
};

}

TEST_CASE_METHOD(CertExtensionTest, "identity-cert-is-extended-when-the-controller-asks", "[integ][cert-extension]") {
    REQUIRE(original.find("BEGIN CERTIFICATE") != std::string::npos);

    REQUIRE_ZITI_OK(load());

    // the extension follows the login: the request for the cert, and its verification, on the controller
    REQUIRE(run(UNTIL(!extended.empty()), 30000));
    CHECK(extended.find("BEGIN CERTIFICATE") != std::string::npos);
    CHECK(extended != original);

    // the context goes on with the new cert
    CHECK(ensureService() != nullptr);
}
