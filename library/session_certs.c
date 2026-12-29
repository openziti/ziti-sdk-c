// Copyright (c) 2026.  NetFoundry Inc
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

// What a context presents to the controller and to the edge routers. The auth method owns the session cert and hands
// it over with every authentication, as the X509 credential of the chain (a session pair, else the identity cert): the
// context installs what it is given on its TLS contexts, and records it in `session_x509`. It never owns or frees it.

#include "zt_internal.h"

#include <assert.h>
#include <string.h>

int ztx_set_channel_cert(ziti_context ztx, tlsuv_private_key_t key, tlsuv_certificate_t cert) {
    if (ztx->e2ee_host_tls) {
        ztx->e2ee_host_tls->set_own_cert(ztx->e2ee_host_tls, key, cert);
    }
    if (ztx->e2ee_dial_tls) {
        ztx->e2ee_dial_tls->set_own_cert(ztx->e2ee_dial_tls, key, cert);
    }
    return ztx->channel_tls->set_own_cert(ztx->channel_tls, key, cert);
}

// every context that presents a cert presents this one: the controller TLS context, the channels and the e2ee
// contexts. A connection made before keeps the cert it was made with. 0, or the first failure: a cert the controller
// TLS context refuses is given to no other context
static int ztx_set_all_certs(ziti_context ztx, tlsuv_private_key_t key, tlsuv_certificate_t cert) {
    if (ztx->tlsCtx) {
        int rc = ztx->tlsCtx->set_own_cert(ztx->tlsCtx, key, cert);
        if (rc != 0) {
            return rc;
        }
    }
    if (ztx->channel_tls) {
        return ztx_set_channel_cert(ztx, key, cert);
    }
    return 0;
}

void ztx_clear_creds(ziti_context ztx) {
    // the identity key, with its cert if the config has one: a key without one in the config may hold its own (a
    // pkcs11 key with the cert on the token), and the TLS context takes the cert from the key then.
    // every context is set, whatever another one says: none may go on presenting a pair that is about to go
    tlsuv_private_key_t key = ztx->id_creds.key;
    tlsuv_certificate_t cert = key ? ztx->id_creds.cert : NULL;
    if (ztx->tlsCtx) {
        ztx->tlsCtx->set_own_cert(ztx->tlsCtx, key, cert);
    }
    if (ztx->channel_tls) {
        ztx_set_channel_cert(ztx, key, cert);
    }
    memset(&ztx->session_x509, 0, sizeof(ztx->session_x509));
}

bool ztx_install_creds(ziti_context ztx, const zt_x509 *creds) {
    assert(creds != NULL && creds->key != NULL && creds->cert != NULL);

    if (ztx->session_x509.key == creds->key && ztx->session_x509.cert == creds->cert) {
        // every refresh delivers it again: the contexts present it already. setting a cert is not free (win32crypto
        // writes the key to the user key store each time)
        return true;
    }

    if (ztx_set_all_certs(ztx, creds->key, creds->cert) != 0) {
        ZTX_LOG(ERROR, "a TLS context refused the certificate of the authentication, presenting the identity "
                       "certificate instead");
        ztx_clear_creds(ztx);
        return false;
    }

    ztx->session_x509 = *creds;
    const char *text = creds->cert->get_text(creds->cert); // only a leaf cert has one, with some TLS backends
    ZTX_LOG(VERBOSE, "presenting certificate: %s", text ? text : "(no description)");
    return true;
}

void ztx_present_chain(ziti_context ztx, const ziti_credential_t *chain) {
    const ziti_credential_t *cert_cred = NULL;
    for (const ziti_credential_t *cred = chain; cred != NULL; cred = cred->next) {
        if (cred->type == ZITI_CRED_TYPE_X509) {
            cert_cred = cred;
            break;
        }
    }
    if (cert_cred != NULL) {
        ztx_install_creds(ztx, &cert_cred->x509);
    } else if (ztx->session_x509.cert != NULL) {
        // the method delivers no cert now (a switch to one that does not): the pair it delivered is not presented
        ztx_clear_creds(ztx);
    }
    // else: the identity cert, or none, as before
}

int ztx_set_identity_cert(ziti_context ztx, tlsuv_private_key_t key, tlsuv_certificate_t cert) {
    // a session pair stands in for the identity cert on every context, and stays there: the contexts go back to the
    // new identity cert, which the caller records in id_creds, when the pair goes. It is not checked here, but
    // when the contexts are given it
    if (ztx->session_x509.cert != NULL && ztx->session_x509.cert != ztx->id_creds.cert) {
        return ZITI_OK;
    }

    if (ztx_set_all_certs(ztx, key, cert) != 0) {
        ztx_clear_creds(ztx); // back to the identity cert there was, not a mix of the two
        return ZITI_INVALID_CERT_KEY_PAIR;
    }
    ztx->session_x509 = (struct tls_credentials){.key = key, .cert = cert};
    return ZITI_OK;
}
