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

//
//

#include "zt_internal.h"

#include <assert.h>
#include <string.h>

#ifdef _WIN32
#define timegm _mkgmtime
#endif
#include <time.h>


static void on_create_cert(ziti_create_api_cert_resp *resp, const ziti_error *e, void *ctx) {
    ziti_context ztx = ctx;
    if (e) {
        ZTX_LOG(ERROR, "failed to create session cert: %d/%s", (int)e->err, e->message);
    } else {
        ZTX_LOG(DEBUG, "received API session certificate");
    }
    if (!e && ztx->session_x509.cert != NULL) {
        // the auth method delivered a cert while the request was out: that one is presented, this one is not needed
        ZTX_LOG(DEBUG, "dropping the API session certificate: the auth method delivered one");
        free_ziti_create_api_cert_resp_ptr(resp);
    } else if (!e) {
        tlsuv_private_key_t pk = ztx->session_creds.key ? ztx->session_creds.key : ztx->id_creds.key;
        tlsuv_certificate_t cert;
        if (ztx->channel_tls->load_cert(&cert, resp->client_cert_pem, strlen(resp->client_cert_pem)) != 0) {
            ZTX_LOG(ERROR, "failed to parse supplied session cert");
        } else {
            ztx_set_channel_cert(ztx, NULL, NULL);
            if (ztx_set_channel_cert(ztx, pk, cert) != 0) {
                ZTX_LOG(ERROR, "failed to set session cert");
                // what to do here? this shouldn't happen
                cert->free(cert);
            } else {
                if (ztx->session_creds.cert) {
                    ztx->session_creds.cert->free(ztx->session_creds.cert);
                    ztx->session_creds.cert = NULL;
                }

                ztx->session_creds.cert = cert;
                ZTX_LOG(VERBOSE, "API session cert: %s", cert->get_text(cert));
            }
        }
        free_ziti_create_api_cert_resp_ptr(resp);
    }

    if (ztx->session_creds.cert) {
        tlsuv_certificate_t cert = ztx->session_creds.cert;
        struct tm expire;
        uv_timeval64_t now;
        if (cert->get_expiration(cert, &expire) == 0 &&
            uv_gettimeofday(&now) == 0) {
            int64_t expires_in = timegm(&expire) - now.tv_sec;
            if (expires_in < 30) { // avoid churn near the end of cert validity
                // this happens if we failed to reach controller for a while
                ZTX_LOG(WARN, "current session cert already expired");
                expires_in = 30;
            } else {
                ZTX_LOG(DEBUG, "session cert expires in %" PRId64 " seconds", expires_in);
                expires_in = (expires_in * 2) / 3;
            }
            ztx_set_deadline(ztx, expires_in * 1000, &ztx->session_creds_deadline,
                             ztx_request_session_cert, ztx);
        }
    }
}

void ztx_request_session_cert(ziti_context ztx) {
    if (ztx->session_x509.cert != NULL) {
        ZTX_LOG(DEBUG, "not requesting session cert, the auth method delivered one");
        return;
    }

    if (ztx->auth_state != ZitiAuthStateFullyAuthenticated) {
        ZTX_LOG(WARN, "not requesting session cert, auth_state is %d", ztx->auth_state);
        return;
    }

    if (ztx->session_creds.key == NULL &&
        ztx->channel_tls->generate_key(&ztx->session_creds.key) != 0) {
        ZTX_LOG(ERROR, "failed to generate key for session cert");
        return;
    }

    // avoid triggering deadline during current request
    clear_deadline(&ztx->session_creds_deadline);

    ZTX_LOG(DEBUG, "requesting session certificate");
    char *csr = NULL;
    char common_name[65]; // X509.CN has a limit of 64 chars

    ziti_identity *identity = (ziti_identity*)ztx->identity_data;
    if (identity == NULL) identity = &ztx->session->identity;
    if (identity) {
        snprintf(common_name, sizeof(common_name), "%s-%" PRIu64,
                 identity->id, uv_now(ztx->loop));
    } else {
        snprintf(common_name, sizeof(common_name), "ziti-%u-%" PRIu64,
                 ztx->id, uv_now(ztx->loop));
    }

    ZTX_LOG(DEBUG, "creating session CSR with CN=%s", common_name);
    size_t csr_len;
    int rc = ztx->channel_tls->generate_csr_to_pem(ztx->session_creds.key, &csr, &csr_len,
                                                   "O", "OpenZiti",
                                                   "OU", "ziti-sdk",
                                                   "CN", common_name,
                                                   NULL);
    if (rc != 0) {
        ZTX_LOG(ERROR, "failed to generate CSR for session cert");
    } else {
        ZTX_LOG(DEBUG, "sending CSR to sign");
        ZTX_LOG(DEBUG, "%.*s", (int)csr_len, csr);
        ziti_ctrl_create_api_certificate(ztx_get_controller(ztx), csr, on_create_cert, ztx);
    }
    free(csr);
}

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
    ztx_clear_session_creds(ztx);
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

    if (ztx->session_x509.key == creds->key && ztx->session_x509.cert == creds->cert && ztx->session_creds.cert == NULL) {
        // every refresh delivers it again: the contexts present it already. setting a cert is not free (win32crypto
        // writes the key to the user key store each time)
        return true;
    }

    ztx_clear_session_creds(ztx); // the method's cert takes the place of one the context asked for itself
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
    // else: the identity cert, or a session cert the context asked for itself, as before
}

int ztx_set_identity_cert(ziti_context ztx, tlsuv_private_key_t key, tlsuv_certificate_t cert) {
    // a session pair stands in for the identity cert on every context, and stays there: the contexts go back to the
    // new identity cert, which the caller records in id_creds, when the pair goes. It is not checked here, but
    // when the contexts are given it
    if (ztx->session_x509.cert != NULL && ztx->session_x509.cert != ztx->id_creds.cert) {
        return ZITI_OK;
    }

    // a session cert of the context's own only stands in for the identity certificate: drop it, and its renewal
    ztx_clear_session_creds(ztx);
    if (ztx_set_all_certs(ztx, key, cert) != 0) {
        ztx_clear_creds(ztx); // back to the identity cert there was, not a mix of the two
        return ZITI_INVALID_CERT_KEY_PAIR;
    }
    ztx->session_x509 = (struct tls_credentials){.key = key, .cert = cert};
    return ZITI_OK;
}

void ztx_clear_session_creds(ziti_context ztx) {
    if (ztx->session_creds.cert || ztx->session_creds.key) {
        if (ztx->channel_tls) {
            ztx_set_channel_cert(ztx, NULL, NULL);
            ztx_set_channel_cert(ztx, ztx->id_creds.key, ztx->id_creds.cert);
        }

        if (ztx->session_creds.cert) {
            ztx->session_creds.cert->free(ztx->session_creds.cert);
            ztx->session_creds.cert = NULL;
        }

        if (ztx->session_creds.key) {
            ztx->session_creds.key->free(ztx->session_creds.key);
            ztx->session_creds.key = NULL;
        }
    }
    clear_deadline(&ztx->session_creds_deadline);
}
