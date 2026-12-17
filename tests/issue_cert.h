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

// Issues a certificate for a CSR, for the tests that need a key and a cert that belong together: the TLS contexts
// check that a cert is for the key they are given, and the OpenSSL backend describes (expiration, text) only a leaf cert.

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <string>

// a certificate for the public key in `csr_pem`, signed by a throwaway key, valid for `seconds` from now
inline std::string issueCertForCsr(const std::string &csr_pem, long seconds) {
    BIO *in = BIO_new_mem_buf(csr_pem.data(), (int) csr_pem.size());
    X509_REQ *req = PEM_read_bio_X509_REQ(in, nullptr, nullptr, nullptr);
    BIO_free(in);
    if (req == nullptr) return "";

    EVP_PKEY *pub = X509_REQ_get_pubkey(req);
    EVP_PKEY *signer = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
    X509 *x = X509_new();
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), 4242);
    X509_gmtime_adj(X509_getm_notBefore(x), -60);
    X509_gmtime_adj(X509_getm_notAfter(x), seconds);
    X509_set_pubkey(x, pub);
    X509_NAME *name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *) "oidc-pop-test", -1, -1, 0);
    X509_set_issuer_name(x, name);
    X509_sign(x, signer, EVP_sha256());

    BIO *out = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(out, x);
    char *data = nullptr;
    long len = BIO_get_mem_data(out, &data);
    std::string pem(data, (size_t) len);

    BIO_free(out);
    X509_free(x);
    EVP_PKEY_free(signer);
    EVP_PKEY_free(pub);
    X509_REQ_free(req);
    return pem;
}
