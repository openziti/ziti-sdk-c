"""An identity without a cert of its own reaches a service through an edge router with a session cert.

The identity logs in with a token from the idp (``idp_signer``), and the controller signs a session cert for it, which
the channel to the router presents: ``ext-jwt-identity-without-cert-connects`` in session_cert_tests.cpp. It runs in
both login modes, and below 2.0 too: a controller without OIDC is a 1.x one in the field, and the legacy method asks
for the cert itself.
"""

from conftest import ziti_edge
from test_integ import run_catch_test


def test_ext_jwt_identity_without_cert_connects(idp, idp_signer, idp_user, client_identity, test_service, echo_server,
                                                tmp_path):
    ziti_edge("create", "identity", idp_user, "--external-id", idp_user, "-a", "client")
    env = {
        # only the controller's address and CA: the case takes nothing else from it
        "test_client": client_identity["path"],
        "test_service": test_service["name"],
        "IDP_SIGNER": idp_signer,
        "IDP_TOKEN": idp.password_grant(idp_user)["access_token"],
    }
    run_catch_test(env, tmp_path, test="ext-jwt-identity-without-cert-connects")
