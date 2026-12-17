#  Copyright (c) 2026.  NetFoundry Inc
#
#  SPDX-License-Identifier: Apache-2.0
#
#  Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#  https://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.

"""External JWT login with tokens from the in-process OIDC provider (``oidc_idp.py``).

An ``ext-jwt-signer`` trusting that provider (``idp_signer``) is the starting point of every external
JWT login. The first tests make the controller do what the SDK asks of it (``library/oidc.c``:
``/oidc/login/ext-jwt``, ``library/external_auth.c``: ``/enroll/token``), with a token from the idp and
no SDK involved, so that a failing SDK test can tell a harness problem from an SDK problem. The last
one runs the SDK itself, in each enroll mode.
"""

import base64
import hashlib
import json
import secrets
import select
import socket
import ssl
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import pytest

from conftest import IDP_CLIENT_ID, ziti_edge
from test_integ import run_catch_test

pytestmark = pytest.mark.require_ziti('>=2.0.0')

# the ``quickstart`` fixture lets ziti pick its default port
CTRL_URL = "https://127.0.0.1:1280"
# only the SDK's loopback listener is behind this, which is not running here
CALLBACK_URL = "http://localhost:20314/auth/callback"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


# the controller's certificate is not signed by anything this python trusts; it is our own, on loopback
_tls = ssl.create_default_context()
_tls.check_hostname = False
_tls.verify_mode = ssl.CERT_NONE
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect,
                                      urllib.request.HTTPSHandler(context=_tls))


def _request(method, url, *, headers=None, body=None, form=None):
    """Returns ``(status, headers, text)``; redirects are returned, not followed."""
    headers = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    elif form is not None:
        data = urllib.parse.urlencode(form).encode()
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with _opener.open(req, timeout=10) as resp:
            return resp.status, resp.headers, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode()


def _raw_to_loopback(url, request, half_close=False, read_answer=True, read_late=False):
    """Send the bytes of ``request`` to the listener at the port of ``url``, on ``localhost``.

    ``half_close`` ends the request there, ``read_answer=False`` resets the connection without waiting for the
    answer: the listener has written to a connection that is gone when it answers. ``read_late`` reads the answer
    a moment after it starts to come, as a busy browser can: the listener has closed the connection by then, and a
    reset on that close fails the read. Returns ``(status, text)`` of the answer, ``(None, "")`` for a client that
    did not wait for it.
    """
    port = urllib.parse.urlsplit(url).port
    # like a browser, this tries each address ``localhost`` has here in turn
    with socket.create_connection(("localhost", port), timeout=10) as conn:
        if request:
            conn.sendall(request)
        if not read_answer:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # the close is a reset
            return None, ""
        if half_close:
            conn.shutdown(socket.SHUT_WR)
        if read_late:
            select.select([conn], [], [], 30)
            time.sleep(0.2)
        answer = b""
        while chunk := conn.recv(65536):
            answer += chunk
    head, _, body = answer.decode().partition("\r\n\r\n")
    return int(head.split(" ", 2)[1]), body


def ctrl_login(token):
    """Log in to the controller's OIDC provider with an external jwt, the way ``library/oidc.c`` does.

    Returns ``(200, token response)`` or the status of the step that failed and its body.
    """
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    query = urllib.parse.urlencode({
        "client_id": "openziti", "scope": "openid offline_access", "response_type": "code",
        "redirect_uri": CALLBACK_URL, "code_challenge": challenge, "code_challenge_method": "S256",
        "state": "state", "audience": "openziti"})

    status, headers, text = _request("POST", f"{CTRL_URL}/oidc/authorize?{query}")
    assert status == 302, text
    auth_id = urllib.parse.parse_qs(urllib.parse.urlparse(headers["Location"]).query)["authRequestID"][0]

    status, headers, text = _request("POST", f"{CTRL_URL}/oidc/login/ext-jwt?id={auth_id}",
                                     headers={"Authorization": f"Bearer {token}"},
                                     body={"sdkInfo": {"type": "ziti-integ-test"}})
    if status != 302:
        return status, text

    status, headers, text = _request("GET", headers["Location"])
    assert status == 302 and headers["Location"].startswith(CALLBACK_URL), text
    code = urllib.parse.parse_qs(urllib.parse.urlparse(headers["Location"]).query)["code"][0]

    status, _, text = _request("POST", f"{CTRL_URL}/oidc/oauth/token", form={
        "grant_type": "authorization_code", "code": code, "code_verifier": verifier,
        "client_id": "openziti", "redirect_uri": CALLBACK_URL})
    return status, json.loads(text)


def enroll_with_token(token, csr=None):
    """``POST /enroll/token`` as ``ziti_ctrl_enroll_token`` does: returns ``(status, body)``."""
    status, _, text = _request("POST", f"{CTRL_URL}/edge/client/v1/enroll/token",
                               headers={"Authorization": f"Bearer {token}"},
                               body={"clientCsr": csr} if csr else {})
    return status, json.loads(text)


def create_csr(path):
    key, csr = path / "enroll.key", path / "enroll.csr"
    subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key), "-out", str(csr), "-subj", "/O=OpenZiti/CN=enrollToCert"],
                   capture_output=True, check=True)
    return csr.read_text()


def identity_exists(external_id):
    return external_id in ziti_edge("list", "identities", f'externalId = "{external_id}"').stdout


def network_jwt():
    """What an app that does not trust the controller yet verifies it with: ``zl-enroll-token-login`` needs it."""
    status, _, text = _request("GET", f"{CTRL_URL}/network-jwts")
    assert status == 200, text
    return json.loads(text)["data"][0]["token"]


def zitilib_env(token):
    """What the zitilib cases of an app that holds a token (``zl-enroll-*-login``) are given."""
    return {"NETWORK_JWT": network_jwt(), "IDP_TOKEN": token}


def start_browser(idp, user, url_file, before=None, answer=None, deliver=None):
    """Plays the user of an interactive login: takes the login url the SDK writes to ``url_file``, logs in at
    the idp and delivers the redirect to the SDK's local listener.

    ``before(redirect)`` runs once the idp has answered and before the redirect is delivered: what it returns
    is in ``delivered["before"]``. ``answer(redirect)`` gives the url to deliver instead of the redirect.
    ``deliver(redirect)`` delivers it instead, and gives ``(status, text)`` of the answer.

    Returns ``(thread, delivered)``: join the thread, then check ``delivered`` (``error``, or the ``status``
    the listener answered with).
    """
    delivered = {}

    def browser():
        try:
            deadline = time.monotonic() + 30
            while not url_file.exists():
                assert time.monotonic() < deadline, "the SDK gave out no login url"
                time.sleep(0.05)
            redirect = idp.login(url_file.read_text().strip(), user)
            if before:
                delivered["before"] = before(redirect)
            # the redirect names ``localhost``: like a browser, this tries each address it has here in turn, so the
            # SDK's listener has to be on one of them (on Ubuntu ``localhost`` is ``127.0.0.1`` only)
            if deliver:
                delivered["status"], delivered["text"] = deliver(redirect)
            else:
                delivered["status"], _, delivered["text"] = _request("GET", answer(redirect) if answer else redirect)
        except Exception as e:  # reported by the test, this is not its thread
            delivered["error"] = e

    thread = threading.Thread(target=browser, daemon=True)
    thread.start()
    return thread, delivered


def test_signer_is_listed(idp, idp_signer):
    """What the SDK reads in ``ziti_get_ext_jwt_signers`` to find the idp and how to talk to it."""
    status, _, text = _request("GET", f"{CTRL_URL}/edge/client/v1/external-jwt-signers")
    assert status == 200, text
    signer = next(s for s in json.loads(text)["data"] if s["name"] == idp_signer)

    assert signer["externalAuthUrl"] == idp.issuer
    assert signer["clientId"] == IDP_CLIENT_ID
    assert signer["audience"] == IDP_CLIENT_ID
    assert signer["targetToken"] == "ACCESS"


@pytest.mark.requires_oidc  # ctrl_login: the controller's /oidc api
@pytest.mark.parametrize("token_type", ["access_token", "id_token"])
def test_login_to_precreated_identity(idp, idp_signer, idp_user, token_type):
    """``enroll none``: the identity exists already, and its external id is the ``sub`` of the token."""
    ziti_edge("create", "identity", idp_user, "--external-id", idp_user, "-a", "client")

    status, resp = ctrl_login(idp.password_grant(idp_user)[token_type])
    assert status == 200, resp
    assert resp["access_token"]


@pytest.mark.requires_oidc
def test_login_of_unknown_identity_is_rejected(idp, idp_signer, idp_user):
    status, resp = ctrl_login(idp.password_grant(idp_user)["access_token"])
    assert status == 401, resp
    assert not identity_exists(idp_user)


@pytest.mark.requires_oidc
def test_enroll_to_token(idp, idp_signer, idp_user, enroll_mode):
    """``enroll token``: the identity is created on the first token and is then logged in as usual."""
    enroll_mode("token")
    token = idp.password_grant(idp_user)["access_token"]

    status, resp = enroll_with_token(token)
    assert status == 200, resp
    assert identity_exists(idp_user)

    status, resp = ctrl_login(token)
    assert status == 200, resp


def test_enroll_to_cert(idp, idp_signer, idp_user, enroll_mode, tmp_path):
    """``enroll cert``: the controller signs the CSR that comes with the first token."""
    enroll_mode("cert")

    status, resp = enroll_with_token(idp.password_grant(idp_user)["access_token"], create_csr(tmp_path))
    assert status == 200, resp
    assert "BEGIN CERTIFICATE" in resp["data"]["cert"]
    assert identity_exists(idp_user)


@pytest.mark.parametrize("mode", ["cert", "token", "none"])
def test_sdk_login_per_enroll_mode(idp, idp_signer, idp_user, enroll_mode, client_identity, tmp_path, mode):
    """The SDK logs in with a token from the idp: ``ztx-enroll-<mode>-lifecycle`` in enroll_mode_tests.cpp.

    ``client_identity`` only provides the controller's address and CA, the way a bootstrap config would.
    """
    enroll_mode(mode)
    if mode == "none":
        # nothing creates the identity for the SDK to log in to
        ziti_edge("create", "identity", idp_user, "--external-id", idp_user, "-a", "client")

    env = {
        "test_client": client_identity["path"],
        "IDP_SIGNER": idp_signer,
        "IDP_TOKEN": idp.password_grant(idp_user)["access_token"],
    }
    run_catch_test(env, tmp_path, test=f"ztx-enroll-{mode}-lifecycle")


def test_zitilib_enroll_to_token_and_login(idp, idp_signer, idp_user, enroll_mode, tmp_path):
    """An app that holds the token enrolls and logs in through zitilib: ``zl-enroll-token-login`` in zitilib_tests.cpp.

    No identity of the app is involved: the token is all it has, the controller's network JWT its trust anchor.
    """
    enroll_mode("token")
    env = zitilib_env(idp.password_grant(idp_user)["access_token"])
    run_catch_test(env, tmp_path, test="zl-enroll-token-login")
    assert identity_exists(idp_user)


def test_zitilib_enroll_to_cert_and_login(idp, idp_signer, idp_user, enroll_mode, tmp_path):
    """The same through a signer that enrolls to a cert: ``zl-enroll-cert-login`` in zitilib_tests.cpp."""
    enroll_mode("cert")
    env = zitilib_env(idp.password_grant(idp_user)["access_token"])
    run_catch_test(env, tmp_path, test="zl-enroll-cert-login")
    assert identity_exists(idp_user)


def test_zitilib_enroll_none_bootstraps_from_network_jwt(ziti_model, tmp_path):
    """No idp in mode none: ``zl-enroll-none-bootstrap`` in zitilib_tests.cpp."""
    run_catch_test({"NETWORK_JWT": network_jwt()}, tmp_path, test="zl-enroll-none-bootstrap")


def test_zitilib_enroll_with_unknown_signer_name(idp, idp_signer, enroll_mode, tmp_path):
    """A signer name the controller does not have: ``zl-enroll-unknown-signer`` in zitilib_tests.cpp."""
    enroll_mode("token")
    run_catch_test({"NETWORK_JWT": network_jwt()}, tmp_path, test="zl-enroll-unknown-signer")


def test_zitilib_enroll_interactive(idp, idp_signer, idp_user, enroll_mode, tmp_path):
    """A login with a signer is interactive: ``zl-enroll-interactive`` in zitilib_tests.cpp.

    This plays the browser: it takes the login url the SDK gives out, logs in at the idp, and delivers the
    redirect to the SDK's local listener.
    """
    enroll_mode("token")
    url_file = tmp_path / "login-url"
    env = {"NETWORK_JWT": network_jwt(), "IDP_SIGNER": idp_signer, "LOGIN_URL_FILE": str(url_file)}

    thread, delivered = start_browser(idp, idp_user, url_file)
    try:
        run_catch_test(env, tmp_path, test="zl-enroll-interactive")
    finally:
        thread.join(timeout=10)

    assert "error" not in delivered, delivered.get("error")
    assert delivered.get("status") == 200, delivered
    assert identity_exists(idp_user)


def test_zitilib_enroll_interactive_cancel(idp, idp_signer, enroll_mode, tmp_path):
    """A pending enrollment times out, is one at a time and can be abandoned: ``zl-enroll-interactive-cancel``."""
    enroll_mode("token")
    run_catch_test({"NETWORK_JWT": network_jwt(), "IDP_SIGNER": idp_signer}, tmp_path,
                   test="zl-enroll-interactive-cancel")


def test_zitilib_login_external(idp, idp_signer, idp_user, enroll_mode, tmp_path):
    """An identity of the idp's user is logged in through zitilib: ``zl-login-external`` in zitilib_tests.cpp.

    The identity exists already (``enroll none``), and the app has only the controller's address and CA:
    ``Ziti_login_external`` gives it the url, and this plays the browser at that url.
    """
    enroll_mode("none")
    ziti_edge("create", "identity", idp_user, "--external-id", idp_user, "-a", "client")
    url_file = tmp_path / "login-url"
    env = {"NETWORK_JWT": network_jwt(), "IDP_SIGNER": idp_signer, "LOGIN_URL_FILE": str(url_file)}

    thread, delivered = start_browser(idp, idp_user, url_file)
    try:
        run_catch_test(env, tmp_path, test="zl-login-external")
    finally:
        thread.join(timeout=10)

    assert "error" not in delivered, delivered.get("error")
    assert delivered.get("status") == 200, delivered


def _redirect_with(redirect, path=None, **params):
    """The target (path and query) of the idp's redirect, with ``path`` and some of its parameters replaced:
    a parameter given as ``None`` is dropped."""
    parts = urllib.parse.urlsplit(redirect)
    query = {**dict(urllib.parse.parse_qsl(parts.query)), **params}
    query = urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
    return f"{path or parts.path}?{query}"


def _get(target, headers=""):
    return f"GET {target} HTTP/1.1\r\nHost: localhost:20314\r\n{headers}Connection: close\r\n\r\n".encode()


# what can reach the listener before the idp's answer does: (the request, the status the listener refuses it with,
# how the client ends it: "" waits for the answer, "half-close" hangs up the sending side after the request,
# "hang-up" resets the connection without waiting for the answer. The listener answers it all the same, to a
# connection that is gone: that must not kill the process with SIGPIPE.)
STRAY_CALLBACKS = [
    pytest.param(lambda r: _get(_redirect_with(r, state="not-the-state")), 400, "", id="wrong-state"),
    pytest.param(lambda r: _get(_redirect_with(r, state=None)), 400, "", id="no-state"),
    pytest.param(lambda r: _get(_redirect_with(r, path="/other")), 404, "", id="other-path"),
    pytest.param(lambda r: _get("/<script>alert(1)</script>", "X-Probe: <script>alert(2)</script>\r\n"),
                 404, "", id="markup-in-request"),
    pytest.param(lambda r: b"GET /auth/callback?code=x", 400, "half-close", id="cut-short"),
    pytest.param(lambda r: b"", None, "hang-up", id="reset"),
]


@pytest.mark.parametrize("stray, status, ending", STRAY_CALLBACKS)
def test_zitilib_login_external_stray_callback(stray, status, ending, idp, idp_signer, idp_user, enroll_mode,
                                               tmp_path):
    """The login listener refuses what is not the idp's answer to this login, and the answer still gets through.

    A page in the user's browser, another process or the browser itself can reach the listener first. The refusal
    shows nothing of the request, and ``zl-login-external`` in zitilib_tests.cpp logs in with the redirect that
    follows.
    """
    enroll_mode("none")
    ziti_edge("create", "identity", idp_user, "--external-id", idp_user, "-a", "client")
    url_file = tmp_path / "login-url"
    env = {"NETWORK_JWT": network_jwt(), "IDP_SIGNER": idp_signer, "LOGIN_URL_FILE": str(url_file)}

    thread, delivered = start_browser(
        idp, idp_user, url_file,
        before=lambda redirect: _raw_to_loopback(redirect, stray(redirect), half_close=ending == "half-close",
                                                 read_answer=ending != "hang-up"))
    try:
        run_catch_test(env, tmp_path, test="zl-login-external")
    finally:
        thread.join(timeout=10)

    assert "error" not in delivered, delivered.get("error")
    refused, text = delivered["before"]
    assert refused == status, text
    assert "<script" not in text, text
    assert delivered.get("status") == 200, delivered


def test_zitilib_login_external_idle_connection(idp, idp_signer, idp_user, enroll_mode, tmp_path):
    """A browser can open a connection to the listener and send nothing on it (a preconnect) before the one that
    carries the redirect: the listener takes the redirect without waiting for the idle one, which it drops unanswered.
    """
    enroll_mode("none")
    ziti_edge("create", "identity", idp_user, "--external-id", idp_user, "-a", "client")
    url_file = tmp_path / "login-url"
    env = {"NETWORK_JWT": network_jwt(), "IDP_SIGNER": idp_signer, "LOGIN_URL_FILE": str(url_file)}

    def preconnect(redirect):
        return socket.create_connection(("localhost", urllib.parse.urlsplit(redirect).port), timeout=10)

    thread, delivered = start_browser(idp, idp_user, url_file, before=preconnect)
    try:
        run_catch_test(env, tmp_path, test="zl-login-external")
    finally:
        thread.join(timeout=10)

    assert "error" not in delivered, delivered.get("error")
    assert delivered.get("status") == 200, delivered
    with delivered["before"] as idle:
        assert idle.recv(65536) == b"", "the idle connection was answered before the redirect was taken"


def test_zitilib_login_external_large_request(idp, idp_signer, idp_user, enroll_mode, tmp_path):
    """The redirect can come with big headers (the cookies a browser keeps for ``localhost``): the listener reads
    all of the request before it answers. A close with some of it unread resets the connection, which can lose the
    page (Windows drops what the browser has not read yet): here the answer is read late, up to the end of the
    connection, and a reset fails it."""
    enroll_mode("none")
    ziti_edge("create", "identity", idp_user, "--external-id", idp_user, "-a", "client")
    url_file = tmp_path / "login-url"
    env = {"NETWORK_JWT": network_jwt(), "IDP_SIGNER": idp_signer, "LOGIN_URL_FILE": str(url_file)}

    cookie = "Cookie: big=" + "x" * 32768 + "\r\n"
    thread, delivered = start_browser(
        idp, idp_user, url_file,
        deliver=lambda redirect: _raw_to_loopback(redirect, _get(_redirect_with(redirect), cookie), read_late=True))
    try:
        run_catch_test(env, tmp_path, test="zl-login-external")
    finally:
        thread.join(timeout=10)

    assert "error" not in delivered, delivered.get("error")
    assert delivered.get("status") == 200, delivered


def test_zitilib_login_external_refused(idp, idp_signer, idp_user, enroll_mode, tmp_path):
    """The idp turns the login down, the user said no there: ``zl-login-external-refused`` in zitilib_tests.cpp.

    The call fails at once, and the browser is told what the idp said, as text.
    """
    enroll_mode("none")
    url_file = tmp_path / "login-url"
    env = {"NETWORK_JWT": network_jwt(), "IDP_SIGNER": idp_signer, "LOGIN_URL_FILE": str(url_file)}

    refusal = lambda redirect: urllib.parse.urljoin(redirect, _redirect_with(
        redirect, code=None, error="access_denied", error_description="<b>no</b> thanks"))
    thread, delivered = start_browser(idp, idp_user, url_file, answer=refusal)
    try:
        run_catch_test(env, tmp_path, test="zl-login-external-refused")
    finally:
        thread.join(timeout=10)

    assert "error" not in delivered, delivered.get("error")
    assert delivered.get("status") == 401, delivered
    assert "access_denied" in delivered["text"]
    assert "&lt;b&gt;no&lt;/b&gt; thanks" in delivered["text"]
    assert "<b>no</b>" not in delivered["text"]


@pytest.fixture
def silent_idp():
    """Url of an idp that takes every connection and never answers it."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    server.settimeout(0.2)
    held, stop = [], threading.Event()

    def accept():
        while not stop.is_set():
            try:
                held.append(server.accept()[0])
            except OSError:  # nobody came
                pass

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.getsockname()[1]}"
    stop.set()
    thread.join(timeout=5)
    for conn in held:
        conn.close()
    server.close()


def _create_down_signer(url):
    name = "integration-test-idp-down"
    ziti_edge("create", "ext-jwt-signer", name, url,
              "--jwks-endpoint", f"{url}/keys",
              "--external-auth-url", url,
              "--client-id", IDP_CLIENT_ID,
              "--audience", IDP_CLIENT_ID)
    return name


@pytest.fixture
def refusing_idp_signer(ziti_model):
    """Name of an ext-jwt-signer whose idp refuses the connection: nothing listens at its address (the port is
    reserved)."""
    name = _create_down_signer("http://127.0.0.1:1")
    yield name
    ziti_edge("delete", "ext-jwt-signer", name, check=False)


@pytest.fixture
def silent_idp_signer(ziti_model, silent_idp):
    """Name of an ext-jwt-signer whose idp takes the connection and says nothing."""
    name = _create_down_signer(silent_idp)
    yield name
    ziti_edge("delete", "ext-jwt-signer", name, check=False)


@pytest.fixture(params=["refused", "silent"])
def idp_down_signer(request):
    """Name of an ext-jwt-signer whose idp does not answer, in each of the two ways."""
    return request.getfixturevalue(f"{'refusing' if request.param == 'refused' else 'silent'}_idp_signer")


def test_zitilib_login_external_idp_down(idp_down_signer, tmp_path):
    """The idp of the signer does not answer: ``zl-login-external-idp-down`` in zitilib_tests.cpp."""
    run_catch_test({"NETWORK_JWT": network_jwt(), "IDP_SIGNER": idp_down_signer}, tmp_path,
                   test="zl-login-external-idp-down")


def test_zitilib_login_external_concurrent(silent_idp_signer, tmp_path):
    """A second login is turned down while the first waits for the idp: ``zl-login-external-concurrent``."""
    run_catch_test({"NETWORK_JWT": network_jwt(), "IDP_SIGNER": silent_idp_signer}, tmp_path,
                   test="zl-login-external-concurrent")


def test_zitilib_login_external_while_waiting(idp, idp_signer, tmp_path):
    """A login is turned down while another call waits for the authentication: ``zl-login-external-while-waiting``."""
    run_catch_test({"NETWORK_JWT": network_jwt(), "IDP_SIGNER": idp_signer}, tmp_path,
                   test="zl-login-external-while-waiting")


def test_zitilib_wait_for_auth_timeout(idp, idp_signer, tmp_path):
    """A wait that timed out leaves nothing behind: ``zl-wait-for-auth-timeout`` in zitilib_tests.cpp."""
    run_catch_test({"NETWORK_JWT": network_jwt(), "IDP_SIGNER": idp_signer}, tmp_path,
                   test="zl-wait-for-auth-timeout")


def test_zitilib_login_external_authenticated_idp_down(refusing_idp_signer, client_identity, tmp_path):
    """The context is logged in already and the idp is down: ``zl-login-external-authenticated-idp-down``."""
    run_catch_test({"test_client": client_identity["path"], "IDP_SIGNER": refusing_idp_signer}, tmp_path,
                   test="zl-login-external-authenticated-idp-down")


def test_sdk_enroll_cert_with_key_from_callback(idp, idp_signer, idp_user, enroll_mode, client_identity, tmp_path):
    """``ztx-enroll-cert-key-cb-lifecycle``: ``enroll_key_cb`` returns a ``keychain:`` key reference, not PEM."""
    enroll_mode("cert")

    env = {
        "test_client": client_identity["path"],
        "IDP_SIGNER": idp_signer,
        "IDP_TOKEN": idp.password_grant(idp_user)["access_token"],
    }
    run_catch_test(env, tmp_path, test="ztx-enroll-cert-key-cb-lifecycle")
