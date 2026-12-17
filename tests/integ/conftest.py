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

import glob
import hashlib
import json
import logging
import os
import re
import secrets
import ssl
import subprocess
import threading
import time
import urllib.request
import warnings
from semver import Version

import pytest

logger = logging.getLogger(__name__)


def ziti_edge(*args, check=True):
    """Run a ``ziti edge`` subcommand."""
    result = subprocess.run(
        [ziti_executable, "edge"] + list(args),
        capture_output=True, text=True,
    )
    logger.info("ziti edge %s -> rc=%d", " ".join(args), result.returncode)
    if result.stdout:
        logger.info(result.stdout.rstrip())
    if result.stderr:
        logger.info(result.stderr.rstrip())
    if check and result.returncode != 0:
        pytest.fail(f"ziti edge {' '.join(args)} failed: {result.stderr}")
    return result


def compute_kid(cert_path):
    """Compute SHA-1 fingerprint of a DER-encoded certificate."""
    result = subprocess.run(
        ["openssl", "x509", "-in", cert_path, "-outform", "DER"],
        capture_output=True, check=True,
    )
    return hashlib.sha1(result.stdout).hexdigest()


def legacy_auth() -> bool:
    """True when the quickstart is to run without the controller's OIDC api (INTEG_LEGACY_AUTH), so the SDK logs in the legacy way."""
    return os.environ.get("INTEG_LEGACY_AUTH", "0") not in ("", "0")


_OIDC_BINDING = re.compile(r"^([ \t]*)-[ \t]+binding:[ \t]*edge-oidc[ \t]*$")


def strip_oidc_binding(yaml_text: str) -> str:
    """Remove the ``edge-oidc`` item from the ``apis`` of a controller config (``ctrl.yaml``).

    Line based, so comments and line endings stay as they are: an item is the ``- binding: edge-oidc`` line and the
    non-blank lines indented deeper than its dash (its ``options``). Raises ValueError when there is none: a controller
    that still has the binding would make a legacy run test OIDC.
    """
    kept = []
    item_indent = None  # indent of the dash of the item being dropped
    removed = 0
    for line in yaml_text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        if item_indent is not None:
            if body.strip() and len(body) - len(body.lstrip(" \t")) > item_indent:
                continue
            item_indent = None
        match = _OIDC_BINDING.match(body)
        if match:
            item_indent = len(match.group(1))
            removed += 1
            continue
        kept.append(line)
    if not removed:
        raise ValueError("no 'edge-oidc' binding found in ctrl.yaml")
    return "".join(kept)


def _indent(body: str) -> int:
    return len(body) - len(body.lstrip(" \t"))


def _is_content(body: str) -> bool:
    return bool(body.strip()) and not body.lstrip().startswith("#")


def disable_oidc_auto_binding(yaml_text: str) -> str:
    """Put ``disableOidcAutoBinding: true`` under ``edge.api`` of a controller config (``ctrl.yaml``).

    ziti 2.x binds the OIDC api next to the client api by itself when no ``edge-oidc`` binding is configured (1.x has
    no such setting and ignores it). Line based, like ``strip_oidc_binding``: the setting goes first under ``api:``,
    indented as the line after it. Raises ValueError when the config has no ``edge.api``.
    """
    lines = yaml_text.splitlines(keepends=True)
    in_edge = False
    child_indent = None  # indent of the keys directly under edge:
    for i, line in enumerate(lines):
        body = line.rstrip("\r\n")
        if not _is_content(body):
            continue
        if _indent(body) == 0:
            in_edge = body.split("#")[0].strip() == "edge:"
            child_indent = None
            continue
        if not in_edge:
            continue
        if child_indent is None:
            child_indent = _indent(body)
        if _indent(body) != child_indent or body.split("#")[0].strip() != "api:":
            continue
        following = next((b for b in (l.rstrip("\r\n") for l in lines[i + 1:]) if _is_content(b)), "")
        indent = _indent(following) if _indent(following) > child_indent else child_indent + 2
        ending = line[len(body):] or "\n"
        lines.insert(i + 1, " " * indent + "disableOidcAutoBinding: true" + ending)
        return "".join(lines)
    raise ValueError("no 'api' section under 'edge' in ctrl.yaml")


def remove_oidc_binding_from_file(path: str) -> None:
    """Take OIDC out of the controller config at ``path``: the ``edge-oidc`` binding, and the one ziti 2.x adds by
    itself.

    The file is written only once the new text is known: when there is no binding to remove (ValueError), it stays as
    it was, which is what tells why the config does not look as expected.
    """
    with open(path, newline="") as f:  # newline="": leave the line endings alone
        text = f.read()
    stripped = disable_oidc_auto_binding(strip_oidc_binding(text))
    with open(path, "w", newline="") as f:
        f.write(stripped)


def quickstart_ctrl_config(home: str) -> str:
    """The controller config of the quickstart on ``home``: ziti 1.x writes ``ctrl.yaml`` there, 2.x in the directory
    of its instance (``instance-1``)."""
    found = glob.glob(os.path.join(home, "ctrl.yaml")) or glob.glob(os.path.join(home, "*", "ctrl.yaml"))
    if len(found) != 1:
        raise FileNotFoundError(f"no single ctrl.yaml in {home} or a directory of it: {found}")
    return found[0]


# ---------------------------------------------------------------------------
# Session-scoped fixtures
# ---------------------------------------------------------------------------

ziti_executable = os.environ.get("ZITI_CLI", "ziti")
def ziti_cli():
    return ziti_executable

@pytest.fixture(scope="session")
def ziti_version():
    result = subprocess.run([ziti_executable, "version"], capture_output=True, text=True, check=True)
    ver_str = result.stdout.strip().lstrip("v")
    ver_str = "+build.".join(ver_str.split("-")[:2])
    logger.info("Ziti CLI version string: '%s'", ver_str)
    return Version.parse(ver_str)


@pytest.fixture(autouse=True)
def require_ziti(ziti_version, request):
    marker = request.node.get_closest_marker("require_ziti")
    logger.warning("require_ziti marker: %s", marker)
    if marker:
        req_ver = marker.args[0]
        logger.warning("require_ziti: required=%s, actual=%s", req_ver, ziti_version)
        if not ziti_version.match(req_ver):
            pytest.skip(f"Skipped because ziti version is {ziti_version} does not match {req_ver}")


@pytest.fixture(autouse=True)
def require_oidc(request):
    """Skip a test marked ``requires_oidc`` when the quickstart runs without the controller's OIDC api."""
    if request.node.get_closest_marker("requires_oidc") and legacy_auth():
        pytest.skip("the controller has no OIDC api (INTEG_LEGACY_AUTH)")

@pytest.fixture(scope="session")
def quickstart_home(tmp_path_factory):
    path = tmp_path_factory.mktemp("qs_root")
    os.makedirs(path, exist_ok=True)
    return path.__fspath__()


QS_CTRL_URL = "https://127.0.0.1:1280"  # the controller of the quickstart below
LEGACY_ROUTER_NAME = "quickstart-router"


class QuickstartNotReady(Exception):
    """``ziti edge quickstart`` did not become ready in time; it has been stopped."""


def agent_sockets():
    """The gops sockets of the ziti processes on this host, in the directory Go's ``os.TempDir()`` names."""
    if os.name == "nt":
        tmp = os.environ.get("TMP") or os.environ.get("TEMP") or os.environ.get("USERPROFILE", "")
    else:
        tmp = os.environ.get("TMPDIR") or "/tmp"
    return glob.glob(os.path.join(tmp, "gops-agent.*.sock"))


def save_agent_stacks(pid, path):
    """Write the goroutine stacks of the ziti processes that have a gops socket to ``path``, those of ``pid`` first.

    A process that does not answer is named as such.
    """
    own = f"gops-agent.{pid}.sock"
    sockets = sorted(agent_sockets(), key=lambda s: (os.path.basename(s) != own, s))
    with open(path, "w") as out:
        print(f"quickstart pid {pid}, {len(sockets)} gops socket(s)", file=out)
        for sock in sockets:
            print(f"\n=== {sock}", file=out, flush=True)
            try:
                result = subprocess.run([ziti_executable, "agent", "stack", f"--app-addr=unix:{sock}"],
                                        capture_output=True, text=True, timeout=15)
                print(f"exit code {result.returncode}\n{result.stdout}{result.stderr}", file=out)
            except subprocess.TimeoutExpired:
                print("no answer in 15s", file=out)


def start_quickstart(home, log_mode, router_name=None, timeout=300):
    """Start ``ziti edge quickstart`` on ``home`` and wait for it to become ready.

    Its output goes to ``<home>/qs.log``, opened with ``log_mode``. ``router_name`` pins the name of the router
    (ZITI_ROUTER_NAME): quickstart makes one up from a random id, and a restart on the same home would then look for
    the config of a router that does not exist.

    If it is not ready in ``timeout`` seconds, the goroutine stacks of the ziti processes go to
    ``<home>/agent-stacks.txt``, it is stopped and QuickstartNotReady is raised.
    """
    env = os.environ.copy()
    if router_name:
        env["ZITI_ROUTER_NAME"] = router_name

    proc = subprocess.Popen(
        [ziti_executable, "edge", "quickstart",
         "--home", home,
         "--ctrl-address=127.0.0.1",
         "--router-address=127.0.0.1"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
    )

    ready = threading.Event()

    proc.qs_log = f"{home}/qs.log"
    def _reader():
        with open(proc.qs_log, log_mode) as log:
            for line in proc.stdout:
                log.write(line)
                if "controller and router started" in line:
                    ready.set()

    proc.log_reader = threading.Thread(target=_reader, daemon=True)
    proc.log_reader.start()

    if not ready.wait(timeout=timeout):
        stacks = os.path.join(home, "agent-stacks.txt")
        try:
            save_agent_stacks(proc.pid, stacks)
        finally:
            proc.kill()
            proc.wait()
            proc.log_reader.join(timeout=5)
        raise QuickstartNotReady(f"quickstart did not become ready within {timeout}s, see {stacks}")
    return proc


# a quickstart is ready in about 15 s on the CI runners
QS_FIRST_WAIT = 60


def start_new_quickstart(home, router_name=None):
    """Start quickstart on the new ``home``. If it is not ready in QS_FIRST_WAIT seconds, start it once more on an
    empty home, with the full wait.

    ziti v2.0.x quickstart hangs now and then on Windows in its cluster init step (``agent cluster init --pid``,
    replaced in ziti 2.1). The home of the attempt that hung stays next to ``home``, with ``-not-ready`` added.
    """
    try:
        return start_quickstart(home, "wt", router_name, timeout=QS_FIRST_WAIT)
    except QuickstartNotReady as e:
        warnings.warn(f"{e}; starting it again on a new home")
    os.rename(home, f"{home}-not-ready")
    os.makedirs(home)
    return start_quickstart(home, "wt", router_name)


def stop_quickstart(proc):
    """Stop the quickstart and wait until it is gone, so that its ports are free again."""
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    # the reader must be done before anything else writes to the log
    proc.log_reader.join(timeout=5)
    with open(proc.qs_log, "at") as log:
        print(f"quickstart process exited with code {proc.returncode}", file=log)


def controller_capabilities():
    """The capabilities the quickstart controller reports on its version endpoint (its certificate is self signed)."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(f"{QS_CTRL_URL}/edge/client/v1/version", context=context, timeout=30) as response:
        return json.load(response)["data"].get("capabilities") or []


@pytest.fixture(scope="session")
def quickstart(tmp_path_factory, quickstart_home):
    """Start ``ziti edge quickstart`` and wait for it to become ready.

    With INTEG_LEGACY_AUTH the controller must come up without its OIDC api, so that the SDK picks the legacy login
    (it does so only for a controller that does not report OIDC_AUTH). quickstart cannot be told to leave OIDC out,
    but it only writes ``ctrl.yaml`` on the first start of a home and reuses it afterwards: start, stop, take the
    ``edge-oidc`` binding out of ``ctrl.yaml`` (and the one 2.x would add by itself), start again.
    """
    if not legacy_auth():
        proc = start_new_quickstart(quickstart_home)
    else:
        proc = start_new_quickstart(quickstart_home, LEGACY_ROUTER_NAME)
        stop_quickstart(proc)

        remove_oidc_binding_from_file(quickstart_ctrl_config(quickstart_home))

        proc = start_quickstart(quickstart_home, "at", LEGACY_ROUTER_NAME)
        try:
            capabilities = controller_capabilities()
        except BaseException:
            stop_quickstart(proc)
            raise
        if "OIDC_AUTH" in capabilities:
            stop_quickstart(proc)
            pytest.fail(f"INTEG_LEGACY_AUTH is set but the controller still reports OIDC_AUTH: {capabilities}")

    yield proc

    stop_quickstart(proc)


@pytest.fixture(scope="session")
def base_model(quickstart):
    ziti_edge("create", "service-policy", "servers-bind", "Bind",
              "--identity-roles", "#server",
              "--service-roles", "#all")

    ziti_edge("create", "service-policy", "clients-dial", "Dial",
              "--identity-roles", "#client",
              "--service-roles", "#all")

    ziti_edge("create", "service", "test-service")


@pytest.fixture(scope="session")
def ziti_model(base_model, quickstart_home):
    """Create identities, service, and service policies."""
    ziti_edge("create", "identity", "test-client",
              "-a", "client",
              "-o", os.path.join(quickstart_home, "test_client.jwt"))

    ziti_edge("create", "identity", "test-server",
              "-a", "server",
              "-o", os.path.join(quickstart_home, "test_server.jwt"))


# the SDK's external auth (library/ext_oidc.c) always uses this redirect uri
IDP_CLIENT_ID = "ziti-test-client"
IDP_REDIRECT_URI = "http://localhost:20314/auth/callback"


@pytest.fixture(scope="session")
def idp():
    """OIDC provider for the external JWT tests: ``idp.issuer``, ``idp.add_user(email, password)``."""
    # imported here so that a venv without authlib only breaks the tests that need the idp
    from oidc_idp import OidcIdp

    with OidcIdp(IDP_CLIENT_ID, [IDP_REDIRECT_URI]) as provider:
        logger.info("oidc idp: %s", provider.issuer)
        yield provider


IDP_SIGNER = "integration-test-signer"


@pytest.fixture(scope="session")
def idp_signer(idp, ziti_model):
    """Name of the ext-jwt-signer that trusts ``idp``.

    The controller allows one signer per issuer, so every test shares this one: use ``enroll_mode``
    to change what it does for a user that has no identity yet.
    """
    # 1.6 takes every flag below, only the enroll modes (``enroll_mode``) need 2.0.
    # sub == email and both tokens are JWTs, so the default claims-property and target-token apply
    ziti_edge("create", "ext-jwt-signer", IDP_SIGNER, idp.issuer,
              "--jwks-endpoint", f"{idp.issuer}/keys",
              "--external-auth-url", idp.issuer,
              "--client-id", IDP_CLIENT_ID,
              "--audience", IDP_CLIENT_ID)
    return IDP_SIGNER


@pytest.fixture
def enroll_mode(idp_signer, ziti_version):
    """``enroll_mode("cert" | "token" | "none")`` sets what ``idp_signer`` does for a user without an identity.

    The signer goes back to ``"none"`` (identities must be pre-created) when the test is done.
    """
    if ziti_version.major < 2:
        pytest.skip("the enroll modes of JWT signers require Ziti 2.0 or later")
    changed = False

    def set_mode(mode):
        nonlocal changed
        assert mode in ("cert", "token", "none")
        ziti_edge("update", "ext-jwt-signer", idp_signer,
                  f"--enroll-to-cert={str(mode == 'cert').lower()}",
                  f"--enroll-to-token={str(mode == 'token').lower()}")
        changed = True

    yield set_mode
    if changed:
        set_mode("none")


@pytest.fixture
def idp_user(idp, request):
    """Email of a new ``idp`` user named after the test, so identities of different tests never clash."""
    email = re.sub(r"\W+", "-", request.node.name).strip("-").lower() + "@example.com"
    idp.add_user(email, secrets.token_urlsafe(9))
    return email


@pytest.fixture(scope="session")
def jwt_signers(ziti_model, quickstart_home, ziti_version):
    """Generate JWT signing key/cert and create ext-jwt-signers."""

    if ziti_version < '2':
        pytest.skip("JWT signers require Ziti 2.0 or later")

    key_path = os.path.join(quickstart_home, "test-jwt-signer.key")
    cert_path = os.path.join(quickstart_home, "test-jwt-signer.crt")
    kid_path = os.path.join(quickstart_home, "test-jwt-signer.kid")

    subprocess.run(
        ["openssl", "genrsa", "-out", key_path, "2048"],
        capture_output=True, check=True,
    )
    subprocess.run(
        ["openssl", "req", "-new", "-x509",
         "-key", key_path,
         "-out", cert_path,
         "-days", "365",
         "-subj", "/CN=test-jwt-signer/O=OpenZiti Test"],
        capture_output=True, check=True,
    )
    kid = compute_kid(cert_path)
    with open(kid_path, "w") as f:
        f.write(kid + "\n")
    logger.info("JWT signer kid: %s", kid)

    # enroll-to-cert signer
    ziti_edge("create", "ext-jwt-signer", "test-ext-jwt-signer",
              "https://test-jwt-issuer.example.com",
              "--cert-file", cert_path,
              "--audience", "openziti",
              "--enroll-to-cert",
              "--kid", kid)

    # enroll-to-token signer (same cert/kid — may fail if controller enforces
    # unique fingerprints; the original expect scripts silently ignored this)
    ziti_edge("create", "ext-jwt-signer", "test-ext-jwt-signer-token",
              "https://test-jwt-issuer-token.example.com",
              "--cert-file", cert_path,
              "--audience", "openziti",
              "--enroll-to-token",
              "--kid", kid,
              check=False)

    # pre-created identity for enroll-none tests
    ziti_edge("create", "identity", "test-precreated", "-a", "client")


@pytest.fixture(scope="session")
def enrolled_identities(ziti_model, quickstart_home) -> dict[str, str]:
    """Enroll test-client and test-server identities."""
    enroller = os.environ.get("ENROLLER")
    if not enroller:
        pytest.skip("ENROLLER not set")

    ids = dict()
    for name in ("test_server", "test_client"):
        jwt_file = os.path.join(quickstart_home, f"{name}.jwt")
        json_file = os.path.join(quickstart_home, f"{name}.json")
        result = subprocess.run(
            [enroller, jwt_file, json_file],
            capture_output=True, text=True,
        )
        logger.info("[enroll %s] %s", name, result.stdout.rstrip())
        if "ziti identity is saved" not in result.stdout:
            pytest.fail(f"enrollment of {name} failed: {result.stderr}")
        ids[name] = json_file
    return ids


def enrollment(path, name, attr) -> str:
    """Create test client identity."""
    jwt_path = path / f"{name}.jwt"
    ziti_edge("create", "identity",
              name, "-a", attr,
              "-o", str(jwt_path))
    logger.info("[client enrollment] %s", jwt_path)
    return str(jwt_path)


@pytest.fixture
def client_identity(ziti_model, tmp_path, request) -> dict[str, str]:
    """return new ziti identity config"""
    enroller = os.environ.get("ENROLLER")
    if not enroller:
        pytest.skip("ENROLLER not set")

    name = f"client-{request.node.name}"
    jwt = enrollment(tmp_path, name, "client")
    json_path = tmp_path / "client.json"
    result = subprocess.run(
        [enroller, jwt, str(json_path)],
        capture_output=True, text=True,
    )
    logger.info("[enroll %s] %s", name, result.stdout.rstrip())
    if "ziti identity is saved" not in result.stdout:
        pytest.fail(f"enrollment of {name} failed: {result.stderr}")

    return { 'name': name,  'path': str(json_path) }


@pytest.fixture
def server_identity(ziti_model, tmp_path, request) -> dict[str,str]:
    """return new ziti identity config"""
    enroller = os.environ.get("ENROLLER")
    if not enroller:
        pytest.skip("ENROLLER not set")

    name = f"server-{request.node.name}"
    jwt = enrollment(tmp_path, name, "server")
    json_path = tmp_path / f"{name}.json"
    result = subprocess.run(
        [enroller, jwt, str(json_path)],
        capture_output=True, text=True,
    )
    logger.info("[enroll %s] %s", name, result.stdout.rstrip())
    if "ziti identity is saved" not in result.stdout:
        pytest.fail(f"enrollment of {name} failed: {result.stderr}")

    return {'name': name,  'path': str(json_path) }

@pytest.fixture
def test_service(quickstart, request):
    name = f"service-{request.node.name}"
    intercept_cfg = f"{name}-intercept"
    intercept = {
        "protocols": ["tcp", "udp"],
        "portRanges": [ {"low": 80, "high": 80} ],
        "addresses": [ f"{name}.test.ziti" ],
    }
    ziti_edge("create", "config", intercept_cfg, "intercept.v1", json.dumps(intercept))
    ziti_edge("create", "service", name, "-c", intercept_cfg)
    return dict(name=name, intercept=json.dumps(intercept))

@pytest.fixture
def service_terminators(test_service):
    """Router terminators on the test service, enough for more than one page. Returns their count."""
    routers = json.loads(ziti_edge("list", "edge-routers", "-j").stdout)["data"]
    count = 2
    for port in range(1, count + 1):
        # "--": a random router id can start with "-" and would be read as a flag
        ziti_edge("create", "terminator", "--", test_service['name'], routers[0]["id"], f"tcp:127.0.0.1:{port}")
    return count

def wait_for_terminator(service_name, timeout=90) -> bool:
    """Wait until the service has a terminator, i.e. the router accepted a bind.

    The SDK reports a listener as bound once its BIND request is on the way. A router that has not received the new
    identity from the controller yet refuses the BIND ("identity not found by id"). A ziti 2.0.x router subscribes to
    the controller's data model changes for 5 minutes and renews on a 30 s ticker that misses the expiry by a few ms,
    so it hears nothing for 30 s every ~5.5 minutes (openziti/ziti#4795). The SDK then retries the BIND with a backoff
    of up to ~32 s.
    """
    deadline = time.monotonic() + timeout
    while True:
        result = ziti_edge("list", "terminators", f'service.name = "{service_name}"', "-j", check=False)
        if result.returncode == 0:
            try:
                if json.loads(result.stdout)["data"]:
                    return True
            except (ValueError, KeyError):
                pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(1)


@pytest.fixture
def echo_server(server_identity, test_service, tmp_path):
    """Start the echo server and wait for it to be ready."""
    echo_exe = os.environ.get("ECHO_SERVER")
    if not echo_exe:
        pytest.fail("ECHO_SERVER not set")

    cfg = server_identity['path']
    env = os.environ.copy()
    env["ZITI_LOG"] = "5"
    with open(tmp_path / "echo-server.log", "w") as echo_server_log:
        proc = subprocess.Popen(
            [echo_exe, cfg, test_service['name']],
            stdout=subprocess.PIPE,
            stderr=echo_server_log,
            stdin=subprocess.PIPE,
            text=True,
            env=env
        )

        ready = threading.Event()
        def _reader():
            for line in proc.stdout:
                if "ECHO_SERVER_READY" in line:
                    ready.set()

        t = threading.Thread(target=_reader, daemon=True)
        t.start()

        if not ready.wait(timeout=60):
            proc.kill()
            pytest.fail("echo-server did not become ready within 60s")

        # "ready" only means the bind was started, the router may still refuse it
        if not wait_for_terminator(test_service['name']):
            proc.kill()
            pytest.fail(f"no terminator for {test_service['name']}, the router did not accept the echo-server bind")

        yield proc

        proc.communicate(input="stop", timeout=10)
        try:
            proc.wait(timeout=10)
            logger.info("echo-server stopped")
        except subprocess.TimeoutExpired:
            logger.error("echo-server did not stop within 10s, killing")
            proc.kill()
            proc.wait()
