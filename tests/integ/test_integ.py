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
#

import json
import logging
import os
import subprocess
import sys
import threading
import time
import pytest

from conftest import ziti_cli, ziti_edge

logger = logging.getLogger(__name__)
test_exe = os.environ.get("TEST_EXE")

def run_catch_test(env, tmp_path, tag="", test="", ):
    """Run the C++ Catch2 integration test binary."""
    if not test_exe:
        pytest.fail("TEST_EXE environment variable is not set")

    if test:
        spec = test
    elif tag:
        spec = f"[{tag}]"
    else:
        pytest.skip("test spec is missing")

    filename = spec.strip("[]").replace(" ", "_")

    log = open(tmp_path / f"{filename}.log", "w")

    environment = os.environ.copy()
    environment.update(env)
    environment["ZITI_LOG"] = "5"
    with open(tmp_path / f"{filename}.env", "w") as env_file:
        for k,v in env.items():
            env_file.write(f"{k}={v}\n")

    proc = subprocess.Popen(
        [test_exe, "-s",
         # a case that SKIP()s itself (a feature the platform lacks) is not a failure: Catch exits with 4 otherwise
         "--allow-running-no-tests",
         "--reporter", f"JUnit::out={tmp_path}/TEST-{filename}.xml",
         "--reporter", "console::out=-",
         spec],
        stdout=subprocess.PIPE,
        stderr=log,
        text=True,
        env=environment,
    )

    def _reader():
        for line in proc.stdout:
            logger.info("[test](%s) %s", spec, line.rstrip())

    t = threading.Thread(target=_reader, daemon=True)
    t.start()

    try:
        rc = proc.wait(timeout=300)
    except subprocess.TimeoutExpired:
        proc.kill()
        pytest.fail(f"({spec}) timed out after 5 minutes")

    t.join(timeout=5)
    assert rc == 0, f"({spec}) exited with code {rc}"

def test_basic(tmp_path):
    run_catch_test({}, tmp_path, "basic")

@pytest.mark.parametrize("tag", [pytest.param("auth", marks=pytest.mark.requires_oidc), "controller"])
def test_identity(enrolled_identities, tmp_path, tag):
    run_catch_test(enrolled_identities, tmp_path, tag)


@pytest.mark.require_ziti('>=2.0.0')
@pytest.mark.requires_oidc
def test_oidc_session_cert(enrolled_identities, tmp_path):
    # the controller issues a session cert for the CSR of an OIDC login from 2.0.0 on. by name: the tag
    # [session-cert] also holds session_cert_tests.cpp's case, which needs a service (test_session_cert.py)
    run_catch_test(enrolled_identities, tmp_path, test="oidc-session-cert")


def test_connect(client_identity, echo_server, test_service, tmp_path):
    env = dict()
    env['test_client']=client_identity['path']
    env['test_service']=test_service['name']
    run_catch_test(env, tmp_path, "connection")


def test_zitilib(client_identity, tmp_path):
    env = dict()
    env['test_client']=client_identity['path']
    run_catch_test(env, tmp_path, "zitilib")


def test_zitilib_connect(client_identity, test_service, echo_server, tmp_path):
    env = dict()
    env['test_client']=client_identity['path']
    env['test_service']=test_service['name']
    env['test_intercept']=test_service['intercept']
    run_catch_test(env, tmp_path, "zl-connect")


def test_zitilib_bind(client_identity, test_service, tmp_path):
    env = dict()
    # an identity that can dial the service but not bind it
    env['test_client']=client_identity['path']
    env['test_service']=test_service['name']
    run_catch_test(env, tmp_path, "zl-bind")


def test_zitilib_listen(client_identity, server_identity, test_service, tmp_path):
    env = dict()
    env['test_server']=server_identity['path']
    env['test_client']=client_identity['path']
    env['test_client_name']=client_identity['name']
    env['test_service']=test_service['name']
    run_catch_test(env, tmp_path, "zl-listen")


def test_zitilib_accept(client_identity, server_identity, test_service, tmp_path):
    env = dict()
    env['test_server']=server_identity['path']
    env['test_client']=client_identity['path']
    env['test_client_name']=client_identity['name']
    env['test_service']=test_service['name']
    run_catch_test(env, tmp_path, "zl-accept")


def test_zitilib_accept_ipv6(client_identity, server_identity, test_service, tmp_path):
    env = dict()
    env['test_server']=server_identity['path']
    env['test_client']=client_identity['path']
    env['test_client_name']=client_identity['name']
    env['test_service']=test_service['name']
    run_catch_test(env, tmp_path, "zl-accept-ipv6")


def test_zitilib_accept_backlog(client_identity, server_identity, test_service, tmp_path):
    env = dict()
    env['test_server']=server_identity['path']
    env['test_client']=client_identity['path']
    env['test_service']=test_service['name']
    run_catch_test(env, tmp_path, "zl-backlog")


@pytest.mark.skipif(sys.platform == 'win32', reason='no fork() on Windows')
def test_zitilib_fork(client_identity, server_identity, test_service, tmp_path):
    env = dict()
    env['test_server']=server_identity['path']
    env['test_client']=client_identity['path']
    env['test_client_name']=client_identity['name']
    env['test_service']=test_service['name']
    run_catch_test(env, tmp_path, "zl-fork")


def test_controller(client_identity, test_service, service_terminators, tmp_path):
    env = dict()
    env['test_client']=client_identity['path']
    env['test_service']=test_service['name']
    env['test_terminators']=str(service_terminators)
    run_catch_test(env, tmp_path, "controller")


def test_e2ee(client_identity, server_identity, test_service, tmp_path):
    env = dict()
    env['test_server']=server_identity['path']
    env['test_client']=client_identity['path']
    env['test_service']=test_service['name']
    run_catch_test(env, tmp_path, tag="e2ee")


def test_bind(server_identity, test_service, tmp_path):
    env = dict()
    # the identity the Catch test runs as: the one that can bind the service
    env['test_client']=server_identity['path']
    env['test_service']=test_service['name']
    run_catch_test(env, tmp_path, tag="bind")


def cert_authenticator(identity_name):
    """The cert authenticator of the identity, as the controller has it now."""
    identities = json.loads(ziti_edge("list", "identities", f'name = "{identity_name}"', "-j").stdout)["data"]
    assert len(identities) == 1, f"identities named {identity_name}: {identities}"
    query = f'identity = "{identities[0]["id"]}" and method = "cert"'
    authenticators = json.loads(ziti_edge("list", "authenticators", query, "-j").stdout)["data"]
    assert len(authenticators) == 1, f"cert authenticators of {identity_name}: {authenticators}"
    return authenticators[0]


@pytest.fixture
def cert_extension_requested(client_identity):
    """The controller asks the client identity to extend its cert: its cert authenticator is flagged for extension."""
    authenticator = cert_authenticator(client_identity['name'])
    # the id can start with a dash: after `--` it is not read as a flag
    ziti_edge("update", "authenticator", "cert", "--request-extend", "--", authenticator['id'])
    assert cert_authenticator(client_identity['name'])['isExtendRequested']
    return authenticator['id']


def test_cert_extension(client_identity, test_service, cert_extension_requested, tmp_path):
    env = dict()
    env['test_client']=client_identity['path']
    env['test_service']=test_service['name']
    run_catch_test(env, tmp_path, tag="cert-extension")

    # the controller took the new cert: it is not asking for the extension any more (the flag is gone from its answer)
    assert not cert_authenticator(client_identity['name']).get('isExtendRequested')


# The first ziti release whose router passes the SDK's underlay addresses into circuit events (openziti/ziti#4969),
# None until there is one. Only a final release works here: the ziti_version fixture turns "2.1.0-pre5" into
# "2.1.0+build.pre5", and semver ignores build metadata, so every 2.1.0 prerelease would count as 2.1.0.
UNDERLAY_ADDRS_SINCE = None

# what the [underlay-addrs] case sends: the initiator pair on its dial, the terminator pair on its accept
UNDERLAY_ADDRS = {
    "initiator_local_addr": "10.20.30.40:8080",
    "initiator_remote_addr": "[fd00::5]:51234",
    "terminator_local_addr": "127.0.0.1:40001",
    "terminator_remote_addr": "[::1]:8000",
}


def router_reports_underlay_addrs(ziti_version):
    """INTEG_UNDERLAY_ADDRS=1 forces the check, for a ziti that is not released yet (ZITI_CLI pointing at a build)."""
    if os.environ.get("INTEG_UNDERLAY_ADDRS") == "1":
        return True
    return UNDERLAY_ADDRS_SINCE is not None and ziti_version.match(f">={UNDERLAY_ADDRS_SINCE}")


@pytest.fixture
def circuit_events(tmp_path):
    """Streams the controller's circuit events into a file; returns a function that reads the events so far."""
    out_path = tmp_path / "circuit-events.jsonl"
    err_path = tmp_path / "circuit-events.err"
    with open(out_path, "w") as out, open(err_path, "w") as err:
        # --verbose: it prints "event streaming started" once the controller took the subscription (ziti 1.x too)
        proc = subprocess.Popen([ziti_cli(), "fabric", "stream", "events", "--circuits", "--verbose"],
                                stdout=out, stderr=err)

    deadline = time.time() + 30
    while "event streaming started" not in out_path.read_text():
        if proc.poll() is not None or time.time() > deadline:
            proc.kill()
            pytest.fail(f"circuit event stream did not start: {out_path.read_text()} {err_path.read_text()}")
        time.sleep(0.2)

    def events():
        # the events are JSON lines, --verbose adds its own lines in between
        return [json.loads(line) for line in out_path.read_text().splitlines() if line.startswith("{")]

    yield events

    proc.terminate()
    proc.wait(timeout=10)


def test_underlay_addrs(client_identity, server_identity, test_service, circuit_events, ziti_version, tmp_path):
    env = dict()
    env['test_server']=server_identity['path']
    env['test_client']=client_identity['path']
    env['test_service']=test_service['name']
    run_catch_test(env, tmp_path, tag="underlay-addrs")

    services = json.loads(ziti_edge("list", "services", f'name = "{test_service["name"]}"', "-j").stdout)["data"]
    service_id = services[0]["id"]

    created = []
    deadline = time.time() + 10
    while not created and time.time() < deadline:
        created = [e for e in circuit_events() if e.get("event_type") == "created" and e.get("service_id") == service_id]
        time.sleep(0.2)
    assert len(created) == 1, f"created circuit events of {service_id}: {created}"

    path = created[0]["path"]
    reported = {k: path.get(k) for k in UNDERLAY_ADDRS}
    if router_reports_underlay_addrs(ziti_version):
        assert reported == UNDERLAY_ADDRS
    else:
        # an older router leaves out the headers it does not know, and the circuit works as before
        assert reported == {k: None for k in UNDERLAY_ADDRS}
