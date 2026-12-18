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

"""Unit tests of the helpers behind the quickstart fixture's legacy mode (INTEG_LEGACY_AUTH): no controller needed."""

import pytest

from conftest import (disable_oidc_auto_binding, legacy_auth, quickstart_ctrl_config, remove_oidc_binding_from_file,
                      strip_oidc_binding)

# the web block that `ziti create config controller` writes in v1.6.23
APIS = """\
    apis:
      - binding: edge-management
        options: { }
      - binding: edge-client
        options: { }
      - binding: fabric
        options: { }
      - binding: edge-oidc
        options: { }
      #- binding: zac
      #  options:
      #    location: ./zac
"""
OIDC_ITEM = "      - binding: edge-oidc\n        options: { }\n"

# the edge api block of the same config
EDGE = """\
edge:
  # This section represents the configuration of the Edge API that is served over HTTPS
  api:
    #(optional, default 90s) Alters how frequently heartbeat and last activity values are persisted
    # activityUpdateInterval: 90s
    sessionTimeout: 30m
    address: 127.0.0.1:1280
  enrollment:
    signingCert:
      cert: x
"""
OPT_OUT = "    disableOidcAutoBinding: true\n"
EDGE_OPTED_OUT = EDGE.replace("  api:\n", "  api:\n" + OPT_OUT)


def test_strip_removes_exactly_the_two_line_item():
    assert strip_oidc_binding(APIS) == APIS.replace(OIDC_ITEM, "")


def test_strip_removes_an_item_with_nested_options():
    text = "      - binding: edge-oidc\n        options:\n          issuer: x\n      - binding: zac\n        options: { }\n"
    assert strip_oidc_binding(text) == "      - binding: zac\n        options: { }\n"


def test_strip_keeps_crlf():
    result = strip_oidc_binding(APIS.replace("\n", "\r\n"))
    assert result == APIS.replace(OIDC_ITEM, "").replace("\n", "\r\n")


def test_strip_removes_every_binding():
    assert strip_oidc_binding(APIS + APIS) == APIS.replace(OIDC_ITEM, "") * 2


def test_strip_raises_without_a_binding():
    with pytest.raises(ValueError, match="edge-oidc"):
        strip_oidc_binding(APIS.replace(OIDC_ITEM, ""))


def test_strip_ignores_a_commented_binding():
    with pytest.raises(ValueError, match="edge-oidc"):
        strip_oidc_binding("      #- binding: edge-oidc\n      #  options: { }\n")


# ziti 2.x binds OIDC by itself next to the client api unless the config opts out
def test_the_auto_binding_opt_out_goes_first_under_edge_api():
    assert disable_oidc_auto_binding(EDGE) == EDGE_OPTED_OUT


def test_the_opt_out_keeps_crlf():
    assert disable_oidc_auto_binding(EDGE.replace("\n", "\r\n")) == EDGE_OPTED_OUT.replace("\n", "\r\n")


def test_the_opt_out_is_not_put_under_an_api_of_another_section():
    text = "web:\n  - name: x\n    api:\n      a: 1\n" + EDGE
    assert disable_oidc_auto_binding(text) == "web:\n  - name: x\n    api:\n      a: 1\n" + EDGE_OPTED_OUT


def test_the_opt_out_raises_without_an_edge_api():
    with pytest.raises(ValueError, match="edge"):
        disable_oidc_auto_binding("edge:\n  enrollment:\n    x: 1\nweb:\n  api:\n    a: 1\n")


@pytest.mark.parametrize("value, expected", [("1", True), ("0", False), ("", False), (None, False)])
def test_legacy_auth_values(monkeypatch, value, expected):
    if value is None:
        monkeypatch.delenv("INTEG_LEGACY_AUTH", raising=False)
    else:
        monkeypatch.setenv("INTEG_LEGACY_AUTH", value)
    assert legacy_auth() is expected


def test_oidc_is_taken_out_of_the_file_and_crlf_stays(tmp_path):
    ctrl_yaml = tmp_path / "ctrl.yaml"
    ctrl_yaml.write_bytes((EDGE + APIS).replace("\n", "\r\n").encode())

    remove_oidc_binding_from_file(str(ctrl_yaml))

    assert ctrl_yaml.read_bytes() == (EDGE_OPTED_OUT + APIS.replace(OIDC_ITEM, "")).replace("\n", "\r\n").encode()


def test_the_file_is_left_as_it_was_when_it_has_no_binding(tmp_path):
    # what is left of a ctrl.yaml that no longer looks as expected is what tells why
    ctrl_yaml = tmp_path / "ctrl.yaml"
    ctrl_yaml.write_bytes((EDGE + APIS.replace(OIDC_ITEM, "")).encode())

    with pytest.raises(ValueError, match="edge-oidc"):
        remove_oidc_binding_from_file(str(ctrl_yaml))

    assert ctrl_yaml.read_bytes() == (EDGE + APIS.replace(OIDC_ITEM, "")).encode()


def test_the_controller_config_of_a_1x_quickstart_is_in_its_home(tmp_path):
    (tmp_path / "ctrl.yaml").write_text("v: 3\n")
    assert quickstart_ctrl_config(str(tmp_path)) == str(tmp_path / "ctrl.yaml")


def test_the_controller_config_of_a_2x_quickstart_is_in_its_instance(tmp_path):
    (tmp_path / "instance-1").mkdir()
    (tmp_path / "instance-1" / "ctrl.yaml").write_text("v: 3\n")
    (tmp_path / "pki").mkdir()
    assert quickstart_ctrl_config(str(tmp_path)) == str(tmp_path / "instance-1" / "ctrl.yaml")


def test_a_home_without_a_controller_config_is_an_error(tmp_path):
    (tmp_path / "pki").mkdir()
    with pytest.raises(FileNotFoundError):
        quickstart_ctrl_config(str(tmp_path))
