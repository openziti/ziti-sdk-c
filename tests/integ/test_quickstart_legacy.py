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

from conftest import legacy_auth, remove_oidc_binding_from_file, strip_oidc_binding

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


@pytest.mark.parametrize("value, expected", [("1", True), ("0", False), ("", False), (None, False)])
def test_legacy_auth_values(monkeypatch, value, expected):
    if value is None:
        monkeypatch.delenv("INTEG_LEGACY_AUTH", raising=False)
    else:
        monkeypatch.setenv("INTEG_LEGACY_AUTH", value)
    assert legacy_auth() is expected


def test_oidc_binding_is_removed_from_the_file_and_crlf_stays(tmp_path):
    ctrl_yaml = tmp_path / "ctrl.yaml"
    ctrl_yaml.write_bytes(APIS.replace("\n", "\r\n").encode())

    remove_oidc_binding_from_file(str(ctrl_yaml))

    assert ctrl_yaml.read_bytes() == APIS.replace(OIDC_ITEM, "").replace("\n", "\r\n").encode()


def test_the_file_is_left_as_it_was_when_it_has_no_binding(tmp_path):
    # what is left of a ctrl.yaml that no longer looks as expected is what tells why
    ctrl_yaml = tmp_path / "ctrl.yaml"
    ctrl_yaml.write_bytes(APIS.replace(OIDC_ITEM, "").encode())

    with pytest.raises(ValueError, match="edge-oidc"):
        remove_oidc_binding_from_file(str(ctrl_yaml))

    assert ctrl_yaml.read_bytes() == APIS.replace(OIDC_ITEM, "").encode()
