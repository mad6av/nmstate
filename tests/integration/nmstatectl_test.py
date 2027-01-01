# SPDX-License-Identifier: Apache-2.0

import json
import os
import pytest
import re
import socket
import time
import yaml
from tempfile import NamedTemporaryFile

import libnmstate
from libnmstate import __version__
from libnmstate.error import NmstateConflictError
from libnmstate.schema import Constants
from libnmstate.schema import DNS
from libnmstate.schema import Interface
from libnmstate.schema import InterfaceIPv4
from libnmstate.schema import InterfaceIPv6
from libnmstate.schema import Route
from libnmstate.schema import RouteRule

from .testlib import assertlib
from .testlib import cmdlib
from .testlib.env import nm_minor_version
from .testlib.examplelib import example_state
from .testlib.examplelib import find_examples_dir
from .testlib.examplelib import load_example
from .testlib.statelib import state_match
from .testlib.statelib import show_only

APPLY_CMD = ["nmstatectl", "apply"]
COMBINED_CMD = APPLY_CMD + ["--resolve-dependencies"]
SET_CMD = ["nmstatectl", "set"]
SHOW_CMD = ["nmstatectl", "show"]
CONFIRM_CMD = ["nmstatectl", "commit"]
ROLLBACK_CMD = ["nmstatectl", "rollback"]
VALIDATE_CMD = ["nmstatectl", "validate"]

LOOPBACK_CONFIG = {
    "name": "lo",
    "type": "unknown",
    "state": "up",
    "accept-all-mac-addresses": False,
    "ipv4": {
        "enabled": True,
        "address": [{"ip": "127.0.0.1", "prefix-length": 8}],
    },
    "ipv6": {
        "enabled": True,
        "address": [{"ip": "::1", "prefix-length": 128}],
    },
    "mac-address": "00:00:00:00:00:00",
    "mtu": 65536,
}

ETH1_YAML_CONFIG = b"""interfaces:
- name: eth1
  state: up
  type: ethernet
  accept-all-mac-addresses: false
  ipv4:
    address:
    - ip: 192.0.2.250
      prefix-length: 24
    enabled: true
  ipv6:
    enabled: false
  mtu: 1500
"""

BAD_YAML_STATE_CONFIG = b"""interfaces:
- name: eth1
  state: up
  type: ethernet
  accept-all-mac-addresses: false
  ipv4:
    adress:
    - ip: 192.0.2.250
      prefix-length: 24
    enabled: true
  ipv6:
    enabled: false
  mtu: 1500
"""

BAD_YAML_POLICY_CONFIG = b"""capture:
  default-gw: routes.running.destination="0.0.0.0/0"
  base-iface: >-
    interfaces.name==capture.default-gw.routes.running.0.next-hop-interface
desiredState:
  interfaces:
    - name: br1
      description: >-
        DHCP aware Linux bridge to connect a nic that is referenced by a
        default gateway
      type: linux-bridge
      state: up
      mac-address: "{{ capture.base-iface.interfaces.0.mac-address }}"
      ipv4:
        dhcp: true
        enabled: true
      bridge:
        options:
          stp:
            enabled: false
        port:
          - name: "{{ capture.base-iface.interfaces.0.name }}"
"""

SET_WARNING = "Using 'set' is deprecated, use 'apply' instead."

EXAMPLES = find_examples_dir()
CONFIRMATION_INTERFACE = "eth1.101"
CONFIRMATION_CLEAN = "vlan101_eth1_absent.yml"
CONFIRMATION_TEST = "vlan101_eth1_up.yml"
CONFIRMATION_TEST_STATE = load_example(CONFIRMATION_TEST)
CONFIRMATION_APPLY = APPLY_CMD + [
    "--no-commit",
    os.path.join(EXAMPLES, CONFIRMATION_TEST),
]
CONFIRMATION_TIMEOUT = 5
CONFIRMATION_TIMOUT_COMMAND = APPLY_CMD + [
    "--no-commit",
    "--timeout",
    str(CONFIRMATION_TIMEOUT),
    os.path.join(EXAMPLES, CONFIRMATION_TEST),
]


def test_missing_operation():
    cmds = ["nmstatectl", "no-such-oper"]
    ret = cmdlib.exec_cmd(cmds)
    rc, out, err = ret

    assert rc != cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)


def test_show_command_with_json():
    ret = cmdlib.exec_cmd(SHOW_CMD + ["--json"])
    rc, out, err = ret

    assert rc == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)
    current_state = json.loads(out)
    state_match(LOOPBACK_CONFIG, current_state)
    assert len(current_state[Constants.INTERFACES]) > 1


def test_show_command_with_yaml_format():
    ret = cmdlib.exec_cmd(SHOW_CMD)
    rc, out, err = ret

    assert rc == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)
    current_state = yaml.load(out, Loader=yaml.SafeLoader)
    state_match(LOOPBACK_CONFIG, current_state)


def test_show_command_json_only(eth1_up):
    ret = cmdlib.exec_cmd(SHOW_CMD + ["--json", "eth1"])
    rc, out, err = ret

    assert rc == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)

    state = json.loads(out)
    assert len(state[Constants.INTERFACES]) == 1
    assert state[Constants.INTERFACES][0]["name"] == "eth1"


def test_show_command_only_non_existing():
    ret = cmdlib.exec_cmd(SHOW_CMD + ["--json", "non_existing_interface"])
    rc, out, err = ret

    assert rc == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)

    state = json.loads(out)
    assert len(state[Constants.INTERFACES]) == 0


def test_show_command_with_long_running_config():
    ret = cmdlib.exec_cmd(SHOW_CMD + ["--running-config"])
    rc, out, err = ret

    assert rc == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)
    current_state = yaml.load(out, Loader=yaml.SafeLoader)
    state_match(LOOPBACK_CONFIG, current_state)


def test_show_command_with_long_show_secrets():
    ret = cmdlib.exec_cmd(SHOW_CMD + ["--show-secrets"])
    rc, out, err = ret

    assert rc == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)
    current_state = yaml.load(out, Loader=yaml.SafeLoader)
    state_match(LOOPBACK_CONFIG, current_state)


def test_show_command_with_short_running_config():
    ret = cmdlib.exec_cmd(SHOW_CMD + ["-r"])
    rc, out, err = ret

    assert rc == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)
    current_state = yaml.load(out, Loader=yaml.SafeLoader)
    state_match(LOOPBACK_CONFIG, current_state)


def test_show_command_with_short_show_secrets():
    ret = cmdlib.exec_cmd(SHOW_CMD + ["-s"])
    rc, out, err = ret

    assert rc == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)
    current_state = yaml.load(out, Loader=yaml.SafeLoader)
    state_match(LOOPBACK_CONFIG, current_state)


def test_apply_command_with_yaml_format():
    ret = cmdlib.exec_cmd(APPLY_CMD, stdin=ETH1_YAML_CONFIG)
    rc, out, err = ret

    assert rc == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)


def test_set_command_with_yaml_deprecated():
    ret = cmdlib.exec_cmd(SET_CMD, stdin=ETH1_YAML_CONFIG)
    rc, out, err = ret

    assert rc == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)
    assert SET_WARNING in err.rstrip()


def test_apply_command_with_two_states():
    examples = find_examples_dir()
    cmd = APPLY_CMD + [
        os.path.join(examples, "linuxbrige_eth1_up.yml"),
        os.path.join(examples, "linuxbrige_eth1_absent.yml"),
    ]
    ret = cmdlib.exec_cmd(cmd)
    rc = ret[0]

    assert rc == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)
    assertlib.assert_absent("linux-br0")


def _bond(name="bond0", ports=("eth1", "eth2")):
    return {
        "name": name,
        "type": "bond",
        "state": "up",
        "link-aggregation": {"mode": "active-backup", "port": list(ports)},
    }


def _vlan(name="vlan100", base="bond0", vlan_id=100):
    return {
        "name": name,
        "type": "vlan",
        "state": "up",
        "vlan": {"base-iface": base, "id": vlan_id},
    }


@pytest.fixture
def apply_interfaces(eth1_up, eth2_up):
    interfaces = []
    yield interfaces
    libnmstate.apply(
        {
            "interfaces": [
                {"name": i["name"], "type": i["type"], "state": "absent"}
                for i in interfaces
            ]
        }
    )


def _assert_activation_order(log, expected):
    assert "Will retry activation" not in log
    activated = re.findall(r"Activating connection [^:]+: ([^/\n]+)/", log)
    assert [name for name in activated if name in expected] == expected


@pytest.mark.parametrize(
    "child",
    [
        _vlan("cust10", "vlan100", 10),
        pytest.param(
            {
                "name": "app0",
                "type": "ipvlan",
                "state": "up",
                "ipvlan": {"base-iface": "vlan100", "mode": "l2"},
            },
            marks=pytest.mark.skipif(
                nm_minor_version() < 51, reason="IPVLAN requires NM 1.51+"
            ),
        ),
    ],
)
def test_apply_nested_parents_children_first(apply_interfaces, child):
    apply_interfaces.extend([child, _vlan(), _bond()])
    state = {"interfaces": apply_interfaces}
    result = cmdlib.exec_cmd(APPLY_CMD, stdin=yaml.safe_dump(state).encode())
    assert result[0] == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(
        result
    )
    _assert_activation_order(result[2], ["bond0", "vlan100", child["name"]])
    assertlib.assert_state_match(state)


def _write_doc(tmp_path, filename, state):
    path = tmp_path / filename
    path.write_text(yaml.safe_dump(state))
    return str(path)


def _write_state(tmp_path, filename, *interfaces):
    return _write_doc(tmp_path, filename, {"interfaces": list(interfaces)})


@pytest.mark.parametrize("reverse", [False, True])
def test_combined_apply_bond_vlan(tmp_path, apply_interfaces, reverse):
    bond = _bond()
    vlan = _vlan()
    apply_interfaces.extend([vlan, bond])
    files = [
        _write_state(tmp_path, "a-vlan.yml", vlan),
        _write_state(tmp_path, "z-bond.yml", bond),
    ]
    if reverse:
        files.reverse()
    cmd = COMBINED_CMD + files
    _, _, log = cmdlib.exec_cmd(cmd, check=True)
    _assert_activation_order(log, ["bond0", "vlan100"])
    assert log.count("Created checkpoint ") == 1
    assertlib.assert_state_match({"interfaces": apply_interfaces})

    indexes = [socket.if_nametoindex(i["name"]) for i in apply_interfaces]
    cmdlib.exec_cmd(cmd, check=True)
    assert indexes == [
        socket.if_nametoindex(i["name"]) for i in apply_interfaces
    ]
    assertlib.assert_state_match({"interfaces": apply_interfaces})


def test_combined_apply_existing_parent(tmp_path, apply_interfaces):
    bond = _bond()
    vlan = _vlan()
    apply_interfaces.extend([vlan, bond])
    libnmstate.apply({"interfaces": [bond]})
    index = socket.if_nametoindex("bond0")
    path = _write_state(tmp_path, "vlan.yml", vlan)
    cmdlib.exec_cmd(COMBINED_CMD + [path], check=True)
    assert socket.if_nametoindex("bond0") == index
    assertlib.assert_state_match({"interfaces": apply_interfaces})


def test_combined_apply_interdependent_files(tmp_path, apply_interfaces):
    bond0 = _bond(ports=["eth1"])
    bond1 = _bond("bond1", ["eth2"])
    vlan100 = _vlan()
    vlan200 = _vlan("vlan200", "bond1", 200)
    apply_interfaces.extend([vlan100, vlan200, bond0, bond1])
    files = [
        _write_state(tmp_path, "first.yml", vlan200, bond0),
        _write_state(tmp_path, "second.yml", vlan100, bond1),
    ]
    _, _, log = cmdlib.exec_cmd(COMBINED_CMD + files, check=True)
    assert log.count("Created checkpoint ") == 1
    assert "Will retry activation" not in log
    assertlib.assert_state_match({"interfaces": apply_interfaces})


def test_combined_apply_veth_peer_parent(tmp_path, apply_interfaces):
    veth = {
        "name": "zveth",
        "type": "veth",
        "state": "up",
        "veth": {"peer": "mvrvetb"},
    }
    vlan = _vlan("avlan", "mvrvetb", 77)
    apply_interfaces.extend([vlan, veth])
    files = [
        _write_state(tmp_path, "a.yml", veth),
        _write_state(tmp_path, "b.yml", vlan),
    ]
    _, _, log = cmdlib.exec_cmd(COMBINED_CMD + files, check=True)
    activated = re.findall(r"Activating connection [^:]+: ([^/\n]+)/", log)
    assert [n for n in activated if n in ("zveth", "avlan")] == [
        "zveth",
        "avlan",
    ]
    assert log.count("Created checkpoint ") == 1
    assertlib.assert_state_match({"interfaces": [vlan]})


@pytest.mark.parametrize("second_key", ["bond", "link-aggregation"])
def test_combined_apply_bond_alias(tmp_path, apply_interfaces, second_key):
    apply_interfaces.append(_bond())
    first = {
        "name": "bond0",
        "type": "bond",
        "state": "up",
        "bond": {"mode": "active-backup", "port": ["eth1", "eth2"]},
    }
    second = {
        "name": "bond0",
        "type": "bond",
        "state": "up",
        second_key: {"mode": "active-backup", "port": ["eth2", "eth1"]},
    }
    files = [
        _write_state(tmp_path, "a.yml", first),
        _write_state(tmp_path, "b.yml", second),
    ]
    cmdlib.exec_cmd(COMBINED_CMD + files, check=True)
    assertlib.assert_state_match({"interfaces": [_bond()]})


def test_combined_apply_dns_clear(tmp_path, eth1_up):
    try:
        libnmstate.apply(
            {
                DNS.KEY: {
                    DNS.CONFIG: {
                        DNS.SEARCH: ["old.example"],
                        DNS.OPTIONS: ["rotate"],
                    }
                },
                "interfaces": [
                    {
                        "name": "eth1",
                        "type": "ethernet",
                        "state": "up",
                        "ipv4": {
                            "enabled": True,
                            "dhcp": False,
                            "address": [
                                {"ip": "192.0.2.251", "prefix-length": 24}
                            ],
                        },
                    }
                ],
            }
        )
        clear_all = _write_doc(tmp_path, "a.yml", {DNS.KEY: {DNS.CONFIG: {}}})
        conflict_srv = _write_doc(
            tmp_path,
            "b-conflict.yml",
            {DNS.KEY: {DNS.CONFIG: {DNS.SERVER: ["192.0.2.53"]}}},
        )
        rc, _, log = cmdlib.exec_cmd(COMBINED_CMD + [clear_all, conflict_srv])
        assert rc != cmdlib.RC_SUCCESS
        assert "Created checkpoint " not in log
        assert "a.yml" in log and "b-conflict.yml" in log

        clear_srv = _write_doc(
            tmp_path, "b.yml", {DNS.KEY: {DNS.CONFIG: {DNS.SERVER: []}}}
        )
        cmdlib.exec_cmd(COMBINED_CMD + [clear_all, clear_srv], check=True)
        dns_cfg = libnmstate.show()[DNS.KEY][DNS.CONFIG]
        assert not dns_cfg.get(DNS.SERVER)
        assert not dns_cfg.get(DNS.SEARCH)
        assert not dns_cfg.get(DNS.OPTIONS)
    finally:
        libnmstate.apply({DNS.KEY: {DNS.CONFIG: {}}})


@pytest.mark.parametrize(
    "first_name,first,second_name,second,present,absent",
    [
        (
            "first.yml",
            _bond(),
            "second.yml",
            _vlan(base="missing0"),
            ["vlan100", "missing0", "second.yml"],
            ["first.yml"],
        ),
        (
            "first.yml",
            _bond(ports=["vlan100"]),
            "second.yml",
            _vlan(),
            ["bond0 -> vlan100 -> bond0"],
            [],
        ),
        (
            "first.yml",
            dict(_bond(), mtu=1500),
            "second.yml",
            {"name": "bond0", "mtu": 9000},
            ["bond0", "mtu", "1500", "9000", "first.yml", "second.yml"],
            [],
        ),
        (
            "a.yml",
            {
                "name": "br0",
                "type": "ovs-bridge",
                "ovs-db": {"external_ids": {}},
            },
            "b.yml",
            {
                "name": "br0",
                "type": "ovs-bridge",
                "ovs-db": {"external_ids": {"owner": "team"}},
            },
            ["br0", "external_ids", "owner", "a.yml", "b.yml"],
            [],
        ),
        (
            "a.yml",
            {"name": "mvrmissing", "type": "dummy", "state": "ignore"},
            "b.yml",
            _vlan("mvrvlan", "mvrmissing", 77),
            ["mvrvlan", "mvrmissing", "b.yml"],
            ["a.yml"],
        ),
        (
            "a-mtu.yml",
            {"name": "mvrbond", "type": "bond", "mtu": 1500},
            "z-ports.yml",
            {
                "name": "mvrbond",
                "type": "bond",
                "link-aggregation": {
                    "mode": "active-backup",
                    "ports-config": [{"name": "mvrmissing"}],
                },
            },
            ["mvrbond", "mvrmissing", "z-ports.yml"],
            ["a-mtu.yml"],
        ),
    ],
)
def test_combined_apply_validation(
    tmp_path,
    apply_interfaces,
    first_name,
    first,
    second_name,
    second,
    present,
    absent,
):
    apply_interfaces.extend([_vlan(), _bond()])
    files = [
        _write_state(tmp_path, first_name, first),
        _write_state(tmp_path, second_name, second),
    ]
    ports = show_only(("eth1", "eth2"))["interfaces"]
    rc, _, log = cmdlib.exec_cmd(COMBINED_CMD + files)
    assert rc != cmdlib.RC_SUCCESS
    assert "Created checkpoint " not in log
    for text in present:
        assert text in log
    for text in absent:
        assert text not in log
    assertlib.assert_absent("bond0", "vlan100", "br0", "mvrvlan", "mvrbond")
    assertlib.assert_state_match({"interfaces": ports})


def test_ordinary_apply_separate_checkpoints(tmp_path, apply_interfaces):
    bond = _bond()
    vlan = _vlan()
    apply_interfaces.extend([vlan, bond])
    files = [
        _write_state(tmp_path, "z-bond.yml", bond),
        _write_state(tmp_path, "a-vlan.yml", vlan),
    ]
    _, _, log = cmdlib.exec_cmd(APPLY_CMD + files, check=True)
    assert log.count("Created checkpoint ") == 2
    assertlib.assert_state_match({"interfaces": apply_interfaces})


def test_ordinary_apply_stops_at_first_error(tmp_path, apply_interfaces):
    bond = _bond()
    vlan = _vlan()
    apply_interfaces.extend([vlan, bond])
    invalid = tmp_path / "invalid.yml"
    invalid.write_text("interfaces: [")
    files = [
        _write_state(tmp_path, "bond.yml", bond),
        str(invalid),
        _write_state(tmp_path, "vlan.yml", vlan),
    ]
    rc, _, log = cmdlib.exec_cmd(APPLY_CMD + files)
    assert rc != cmdlib.RC_SUCCESS
    assert log.count("Created checkpoint ") == 1
    assertlib.assert_state_match({"interfaces": [bond]})
    assertlib.assert_absent("vlan100")


def test_validate_with_file_state():
    examples = find_examples_dir()
    cmd = VALIDATE_CMD + [
        os.path.join(examples, "linuxbrige_eth1_up.yml"),
    ]
    ret = cmdlib.exec_cmd(cmd)
    rc, out, err = ret

    assert rc == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)


def test_validate_with_file_policy():
    examples = find_examples_dir()
    cmd = VALIDATE_CMD + [
        os.path.join(examples, "policy/bridge-on-default-gw-dhcp/policy.yml"),
    ]
    ret = cmdlib.exec_cmd(cmd)
    rc, out, err = ret

    assert rc == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)


def test_validate_command_with_stdin_state():
    ret = cmdlib.exec_cmd(VALIDATE_CMD, stdin=ETH1_YAML_CONFIG)
    rc, out, err = ret

    assert rc == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)


def test_validate_command_with_stdin_bad_state():
    ret = cmdlib.exec_cmd(VALIDATE_CMD, stdin=BAD_YAML_STATE_CONFIG)
    rc, out, err = ret

    assert rc != cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)


def test_validate_command_with_stdin_bad_policy():
    ret = cmdlib.exec_cmd(VALIDATE_CMD, stdin=BAD_YAML_POLICY_CONFIG)
    rc, out, err = ret

    assert rc != cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)


@pytest.mark.tier1
def test_manual_confirmation(eth1_up):
    """I can manually confirm a state."""

    with example_state(CONFIRMATION_CLEAN, CONFIRMATION_CLEAN):
        assert_command(CONFIRMATION_APPLY)
        assertlib.assert_state(CONFIRMATION_TEST_STATE)
        assert_command(CONFIRM_CMD)
        assertlib.assert_state(CONFIRMATION_TEST_STATE)


@pytest.mark.tier1
def test_manual_rollback(eth1_up):
    """I can manually roll back a state."""

    with example_state(CONFIRMATION_CLEAN, CONFIRMATION_CLEAN) as clean_state:
        assert_command(CONFIRMATION_APPLY)
        assertlib.assert_state(CONFIRMATION_TEST_STATE)
        assert_command(ROLLBACK_CMD)
        assertlib.assert_state(clean_state)


def test_dual_change(eth1_up):
    """
    I cannot apply a state without confirming/rolling back the state change.
    """

    with example_state(CONFIRMATION_CLEAN, CONFIRMATION_CLEAN) as clean_state:
        assert_command(CONFIRMATION_APPLY)
        assertlib.assert_state(CONFIRMATION_TEST_STATE)

        try:
            cmdlib.exec_cmd(CONFIRMATION_APPLY)
        except Exception as e:
            assert isinstance(e, NmstateConflictError)
        finally:
            assert_command(ROLLBACK_CMD)
            assertlib.assert_state(clean_state)


def test_automatic_rollback(eth1_up):
    """If I do not confirm the state, it is automatically rolled back."""

    with example_state(CONFIRMATION_CLEAN, CONFIRMATION_CLEAN) as clean_state:
        assert_command(CONFIRMATION_TIMOUT_COMMAND)
        assertlib.assert_state(CONFIRMATION_TEST_STATE)

        time.sleep(CONFIRMATION_TIMEOUT)
        assertlib.assert_absent(CONFIRMATION_INTERFACE)
        assertlib.assert_state(clean_state)


def test_version_argument():
    ret = cmdlib.exec_cmd(("nmstatectl", "--version"))
    rc, out, _ = ret
    assert rc == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)
    assert __version__ in out


def test_version_command():
    ret = cmdlib.exec_cmd(("nmstatectl", "version"))
    rc, out, _ = ret
    assert rc == cmdlib.RC_SUCCESS, cmdlib.format_exec_cmd_result(ret)
    assert __version__ in out


def assert_command(cmd, expected_rc=cmdlib.RC_SUCCESS):
    ret = cmdlib.exec_cmd(cmd)
    returncode = ret[0]

    assert returncode == expected_rc, cmdlib.format_exec_cmd_result(ret)
    return ret


@pytest.fixture
def eth1_with_static_route_and_rule(eth1_up):
    desired_state = yaml.load(
        """---
        routes:
          config:
          - destination: 2001:db8:a::/64
            metric: 108
            next-hop-address: 2001:db8:1::2
            next-hop-interface: eth1
            table-id: 200
          - destination: 192.168.2.0/24
            metric: 108
            next-hop-address: 192.168.1.3
            next-hop-interface: eth1
            table-id: 200
        route-rules:
          config:
            - ip-from: 2001:db8:b::/64
              priority: 30000
              route-table: 200
              family: ipv6
            - ip-from: 192.168.3.2/32
              priority: 30001
              route-table: 200
              family: ipv4
        interfaces:
          - name: eth1
            type: ethernet
            state: up
            mtu: 1500
            ipv4:
              enabled: true
              dhcp: false
              address:
              - ip: 192.168.1.1
                prefix-length: 24
            ipv6:
              enabled: true
              dhcp: false
              autoconf: false
              address:
              - ip: 2001:db8:1::1
                prefix-length: 64
        """,
        Loader=yaml.SafeLoader,
    )
    libnmstate.apply(desired_state)
    yield desired_state
    libnmstate.apply(
        {
            Route.KEY: {
                Route.CONFIG: [
                    {
                        Route.NEXT_HOP_INTERFACE: "eth1",
                        Route.STATE: Route.STATE_ABSENT,
                    }
                ]
            },
            RouteRule.KEY: {
                RouteRule.CONFIG: [
                    {
                        RouteRule.STATE: RouteRule.STATE_ABSENT,
                    }
                ]
            },
            DNS.KEY: {DNS.CONFIG: {}},
        },
        verify_change=False,
    )


@pytest.mark.tier1
def test_show_iface_include_route_and_rule(eth1_with_static_route_and_rule):
    desired_state = eth1_with_static_route_and_rule
    output = cmdlib.exec_cmd(SHOW_CMD + ["eth1"], check=True)[1]
    new_state = yaml.load(output, Loader=yaml.SafeLoader)
    assert (
        desired_state[Route.KEY][Route.CONFIG]
        == new_state[Route.KEY][Route.CONFIG]
    )
    assert (
        desired_state[RouteRule.KEY][RouteRule.CONFIG]
        == new_state[RouteRule.KEY][RouteRule.CONFIG]
    )


def test_format_command():
    with NamedTemporaryFile() as fd:
        fd.write(
            """---
            interfaces:
            - link-aggregation:
                mode: balance-rr
                port:
                - eth2
                - eth1
              name: bond99
              state: up
              type: bond
            - type: ethernet
              name: eth1
            - type: ethernet
              name: eth2
            """.encode(
                "utf-8"
            )
        )
        fd.flush()
        output = cmdlib.exec_cmd(
            f"nmstatectl format {fd.name}".split(), check=True
        )[1]
        assert (
            """interfaces:
- name: bond99
  type: bond
  state: up
  link-aggregation:
    mode: balance-rr
    port:
    - eth2
    - eth1
- name: eth1
  type: ethernet
  state: up
- name: eth2
  type: ethernet
  state: up"""
            in output
        )


# --override-iface is deprecated
def test_cli_apply_with_override_iface(eth1_with_static_route_and_rule):
    with NamedTemporaryFile() as fd:
        fd.write(
            """---
            interfaces:
            - type: ethernet
              name: eth1
            """.encode(
                "utf-8"
            )
        )
        fd.flush()
        _, _, err = cmdlib.exec_cmd(
            f"nmstatectl apply --override-iface {fd.name}".split(), check=True
        )

        assert err.count("override_iface is deprecated") == 1
    iface_state = show_only(("eth1",))[Interface.KEY][0]
    assert not iface_state[Interface.IPV4][InterfaceIPv4.ENABLED]
    assert not iface_state[Interface.IPV6][InterfaceIPv6.ENABLED]


@pytest.fixture
def eth1_with_static_route(eth1_up):
    desired_state = yaml.load(
        """---
        routes:
          config:
          - destination: 203.0.113.0/24
            next-hop-address: 192.0.2.1
            next-hop-interface: eth1
        interfaces:
          - name: eth1
            type: ethernet
            state: up
            ipv4:
              enabled: true
              dhcp: false
              address:
              - ip: 192.0.2.252
                prefix-length: 24
        """,
        Loader=yaml.SafeLoader,
    )
    libnmstate.apply(desired_state)
    yield


def test_cli_apply_policy_change_routes(eth1_with_static_route, eth2_up):
    with NamedTemporaryFile() as fd:
        fd.write(
            """---
            capture:
              nic: interfaces.name == "eth2"
            desired:
              routes:
                config:
                  - destination: 203.0.113.0/24
                    state: absent
                  - destination: 203.0.113.0/24
                    next-hop-interface: "{{ capture.nic.interfaces.0.name }}"
                    next-hop-address: 192.0.2.1
              interfaces:
                - name: "{{ capture.nic.interfaces.0.name }}"
                  state: up
                  type: ethernet
                  ipv4:
                    address:
                    - ip: 192.0.2.253
                      prefix-length: 24
                    enabled: true
            """.encode(
                "utf-8"
            )
        )
        fd.flush()
        cmdlib.exec_cmd(f"nmstatectl apply {fd.name}".split(), check=True)

    cur_state = libnmstate.show()

    eth1_routes = [
        route
        for route in cur_state[Route.KEY][Route.CONFIG]
        if route[Route.NEXT_HOP_INTERFACE] == "eth1"
    ]

    assert not eth1_routes
