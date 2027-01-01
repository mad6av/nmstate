// SPDX-License-Identifier: Apache-2.0

use crate::{
    ErrorKind, Interfaces, MergedInterfaces, NetworkState, NmstateError,
};

fn check(
    desired: &str,
    current: &str,
) -> Result<MergedInterfaces, NmstateError> {
    let state = NetworkState::combine(&[("state.yml", desired)])?;
    MergedInterfaces::new(
        state.interfaces,
        serde_yaml::from_str(current).unwrap(),
        Default::default(),
        false,
    )
}

#[test]
fn test_combined_cycles() {
    for (ifaces, cycle) in [
        (
            "- {name: a, type: vlan, vlan: {id: 1, base-iface: a}}",
            "a -> a",
        ),
        (
            "- {name: a, type: vlan, vlan: {id: 1, base-iface: b}}
- {name: b, type: vlan, vlan: {id: 2, base-iface: a}}",
            "a -> b -> a",
        ),
        (
            "- {name: a, type: vlan, vlan: {id: 1, base-iface: b}}
- {name: b, type: vlan, vlan: {id: 2, base-iface: c}}
- {name: c, type: vlan, vlan: {id: 3, base-iface: a}}",
            "a -> b -> c -> a",
        ),
        (
            "- name: bond0
  type: bond
  link-aggregation: {mode: active-backup, port: [vlan100]}
- {name: vlan100, type: vlan, vlan: {id: 100, base-iface: bond0}}",
            "bond0 -> vlan100 -> bond0",
        ),
        (
            "- {name: br0, type: linux-bridge, bridge: {port: [{name: br1}]}}
- {name: br1, type: linux-bridge, bridge: {port: [{name: br0}]}}",
            "br0 -> br1 -> br0",
        ),
        (
            "- {name: br0, type: linux-bridge, controller: br1}
- {name: br1, type: linux-bridge, controller: br0}",
            "br0 -> br1 -> br0",
        ),
    ] {
        let err = check(&format!("interfaces:\n{ifaces}"), "[]").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidArgument);
        assert!(err.msg().contains(cycle), "{err}");
    }
}

#[test]
fn test_combined_cycle_via_current_parent() {
    let err = check(
        "interfaces:
- {name: a, type: vlan, vlan: {id: 1, base-iface: b}}",
        "- {name: a, type: vlan, vlan: {id: 1, base-iface: eth1}}
- {name: b, type: vlan, vlan: {id: 2, base-iface: a}}
- {name: eth1, type: ethernet}",
    )
    .unwrap_err();
    assert!(err.msg().contains("a -> b -> a"), "{err}");
}

const VLAN: &str = "interfaces:
- {name: vlan100, type: vlan, vlan: {id: 100, base-iface: wan}}";

#[test]
fn test_combined_current_and_ignored_parent() {
    for parent in [
        "name: wan, type: dummy",
        "name: wan, type: dummy, state: ignore",
        "name: d, type: dummy, profile-name: wan",
        "name: d, type: dummy, alt-names: [{name: wan}]",
    ] {
        check(VLAN, &format!("[{{{parent}}}]")).unwrap();
    }
    let desired = NetworkState::combine(&[
        (
            "a.yml",
            "interfaces: [{name: wan, type: dummy, state: ignore}]",
        ),
        ("b.yml", VLAN),
    ])
    .unwrap();
    let existing: Interfaces =
        serde_yaml::from_str("[{name: wan, type: dummy}]").unwrap();
    MergedInterfaces::new(
        desired.interfaces.clone(),
        existing,
        Default::default(),
        false,
    )
    .unwrap();
    for missing_current in ["[]", "[{name: wan, type: dummy, state: down}]"] {
        let err = MergedInterfaces::new(
            desired.interfaces.clone(),
            serde_yaml::from_str(missing_current).unwrap(),
            Default::default(),
            false,
        )
        .unwrap_err();
        for text in ["b.yml", "vlan100", "wan"] {
            assert!(err.msg().contains(text), "{err}");
        }
        assert!(!err.msg().contains("a.yml"), "{err}");
    }
}

#[test]
fn test_combined_veth_peer_parent() {
    let desired = NetworkState::combine(&[
        (
            "a.yml",
            "interfaces: [{name: zveth, type: veth, veth: {peer: vetb}}]",
        ),
        (
            "b.yml",
            "interfaces:
- {name: avlan, type: vlan, vlan: {base-iface: vetb, id: 77}}",
        ),
    ])
    .unwrap();
    let merged = MergedInterfaces::new(
        desired.interfaces,
        Interfaces::new(),
        Default::default(),
        false,
    )
    .unwrap();
    let veth = merged.kernel_ifaces["zveth"].for_apply.as_ref().unwrap();
    let vlan = merged.kernel_ifaces["avlan"].for_apply.as_ref().unwrap();
    assert_eq!(veth.base_iface().up_priority, 0);
    assert_eq!(vlan.base_iface().up_priority, 1);

    for state in ["down", "ignore"] {
        let desired = NetworkState::combine(&[
            (
                "a.yml",
                &format!(
                    "interfaces: [{{name: zveth, type: veth, state: {state}, \
                     veth: {{peer: vetb}}}}]"
                ),
            ),
            (
                "b.yml",
                "interfaces:
- {name: avlan, type: vlan, vlan: {base-iface: vetb, id: 77}}",
            ),
        ])
        .unwrap();
        let err = MergedInterfaces::new(
            desired.interfaces,
            Interfaces::new(),
            Default::default(),
            false,
        )
        .unwrap_err();
        assert!(err.msg().contains("b.yml"), "{err}");
        assert!(err.msg().contains("vetb"), "{err}");
    }
}

#[test]
fn test_combined_missing_dependency_sources() {
    for (early, late, extra, missing) in [
        (
            "interfaces: [{name: mvrbond, type: bond, mtu: 1500}]",
            "interfaces:
- name: mvrbond
  type: bond
  link-aggregation:
    mode: active-backup
    ports-config: [{name: mvrmissing}]",
            "interfaces: []",
            "mvrmissing",
        ),
        (
            "interfaces: [{name: hsr0, type: hsr, mtu: 1500}]",
            "interfaces:
- name: hsr0
  type: hsr
  mac-address: 00:11:22:33:44:55
  hsr:
    port1: mvrmissing
    port2: mvrmissing2
    multicast-spec: 40
    protocol: prp",
            "interfaces: []",
            "mvrmissing",
        ),
        (
            "interfaces: [{name: br0, type: ovs-bridge}]",
            "interfaces:
- name: br0
  type: ovs-bridge
  bridge: {port: [{name: gone}]}",
            "interfaces: [{name: gone, type: dummy, state: absent}]",
            "gone",
        ),
        (
            "interfaces: [{name: d0, type: dummy, mtu: 1500}]",
            "interfaces: [{name: d0, type: dummy, controller: br0}]",
            "interfaces: [{name: br0, type: linux-bridge, state: down}]",
            "br0",
        ),
        (
            "interfaces: [{name: vlan100, mtu: 1500}]",
            "interfaces: [{name: vlan100, type: vlan, vlan: {id: 100}}]",
            "interfaces: []",
            "base-iface",
        ),
    ] {
        let desired = NetworkState::combine(&[
            ("a-mtu.yml", early),
            ("m-extra.yml", extra),
            ("z-deps.yml", late),
        ])
        .unwrap();
        let err = MergedInterfaces::new(
            desired.interfaces,
            Interfaces::new(),
            Default::default(),
            false,
        )
        .unwrap_err();
        assert!(err.msg().contains("z-deps.yml"), "{err}");
        assert!(err.msg().contains(missing), "{err}");
        assert!(!err.msg().contains("a-mtu.yml"), "{err}");
    }
}

#[test]
fn test_combined_missing_parent_source() {
    for parent in [
        "interfaces: []",
        "interfaces: [{name: wan, type: dummy, state: absent}]",
        "interfaces: [{name: wan, type: dummy, state: down}]",
    ] {
        let desired = NetworkState::combine(&[
            ("a.yml", "interfaces: [{name: vlan100, mtu: 1500}]"),
            ("vlan.yml", VLAN),
            ("parent.yml", parent),
        ])
        .unwrap();
        let err = MergedInterfaces::new(
            desired.interfaces,
            Interfaces::new(),
            Default::default(),
            false,
        )
        .unwrap_err();
        for text in ["wan", "vlan100", "vlan.yml"] {
            assert!(err.msg().contains(text), "{err}");
        }
    }
    // Ordinary states leave missing-parent checks to the backend.
    MergedInterfaces::new(
        NetworkState::new_from_yaml(VLAN).unwrap().interfaces,
        Interfaces::new(),
        Default::default(),
        false,
    )
    .unwrap();
}

#[test]
fn test_combined_optional_and_required_parent() {
    let err = check(
        "interfaces: [{name: app, type: ipvlan, ipvlan: {mode: l2}}]",
        "[]",
    )
    .unwrap_err();
    assert!(err.msg().contains("base-iface"));
    check(
        "interfaces:
- name: tun
  type: ip-tunnel
  ip-tunnel: {mode: ipip, remote: 192.0.2.1}",
        "[]",
    )
    .unwrap();
    let err = check(
        "interfaces:
- name: bond0
  type: bond
  link-aggregation: {mode: active-backup, port: [eth1]}",
        "[]",
    )
    .unwrap_err();
    assert!(err.msg().contains("eth1"));
    assert!(err.msg().contains("state.yml"));
}

#[test]
fn test_combined_shared_parent() {
    check(
        "interfaces:
- {name: vrf0, type: vrf, vrf: {route-table-id: 99, port: [b, v]}}
- {name: b, type: bond, link-aggregation: {mode: active-backup}}
- {name: v, type: vlan, vlan: {id: 100, base-iface: b}}",
        "[]",
    )
    .unwrap();
}

#[test]
fn test_combined_peers_and_ovs_local_port() {
    check(
        "interfaces:
- {name: v1, type: veth, veth: {peer: v2}}
- {name: v2, type: veth, veth: {peer: v1}}
- {name: br0, type: ovs-interface}
- {name: p0, type: ovs-interface, patch: {peer: p1}}
- {name: p1, type: ovs-interface, patch: {peer: p0}}
- name: br0
  type: ovs-bridge
  bridge: {port: [{name: br0}, {name: p0}]}
- name: br1
  type: ovs-bridge
  bridge: {port: [{name: p1}]}",
        "[]",
    )
    .unwrap();
}

#[test]
fn test_combined_deep_port_chain() {
    let merged = check(
        "interfaces:
- {name: a, type: linux-bridge, controller: b}
- {name: b, type: linux-bridge, controller: c}
- {name: c, type: linux-bridge, controller: d}
- {name: d, type: linux-bridge, controller: e}
- {name: e, type: linux-bridge, controller: f}
- {name: f, type: linux-bridge}",
        "[]",
    )
    .unwrap();
    let leaf = merged.kernel_ifaces["a"].for_apply.as_ref().unwrap();
    assert_eq!(leaf.base_iface().up_priority, 5);
}

#[cfg(feature = "query_apply")]
#[test]
fn test_combined_preflight_with_new_vf() {
    let desired = NetworkState::combine(&[(
        "vf.yml",
        "interfaces:
- name: eth1
  type: ethernet
  ethernet: {sr-iov: {total-vfs: 1}}
- {name: sriov:eth1:0, type: ethernet}
- {name: v, type: vlan, vlan: {id: 1, base-iface: missing0}}",
    )])
    .unwrap();
    let mut current: Interfaces =
        serde_yaml::from_str("[{name: eth1, type: ethernet}]").unwrap();
    desired.interfaces.use_pseudo_sriov_vf_name(&mut current);
    let err = MergedInterfaces::new(
        desired.interfaces,
        current,
        Default::default(),
        false,
    )
    .unwrap_err();
    assert!(err.msg().contains("missing0"), "{err}");
}
