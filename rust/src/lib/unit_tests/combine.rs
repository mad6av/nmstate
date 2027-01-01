// SPDX-License-Identifier: Apache-2.0

use crate::{ErrorKind, NetworkState};

fn combine(a: &str, b: &str) -> NetworkState {
    let a = ("one.yml", a);
    let b = ("two.yml", b);
    let state = NetworkState::combine(&[a, b]).unwrap();
    assert_eq!(state, NetworkState::combine(&[b, a]).unwrap());
    state
}

fn conflict(a: &str, b: &str, fields: &[&str]) {
    let a = ("one.yml", a);
    let b = ("two.yml", b);
    for files in [[a, b], [b, a]] {
        let err = NetworkState::combine(&files).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidArgument);
        for field in ["one.yml", "two.yml"].iter().chain(fields) {
            assert!(err.msg().contains(field), "{field} missing: {err}");
        }
    }
}

#[test]
fn test_combine_explicit_fields() {
    let state = combine(
        "description: first
interfaces:
- name: b
  type: bond
  state: down
  link-aggregation: {mode: active-backup, port: [eth2, eth1]}
  ipv4: {enabled: true}",
        "description: second
interfaces:
- name: b
  type: unknown
  mtu: 9000
  link-aggregation: {ports: [eth1, eth2]}
  ipv4: {dhcp: true}",
    );
    let expected = NetworkState::new_from_yaml(
        "interfaces:
- name: b
  type: bond
  state: down
  mtu: 9000
  link-aggregation: {mode: active-backup, port: [eth1, eth2]}
  ipv4: {enabled: true, dhcp: true}",
    )
    .unwrap();
    assert_eq!(state, expected);
}

#[test]
fn test_combine_controller_ports() {
    for (kind, section, a, b) in [
        ("bond", "bond", "eth1", "eth2"),
        ("vrf", "vrf", "eth1", "eth2"),
        ("linux-bridge", "bridge", "{name: eth1}", "{name: eth2}"),
        ("ovs-bridge", "bridge", "{name: eth1}", "{name: eth2}"),
    ] {
        let doc = |ports: &str| {
            format!(
                "interfaces:
- name: c
  type: {kind}
  {section}: {{port: [{ports}]}}"
            )
        };
        let first = doc(&format!("{a}, {b}"));
        combine(&first, &doc(&format!("{b}, {a}")));
        conflict(&first, &doc(a), &["interface c", "port", "eth2"]);
    }
    let state = combine(
        "interfaces:
- name: bond0
  type: bond
  bond: {mode: active-backup, port: [eth2, eth1]}",
        "interfaces:
- name: bond0
  type: bond
  link-aggregation: {mode: active-backup, port: [eth1, eth2]}",
    );
    let expected = NetworkState::new_from_yaml(
        "interfaces:
- name: bond0
  type: bond
  link-aggregation: {mode: active-backup, port: [eth1, eth2]}",
    )
    .unwrap();
    assert_eq!(state, expected);
    let ovs_bond = combine(
        "interfaces:
- name: br0
  type: ovs-bridge
  bridge:
    port:
    - name: bond0
      bond:
        mode: active-backup
        ports: [{name: eth2}, {name: eth1}]",
        "interfaces:
- name: br0
  type: ovs-bridge
  bridge:
    ports:
    - name: bond0
      link-aggregation:
        mode: active-backup
        port: [{name: eth1}, {name: eth2}]",
    );
    assert_eq!(ovs_bond.interfaces.to_vec().len(), 1);
}

#[test]
fn test_combine_bridge_port_settings() {
    let first = "interfaces:
- name: br0
  type: linux-bridge
  bridge:
    port:
    - {name: eth2, stp-priority: 32}
    - {name: eth1, stp-path-cost: 100, stp-priority: 16}";
    let reordered = "interfaces:
- name: br0
  type: linux-bridge
  bridge:
    port:
    - {stp-priority: 16, stp-path-cost: 100, name: eth1}
    - {stp-priority: 32, name: eth2}";
    let state = combine(first, reordered);
    assert_eq!(state, NetworkState::new_from_yaml(reordered).unwrap());
    conflict(
        first,
        &reordered.replace("100", "200"),
        &["br0", "bridge.port", "eth1", "stp-path-cost", "100", "200"],
    );
}

#[test]
fn test_combine_conflict_hides_nested_credentials() {
    let clear = "interfaces: [{name: eth1, 802.1x: null}]";
    let credentials = "interfaces:
- name: eth1
  802.1x: {identity: user, private-key-password: do-not-print}";
    for (a, b) in [(clear, credentials), (credentials, clear)] {
        let err =
            NetworkState::combine(&[("a.yml", a), ("b.yml", b)]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidArgument);
        for field in ["eth1", "802.1x", "a.yml", "b.yml"] {
            assert!(err.msg().contains(field));
        }
        assert!(!err.msg().contains("do-not-print"));
    }
}

#[test]
fn test_combine_ovsdb_clear_conflicts() {
    for map in ["external_ids", "other_config"] {
        let set = format!("ovs-db: {{{map}: {{key: value}}}}");
        let clear_map = format!("ovs-db: {{{map}: {{}}}}");
        for clear in ["ovs-db: {}", &clear_map] {
            // Also swap the contents: combine sorts inputs by file name.
            conflict(clear, &set, &["ovs-db", map, "key"]);
            conflict(&set, clear, &["ovs-db", map, "key"]);
        }
        let iface = |ovsdb: &str| {
            format!("interfaces: [{{name: br0, type: ovs-bridge, {ovsdb}}}]")
        };
        let iface_set = iface(&set);
        for clear in [iface("ovs-db: {}"), iface(&clear_map)] {
            conflict(&clear, &iface_set, &["br0", "ovs-db", map, "key"]);
            conflict(&iface_set, &clear, &["br0", "ovs-db", map, "key"]);
        }
    }
}

#[test]
fn test_combine_dns_clear() {
    let purge = "dns-resolver: {config: {}}";
    let state = combine(purge, "dns-resolver: {config: {server: []}}");
    let current = serde_yaml::from_str(
        "config: {search: [old.example], options: [rotate]}",
    )
    .unwrap();
    let merged = crate::MergedDnsState::new(state.dns, current).unwrap();
    #[cfg(feature = "query_apply")]
    assert!(merged.is_changed());
    assert!(merged.servers.is_empty());
    assert!(merged.searches.is_empty());
    assert!(merged.options.is_empty());

    for (setting, field) in [
        ("server: [192.0.2.53]", "dns-resolver.config.server"),
        ("search: [example.org]", "dns-resolver.config.search"),
        ("options: [rotate]", "dns-resolver.config.options"),
    ] {
        let set = format!("dns-resolver: {{config: {{{setting}}}}}");
        conflict(purge, &set, &[field]);
        conflict(&set, purge, &[field]);
    }
}

#[test]
fn test_combine_compatible_ovsdb_clears() {
    let clear = "ovs-db: {external_ids: {}}";
    let state = combine("ovs-db: {}", clear);
    assert!(state.ovsdb.unwrap().is_purge());
    let state = combine(clear, "ovs-db: {other_config: {key: value}}");
    let expected = NetworkState::new_from_yaml(
        "ovs-db: {external_ids: {}, other_config: {key: value}}",
    )
    .unwrap();
    assert_eq!(state, expected);
    let remove = "ovs-db: {external_ids: {key: null}}";
    let expected = NetworkState::new_from_yaml(clear).unwrap();
    assert_eq!(combine(clear, remove), expected);
    assert_eq!(combine(remove, clear), expected);
}

#[test]
fn test_combine_sections() {
    let state = combine(
        "hostname: {config: example.org}
dns-resolver: {config: {server: [192.0.2.1]}}
ovs-db: {external_ids: {key1: a}}
ovn: {bridge-mappings: [{localnet: red, bridge: br0}]}
routes: {config: [{destination: 192.0.2.0/24}]}
route-rules: {config: [{priority: 1}]}",
        "hostname: {running: example.org}
dns-resolver: {config: {search: [example.org]}}
ovs-db: {external_ids: {key2: b}, other_config: {k: null}}
ovn:
  bridge-mappings:
  - {localnet: red, bridge: br0}
  - {localnet: green, bridge: br1}
routes:
  config:
  - {destination: 192.0.2.0/24}
  - {destination: 198.51.100.0/24}
route-rules: {config: [{priority: 1}, {priority: 2}]}",
    );
    let expected = NetworkState::new_from_yaml(
        "hostname: {config: example.org, running: example.org}
dns-resolver: {config: {server: [192.0.2.1], search: [example.org]}}
ovs-db: {external_ids: {key1: a, key2: b}, other_config: {k: null}}
ovn:
  bridge-mappings:
  - {localnet: green, bridge: br1}
  - {localnet: red, bridge: br0}
routes:
  config:
  - {destination: 192.0.2.0/24}
  - {destination: 198.51.100.0/24}
route-rules: {config: [{priority: 1}, {priority: 2}]}",
    )
    .unwrap();
    assert_eq!(state, expected);
}

#[test]
fn test_combine_section_conflicts() {
    for (template, field) in [
        ("hostname: {config: VALUE}", "hostname.config"),
        (
            "ovs-db: {other_config: {key: VALUE}}",
            "ovs-db.other_config.key",
        ),
        (
            "ovn: {bridge-mappings: [{localnet: net, bridge: VALUE}]}",
            "ovn.bridge-mappings[net].bridge",
        ),
    ] {
        conflict(
            &template.replace("VALUE", "first"),
            &template.replace("VALUE", "second"),
            &[field, "first", "second"],
        );
    }
    conflict(
        "dns-resolver: {config: {server: [192.0.2.1, 192.0.2.2]}}",
        "dns-resolver: {config: {server: [192.0.2.2, 192.0.2.1]}}",
        &["dns-resolver.config.server", "192.0.2.1", "192.0.2.2"],
    );
}

#[test]
fn test_combine_interface_conflicts() {
    for (a, b, key) in [
        ("absent", "up", "state"),
        ("bond", "vlan", "type"),
        ("1500", "9000", "mtu"),
    ] {
        let doc = |v| format!("interfaces: [{{name: b, {key}: {v}}}]");
        conflict(&doc(a), &doc(b), &["interface b", key, a, b]);
    }
    let doc = |a, b| {
        format!(
            "interfaces:
- name: eth1
  ipv4:
    address:
    - {{ip: 192.0.2.{a}, prefix-length: 24}}
    - {{ip: 192.0.2.{b}, prefix-length: 24}}"
        )
    };
    conflict(&doc(1, 2), &doc(2, 1), &["eth1", "ipv4.address"]);
}

#[test]
fn test_combine_duplicate_in_one_file() {
    for doc in [
        "interfaces: [{name: b, type: bond}, {name: b, mtu: 9000}]",
        "interfaces: [{name: b, type: bond, bond: {}, link-aggregation: {}}]",
        "routes: {}\nroutes: {}",
        "dns-resolver: {}\ndns-resolver: {}",
    ] {
        let err = NetworkState::combine(&[("bad.yml", doc)]).unwrap_err();
        assert!(err.msg().contains("duplicate"), "{err}");
        assert!(err.msg().contains("bad.yml"));
    }
    let state = combine(
        "interfaces: [{name: br, type: ovs-bridge}, {name: br, type: \
         ovs-interface}]",
        "interfaces: [{name: br, type: ovs-interface, mtu: 1500}]",
    );
    assert_eq!(state.interfaces.to_vec().len(), 2);
}

#[test]
fn test_combine_field_source() {
    let err = NetworkState::combine(&[
        ("first", "interfaces: [{name: eth1, type: ethernet}]"),
        ("second", "interfaces: [{name: eth1, mtu: 9000}]"),
        ("third", "interfaces: [{name: eth1, mtu: 1500}]"),
    ])
    .unwrap_err();
    assert!(err.msg().contains("second"));
    assert!(err.msg().contains("third"));
    assert!(!err.msg().contains("first"));
}

#[cfg(feature = "query_apply")]
#[test]
fn test_combine_policy() {
    let state = combine(
        "desired: {interfaces: [{name: eth1, mtu: 1500}]}",
        "interfaces: [{name: eth1, type: ethernet, state: down}]",
    );
    assert!(state.interfaces.kernel_ifaces["eth1"].is_down());
}
