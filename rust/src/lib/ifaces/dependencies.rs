// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::{
    ErrorKind, Interface, InterfaceType, MergedInterface, MergedInterfaces,
    NmstateError,
    combine::{CombinedSources, DependencyRole},
};

type Key = (String, InterfaceType);
type Dependencies = BTreeMap<Key, BTreeSet<Key>>;

impl MergedInterfaces {
    // Check before handle_changed_ports() so the error can name the file.
    // An OVS bridge can create an internal interface for an unknown port.
    pub(crate) fn check_combined_ports(
        &self,
        sources: &CombinedSources,
    ) -> Result<(), NmstateError> {
        for iface in self.iter().filter_map(|i| i.desired.as_ref()) {
            if iface.is_up() && iface.iface_type() != InterfaceType::OvsBridge {
                for port in iface.ports().unwrap_or_default() {
                    if !self.kernel_ifaces.contains_key(port) {
                        return Err(missing(
                            sources,
                            iface,
                            port,
                            DependencyRole::Port,
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn check_dependencies(
        &mut self,
        sources: &CombinedSources,
        existing_ignored: &HashSet<String>,
    ) -> Result<(), NmstateError> {
        let mut veth_peers: HashMap<String, Key> = HashMap::new();
        for entry in self.kernel_ifaces.values() {
            if entry.merged.is_up()
                && !unavailable(entry)
                && let Interface::Ethernet(eth) = &entry.merged
                && let Some(peer) = eth
                    .veth
                    .as_ref()
                    .map(|v| v.peer.as_str())
                    .filter(|p| !p.is_empty())
                && !self.kernel_ifaces.contains_key(peer)
            {
                veth_peers.insert(
                    peer.to_string(),
                    (
                        entry.merged.name().to_string(),
                        entry.merged.iface_type(),
                    ),
                );
            }
        }
        let mut graph = Dependencies::new();
        let mut roots = BTreeSet::new();
        for entry in self.iter().filter(|i| i.merged.is_up()) {
            let iface = &entry.merged;
            let key = (iface.name().to_string(), iface.iface_type());
            if entry.is_changed() {
                roots.insert(key.clone());
            }
            // Follow what a device is built on. Controllers depend on
            // ports here even though controllers are activated first.
            // An OVS internal interface reports the reverse relationship
            // as its parent. Peers are not dependencies.
            if iface.iface_type() != InterfaceType::OvsInterface {
                if let Some(parent) = iface.parent().filter(|p| !p.is_empty()) {
                    if let Some(base) = self.kernel_ifaces.get(parent)
                        && !unavailable(base)
                    {
                        graph.entry(key.clone()).or_default().insert((
                            parent.to_string(),
                            base.merged.iface_type(),
                        ));
                    } else if let Some(veth) = veth_peers.get(parent) {
                        graph
                            .entry(key.clone())
                            .or_default()
                            .insert(veth.clone());
                    } else if entry.is_desired()
                        && !existing_ignored.contains(parent)
                    {
                        return Err(missing(
                            sources,
                            iface,
                            parent,
                            DependencyRole::Parent,
                        ));
                    }
                } else if entry.is_desired()
                    && matches!(
                        iface.iface_type(),
                        InterfaceType::IpVlan | InterfaceType::Vlan
                    )
                {
                    return Err(missing(
                        sources,
                        iface,
                        "base-iface",
                        DependencyRole::Parent,
                    ));
                }
            }
            for port in iface.ports().unwrap_or_default() {
                if let Some(p) = self.kernel_ifaces.get(port) {
                    if entry.is_desired() && unavailable(p) {
                        return Err(missing(
                            sources,
                            iface,
                            port,
                            DependencyRole::Port,
                        ));
                    }
                    graph
                        .entry(key.clone())
                        .or_default()
                        .insert((port.to_string(), p.merged.iface_type()));
                }
            }
            // A port may specify its controller without a port list.
            let base = iface.base_iface();
            if let Some(ctrl) =
                base.controller.as_ref().filter(|n| !n.is_empty())
                && let Some(controller) = self.get_iface(
                    ctrl,
                    base.controller_type.clone().unwrap_or_default(),
                )
            {
                if entry.is_desired() && unavailable(controller) {
                    return Err(missing(
                        sources,
                        iface,
                        ctrl,
                        DependencyRole::Controller,
                    ));
                }
                graph
                    .entry((ctrl.clone(), controller.merged.iface_type()))
                    .or_default()
                    .insert(key);
            }
        }

        // Reverse postorder puts every controller before its ports, even
        // beyond the ordinary four-pass limit. Base interfaces are ordered
        // independently by set_parent_up_priorities().
        let order = dependency_order(&graph, roots)?;
        let active: HashSet<_> = order.iter().cloned().collect();
        self.insert_order.retain(|key| !active.contains(key));
        self.insert_order.extend(order);
        Ok(())
    }
}

fn unavailable(entry: &MergedInterface) -> bool {
    entry.merged.is_absent()
        || (entry.is_desired()
            && entry.merged.is_down()
            && entry.merged.is_virtual())
}

fn missing(
    sources: &CombinedSources,
    child: &Interface,
    parent: &str,
    role: DependencyRole,
) -> NmstateError {
    let source = sources.file_for(child, parent, role);
    let name = child.name();
    NmstateError::new(
        ErrorKind::InvalidArgument,
        format!(
            "{source}: interface {name} requires {parent}, which is missing, \
             absent or marked down"
        ),
    )
}

fn dependency_order(
    graph: &Dependencies,
    roots: BTreeSet<Key>,
) -> Result<Vec<Key>, NmstateError> {
    let mut done = HashSet::new();
    let mut path: Vec<&Key> = Vec::new();
    let mut order = Vec::new();
    for root in &roots {
        let mut stack = vec![(root, false)];
        while let Some((key, leaving)) = stack.pop() {
            if leaving {
                path.pop();
                done.insert(key);
                order.push(key.clone());
            } else if !done.contains(key) {
                if let Some(start) = path.iter().position(|k| *k == key) {
                    let cycle = path[start..]
                        .iter()
                        .chain([&key])
                        .map(|k| k.0.as_str())
                        .collect::<Vec<_>>()
                        .join(" -> ");
                    return Err(NmstateError::new(
                        ErrorKind::InvalidArgument,
                        format!("Dependency cycle: {cycle}"),
                    ));
                }
                path.push(key);
                stack.push((key, true));
                if let Some(deps) = graph.get(key) {
                    stack.extend(deps.iter().rev().map(|k| (k, false)));
                }
            }
        }
    }
    order.reverse();
    Ok(order)
}
