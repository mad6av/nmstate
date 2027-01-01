// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde_json::{Map, Value};

use crate::{ErrorKind, Interface, InterfaceType, NetworkState, NmstateError};

type Object = Map<String, Value>;
type Sources = HashMap<Vec<String>, String>;
type Scope = (String, bool);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum DependencyRole {
    Parent,
    Port,
    Controller,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CombinedSources {
    files: BTreeSet<String>,
    ifaces: HashMap<Scope, String>,
    roles: HashMap<(Scope, DependencyRole), String>,
    targets: HashMap<(Scope, DependencyRole, String), String>,
}

impl CombinedSources {
    fn record(
        &mut self,
        file: &str,
        scope: Scope,
        kind: InterfaceType,
        iface: &Object,
    ) {
        self.ifaces
            .entry(scope.clone())
            .or_insert_with(|| file.to_string());
        for value in iface.values() {
            if let Some(base) = value.get("base-iface").and_then(Value::as_str)
            {
                self.roles.insert(
                    (scope.clone(), DependencyRole::Parent),
                    file.to_string(),
                );
                self.targets.insert(
                    (scope.clone(), DependencyRole::Parent, base.to_string()),
                    file.to_string(),
                );
            }
        }
        if iface.contains_key("vlan")
            || iface.contains_key("ipvlan")
            || (iface.contains_key("type")
                && matches!(kind, InterfaceType::Vlan | InterfaceType::IpVlan))
        {
            self.roles
                .entry((scope.clone(), DependencyRole::Parent))
                .or_insert_with(|| file.to_string());
        }
        for section in ["link-aggregation", "bridge", "vrf"] {
            let Some(config) = iface.get(section).and_then(Value::as_object)
            else {
                continue;
            };
            for field in ["port", "ports-config"] {
                let Some(items) = config.get(field).and_then(Value::as_array)
                else {
                    continue;
                };
                self.roles.insert(
                    (scope.clone(), DependencyRole::Port),
                    file.to_string(),
                );
                for item in items {
                    if let Some(bond_ports) = item
                        .get("link-aggregation")
                        .and_then(|b| b.get("port"))
                        .and_then(Value::as_array)
                    {
                        for bp in bond_ports {
                            if let Some(name) = port_name(bp) {
                                self.targets.insert(
                                    (
                                        scope.clone(),
                                        DependencyRole::Port,
                                        name.to_string(),
                                    ),
                                    file.to_string(),
                                );
                            }
                        }
                    } else if let Some(name) = port_name(item) {
                        self.targets.insert(
                            (
                                scope.clone(),
                                DependencyRole::Port,
                                name.to_string(),
                            ),
                            file.to_string(),
                        );
                    }
                }
            }
        }
        if let Some(hsr) = iface.get("hsr").and_then(Value::as_object) {
            for field in ["port1", "port2"] {
                if let Some(name) = hsr.get(field).and_then(Value::as_str) {
                    self.roles.insert(
                        (scope.clone(), DependencyRole::Port),
                        file.to_string(),
                    );
                    self.targets.insert(
                        (scope.clone(), DependencyRole::Port, name.to_string()),
                        file.to_string(),
                    );
                }
            }
        }
        if let Some(ctrl) = iface
            .get("controller")
            .and_then(Value::as_str)
            .filter(|c| !c.is_empty())
        {
            self.roles.insert(
                (scope.clone(), DependencyRole::Controller),
                file.to_string(),
            );
            self.targets.insert(
                (scope, DependencyRole::Controller, ctrl.to_string()),
                file.to_string(),
            );
        }
    }

    pub(crate) fn file_for(
        &self,
        iface: &Interface,
        target: &str,
        role: DependencyRole,
    ) -> String {
        let scopes: Vec<Scope> = [
            Some(iface.name()),
            iface.base_iface().profile_name.as_deref(),
        ]
        .into_iter()
        .flatten()
        .map(|name| (name.to_string(), iface.is_userspace()))
        .collect();
        scopes
            .iter()
            .find_map(|s| self.targets.get(&(s.clone(), role, target.into())))
            .or_else(|| {
                scopes
                    .iter()
                    .find_map(|s| self.roles.get(&(s.clone(), role)))
            })
            .or_else(|| scopes.iter().find_map(|s| self.ifaces.get(s)))
            .cloned()
            .unwrap_or_else(|| {
                self.files
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
    }
}

fn invalid(msg: impl Into<String>) -> NmstateError {
    NmstateError::new(ErrorKind::InvalidArgument, msg.into())
}

impl NetworkState {
    /// Combine named YAML or JSON documents into one desired state.
    ///
    /// Pass `(file_name, contents)` pairs in any order. Only explicit fields
    /// participate in the merge. For example, one file can define a bond and
    /// another can set its MTU. If both specify different MTUs, the error
    /// identifies the field and both files. This method does not apply the
    /// resulting state.
    ///
    /// # Merge rules
    ///
    /// * Each interface may appear once per file. Across files, merge its
    ///   fields by name. An omitted or `unknown` type can be supplied by
    ///   another file. An OVS bridge and its internal interface can share a
    ///   name.
    /// * Merge hostname and DNS settings by field. `dns-resolver.config: {}`
    ///   clears servers, search domains and options. Lists, including DNS
    ///   servers and IP addresses, must match in order. Bond, bridge and VRF
    ///   ports must match by name and settings in any order.
    /// * Collect routes and route rules from all files, keeping each exact
    ///   entry once. Merge OVN bridge mappings by `localnet`.
    /// * Merge OVSDB settings by key. `ovs-db: {}` clears both maps. An empty
    ///   `external_ids` or `other_config` clears only that map. Clearing a map
    ///   conflicts with setting a key in it.
    /// * Ignore the top-level `description`.
    pub fn combine(
        files: &[(&str, &str)],
    ) -> Result<NetworkState, NmstateError> {
        let mut files = files.to_vec();
        files.sort_unstable();
        let mut combined = Combined::default();
        let mut docs = Vec::new();
        let mut types: HashMap<String, InterfaceType> = HashMap::new();
        for (file, text) in &files {
            let doc = parse_document(text)
                .map_err(|e| invalid(format!("{file}: {e}")))?;
            // An untyped fragment may refer to a userspace interface too.
            // Prefer the kernel namespace when both share a name.
            if let Some(Value::Array(ifaces)) = doc.get("interfaces") {
                for iface in ifaces {
                    if let (Some(name), Some(value)) =
                        (iface["name"].as_str(), iface.get("type"))
                        && let Ok(kind) = serde_json::from_value::<InterfaceType>(
                            value.clone(),
                        )
                        && kind != InterfaceType::Unknown
                    {
                        types
                            .entry(name.to_string())
                            .and_modify(|t| {
                                if *t != kind {
                                    *t = InterfaceType::Unknown;
                                }
                            })
                            .or_insert(kind);
                    }
                }
            }
            docs.push((file, doc));
        }
        for (file, doc) in docs {
            combined.add(file, doc, &types)?;
        }
        combined.finish().map_err(|e| {
            let names = files.iter().map(|f| f.0).collect::<Vec<_>>();
            invalid(format!("{}: {e}", names.join(", ")))
        })
    }
}

fn parse_document(text: &str) -> Result<Object, NmstateError> {
    // YAML mappings reject duplicate keys, unlike serde_json::Value.
    let yaml: serde_yaml::Value =
        serde_yaml::from_str(text).map_err(|e| invalid(e.to_string()))?;
    let doc: Object =
        serde_yaml::from_value(yaml).map_err(|e| invalid(e.to_string()))?;
    #[cfg(feature = "query_apply")]
    if doc.contains_key("desired") || doc.contains_key("desiredState") {
        let policy: crate::NetworkPolicy =
            serde_json::from_value(Value::Object(doc))
                .map_err(|e| invalid(e.to_string()))?;
        let captures = if policy.capture.is_empty() {
            HashMap::new()
        } else {
            let current = match policy.current {
                Some(state) => state,
                None => {
                    let mut state = NetworkState::new();
                    state.retrieve()?;
                    state
                }
            };
            policy.capture.execute(&current)?
        };
        return policy.desired.resolve_fields(&captures);
    }
    Ok(doc)
}

#[derive(Default)]
struct Combined {
    state: Object,
    iface_sources: CombinedSources,
    // Kernel interfaces share a namespace. Userspace interfaces, e.g.
    // an OVS bridge, can have the same name as a kernel interface.
    ifaces: BTreeMap<(String, Option<InterfaceType>), Object>,
    mappings: BTreeMap<String, Object>,
    sources: Sources,
}

impl Combined {
    fn add(
        &mut self,
        file: &str,
        mut doc: Object,
        types: &HashMap<String, InterfaceType>,
    ) -> Result<(), NmstateError> {
        self.iface_sources.files.insert(file.to_string());
        doc.remove("description");
        if let Some(ifaces) = doc.remove("interfaces") {
            let mut seen = HashSet::new();
            for mut iface in objects(file, "interfaces", ifaces)? {
                let name = required_name(file, &iface, "name")?;
                let mut kind: InterfaceType = match iface.get("type") {
                    Some(t) => serde_json::from_value(t.clone())
                        .map_err(|e| invalid(format!("{file}: {name}: {e}")))?,
                    None => InterfaceType::Unknown,
                };
                if kind == InterfaceType::Unknown {
                    iface.remove("type");
                    kind = types.get(&name).cloned().unwrap_or_default();
                }
                let userspace = kind.is_userspace();
                let key = (name.clone(), userspace.then_some(kind.clone()));
                if !seen.insert(key.clone()) {
                    return Err(invalid(format!(
                        "{file}: duplicate interface {name}"
                    )));
                }
                normalize_ports(file, &mut iface)?;
                expand_empty_ovsdb(&mut iface);
                self.iface_sources.record(
                    file,
                    (name.clone(), userspace),
                    kind,
                    &iface,
                );
                let label = match &key.1 {
                    Some(t) => format!("interface {name} ({t})"),
                    None => format!("interface {name}"),
                };
                merge(
                    self.ifaces.entry(key).or_default(),
                    iface,
                    file,
                    &mut vec![label],
                    &mut self.sources,
                )?;
            }
        }
        if let Some(ovn) = doc.get_mut("ovn").and_then(Value::as_object_mut)
            && let Some(entries) = ovn.remove("bridge-mappings")
        {
            let mut seen = HashSet::new();
            for entry in objects(file, "ovn.bridge-mappings", entries)? {
                let name = required_name(file, &entry, "localnet")?;
                if !seen.insert(name.clone()) {
                    return Err(invalid(format!(
                        "{file}: duplicate OVN localnet {name}"
                    )));
                }
                merge(
                    self.mappings.entry(name.clone()).or_default(),
                    entry,
                    file,
                    &mut vec![format!("ovn.bridge-mappings[{name}]")],
                    &mut self.sources,
                )?;
            }
            ovn.insert("bridge-mappings".into(), Value::Array(Vec::new()));
        }
        if let Some(config) = doc
            .get_mut("dns-resolver")
            .and_then(|d| d.get_mut("config"))
            .and_then(Value::as_object_mut)
            && config.is_empty()
        {
            for field in ["server", "search", "options"] {
                config.insert(field.into(), Value::Array(Vec::new()));
            }
        }
        expand_empty_ovsdb(&mut doc);
        merge(
            &mut self.state,
            doc,
            file,
            &mut Vec::new(),
            &mut self.sources,
        )
    }

    fn finish(mut self) -> Result<NetworkState, NmstateError> {
        self.state.insert(
            "interfaces".into(),
            Value::Array(
                self.ifaces.into_values().map(Value::Object).collect(),
            ),
        );
        if !self.mappings.is_empty() {
            self.state["ovn"]["bridge-mappings"] = Value::Array(
                self.mappings.into_values().map(Value::Object).collect(),
            );
        }
        let mut state: NetworkState =
            serde_json::from_value(Value::Object(self.state))
                .map_err(|e| invalid(e.to_string()))?;
        state.interfaces.combined_sources = Some(self.iface_sources);
        Ok(state)
    }
}

fn objects(
    file: &str,
    section: &str,
    value: Value,
) -> Result<Vec<Object>, NmstateError> {
    serde_json::from_value(value)
        .map_err(|e| invalid(format!("{file}: {section}: {e}")))
}

fn required_name(
    file: &str,
    object: &Object,
    key: &str,
) -> Result<String, NmstateError> {
    object
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| invalid(format!("{file}: missing or invalid {key}")))
}

fn port_name(port: &Value) -> Option<&str> {
    port.as_str().or_else(|| port.get("name")?.as_str())
}

fn expand_empty_ovsdb(object: &mut Object) {
    // An empty ovs-db section has the same effect as clearing both maps.
    if let Some(ovs) = object.get_mut("ovs-db").and_then(Value::as_object_mut)
        && ovs.is_empty()
    {
        for map in ["external_ids", "other_config"] {
            ovs.insert(map.into(), Value::Object(Object::new()));
        }
    }
}

fn rename_alias(
    file: &str,
    object: &mut Object,
    alias: &str,
    canonical: &str,
    label: &str,
) -> Result<(), NmstateError> {
    if let Some(value) = object.remove(alias)
        && object.insert(canonical.into(), value).is_some()
    {
        return Err(invalid(format!("{file}: duplicate {label}")));
    }
    Ok(())
}

fn normalize_ports(file: &str, iface: &mut Object) -> Result<(), NmstateError> {
    rename_alias(file, iface, "bond", "link-aggregation", "link-aggregation")?;
    for section in ["link-aggregation", "bridge", "vrf"] {
        let Some(config) =
            iface.get_mut(section).and_then(Value::as_object_mut)
        else {
            continue;
        };
        rename_alias(
            file,
            config,
            "ports",
            "port",
            &format!("{section}.port"),
        )?;
        for field in ["port", "ports-config"] {
            if let Some(ports) =
                config.get_mut(field).and_then(Value::as_array_mut)
            {
                if section == "bridge" && field == "port" {
                    for port in ports.iter_mut() {
                        if let Some(port_obj) = port.as_object_mut() {
                            rename_alias(
                                file,
                                port_obj,
                                "bond",
                                "link-aggregation",
                                "bridge.port.link-aggregation",
                            )?;
                            if let Some(bond) = port_obj
                                .get_mut("link-aggregation")
                                .and_then(Value::as_object_mut)
                            {
                                rename_alias(
                                    file,
                                    bond,
                                    "ports",
                                    "port",
                                    "bridge.port.link-aggregation.port",
                                )?;
                                if let Some(bond_ports) = bond
                                    .get_mut("port")
                                    .and_then(Value::as_array_mut)
                                {
                                    bond_ports.sort_by(|a, b| {
                                        port_name(a).cmp(&port_name(b))
                                    });
                                }
                            }
                        }
                    }
                }
                // Compare the full objects structurally in merge(), after
                // aligning port names independently of other port settings.
                ports.sort_by(|a, b| port_name(a).cmp(&port_name(b)));
            }
        }
    }
    Ok(())
}

fn is_secret(key: &str) -> bool {
    matches!(key, "password" | "private-key-password" | "psk" | "mka-cak")
}

fn contains_secret(value: &Value) -> bool {
    match value {
        Value::Object(fields) => fields
            .iter()
            .any(|(key, v)| is_secret(key) || contains_secret(v)),
        Value::Array(items) => items.iter().any(contains_secret),
        _ => false,
    }
}

// An empty map removes all keys. Individual deletions (null) are compatible
// with a clear, but must not turn it into a partial update.
fn merge_ovsdb_clear(
    old: &mut Object,
    new: &Object,
    file: &str,
    path: &[String],
    sources: &mut Sources,
) -> Result<(), NmstateError> {
    let settings = if old.is_empty() { new } else { &*old };
    if let Some((key, _)) = settings.iter().find(|(_, v)| !v.is_null()) {
        let mut field = path.to_vec();
        field.push(key.clone());
        let (clear_file, setter) = if old.is_empty() {
            (sources[path].as_str(), file)
        } else {
            (file, sources[&field].as_str())
        };
        return Err(invalid(format!(
            "Conflict: {clear_file} clears {} but {setter} sets {}",
            path.join("."),
            field.join(".")
        )));
    }
    if !old.is_empty() {
        old.clear();
        sources.insert(path.to_vec(), file.to_string());
    }
    Ok(())
}

fn merge(
    target: &mut Object,
    incoming: Object,
    file: &str,
    path: &mut Vec<String>,
    sources: &mut Sources,
) -> Result<(), NmstateError> {
    for (key, value) in incoming {
        path.push(key.clone());
        if matches!(path.as_slice(), [.., section, map]
            if section == "ovs-db"
                && matches!(map.as_str(), "external_ids" | "other_config"))
            && let (Some(Value::Object(old)), Value::Object(new)) =
                (target.get_mut(&key), &value)
            && (old.is_empty() || new.is_empty())
        {
            merge_ovsdb_clear(old, new, file, path, sources)?;
            path.pop();
            continue;
        }
        let source = sources
            .entry(path.clone())
            .or_insert_with(|| file.to_string());
        let additive = matches!(path.as_slice(), [section, field]
            if matches!(section.as_str(), "routes" | "route-rules")
                && matches!(field.as_str(), "config" | "running"));
        let old = target.entry(key).or_insert_with(|| match &value {
            Value::Object(_) => Value::Object(Object::new()),
            Value::Array(_) if additive => Value::Array(Vec::new()),
            _ => value.clone(),
        });
        match (old, value) {
            (Value::Object(old), Value::Object(new)) => {
                merge(old, new, file, path, sources)?;
            }
            (Value::Array(old), Value::Array(new)) if additive => {
                for entry in new {
                    if !old.contains(&entry) {
                        old.push(entry);
                    }
                }
            }
            (old, new) if *old != new => {
                let field = path.join(".");
                if path.iter().any(|k| is_secret(k))
                    || contains_secret(old)
                    || contains_secret(&new)
                {
                    return Err(invalid(format!(
                        "Conflicting secrets at {field} in {source} and {file}"
                    )));
                }
                return Err(invalid(format!(
                    "Conflict at {field}: {old} in {source} and {new} in \
                     {file}"
                )));
            }
            _ => (),
        }
        path.pop();
    }
    Ok(())
}
