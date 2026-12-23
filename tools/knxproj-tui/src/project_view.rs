//! Read-only project dashboard model shared by the terminal renderer and
//! future frontends. Secret values never enter this component.

use std::collections::BTreeMap;

use zweidraehte_project::{
    AuthoredProject, DomainAddress, KeyEpoch, KeyId, KeyKind, KeyMaterialSource, KeyScope, Medium, MembershipRole,
    NetId, ProjectDeviceId, ProjectStore, SegmentRef,
};

/// One selectable entry in the permanent project navigator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectNavigationTarget {
    Area(u8),
    Line(u8, u8),
    Segment(SegmentRef),
    Device(ProjectDeviceId),
    Net(NetId),
}

/// A rendered topology row: an area, a line, a sub-segment or a device.
/// Every row is selectable, so the topology can be edited where it is
/// shown; a device row is the one that opens a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectTopologyRow {
    pub depth: usize,
    pub label: String,
    pub target: ProjectNavigationTarget,
    pub inactive: bool,
}

impl ProjectTopologyRow {
    /// The device a device row shows.
    pub fn device(&self) -> Option<&ProjectDeviceId> {
        match &self.target {
            ProjectNavigationTarget::Device(device) => Some(device),
            _ => None,
        }
    }
}

/// The small, product-independent view model used by the left project pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectNetRow {
    pub id: NetId,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectNavigation {
    pub topology: Vec<ProjectTopologyRow>,
    pub nets: Vec<ProjectNetRow>,
    pub active_device: ProjectDeviceId,
    pub selected: usize,
    targets: Vec<ProjectNavigationTarget>,
}

/// How a line or segment row names its medium and domain.
fn medium_label(medium: Medium, domain: Option<DomainAddress>) -> String {
    let name = match medium {
        Medium::Tp1 => "TP1",
        Medium::Pl110 => "PL110",
        Medium::Rf => "RF",
        Medium::Ip => "IP",
    };

    domain.map_or_else(|| name.to_owned(), |domain| format!("{name} {domain}"))
}

impl ProjectNavigation {
    pub fn from_project(project: &AuthoredProject, active_device: ProjectDeviceId) -> Self {
        let mut topology = Vec::new();
        let device_row = |id: &ProjectDeviceId, depth: usize, role: &str| {
            let device = &project.devices[id];

            let secure = if device.data_secure.is_enabled() { "  [DS]" } else { "" };
            let inactive = if device.active { "" } else { "  [inactive]" };

            ProjectTopologyRow {
                depth,
                label: format!("{}  {}{role}{secure}{inactive}", device.id, device.address),
                target: ProjectNavigationTarget::Device(device.id.clone()),
                inactive: !device.active,
            }
        };

        for area in project.topology_tree() {
            topology.push(ProjectTopologyRow {
                depth: 0,
                label: format!("Area {} {}", area.number, area.name),
                target: ProjectNavigationTarget::Area(area.number),
                inactive: false,
            });

            for line in &area.lines {
                topology.push(ProjectTopologyRow {
                    depth: 1,
                    label: format!(
                        "Line {}.{} {}  {}",
                        line.area,
                        line.number,
                        line.name,
                        medium_label(line.medium, line.domain)
                    ),
                    target: ProjectNavigationTarget::Line(line.area, line.number),
                    inactive: false,
                });
                topology.extend(line.devices.iter().map(|id| device_row(id, 2, "")));

                for segment in &line.segments {
                    topology.push(ProjectTopologyRow {
                        depth: 2,
                        label: format!(
                            "Segment {}.{}/{} {}  {}",
                            segment.at.area,
                            segment.at.line,
                            segment.at.segment,
                            segment.name,
                            medium_label(segment.medium, segment.domain)
                        ),
                        target: ProjectNavigationTarget::Segment(segment.at),
                        inactive: false,
                    });
                    topology.push(device_row(&segment.coupler, 3, "  (coupler)"));
                    topology.extend(segment.devices.iter().map(|id| device_row(id, 3, "")));
                }
            }
        }

        let mut targets: Vec<_> = topology.iter().map(|row| row.target.clone()).collect();

        let nets = project
            .nets
            .values()
            .map(|net| {
                let member_count = project
                    .devices
                    .values()
                    .filter(|device| device.active)
                    .flat_map(|device| device.objects.values())
                    .flat_map(|object| &object.memberships)
                    .filter(|membership| membership.net == net.id)
                    .count();
                targets.push(ProjectNavigationTarget::Net(net.id.clone()));

                let identity =
                    net.labels.name.as_ref().map_or_else(|| net.id.to_string(), |name| format!("{name}  [{}]", net.id));

                ProjectNetRow {
                    id: net.id.clone(),
                    label: format!(
                        "{}  {identity}  {}  {:?}  ({member_count})",
                        net.address,
                        net.dpt.as_deref().unwrap_or("no DPT"),
                        net.security
                    ),
                }
            })
            .collect();
        let selected = targets
            .iter()
            .position(|target| target == &ProjectNavigationTarget::Device(active_device.clone()))
            .unwrap_or(0);

        Self { topology, nets, active_device, selected, targets }
    }

    pub fn selected_target(&self) -> Option<&ProjectNavigationTarget> {
        self.targets.get(self.selected)
    }

    pub fn move_up(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    pub fn move_down(&mut self) {
        self.selected = (self.selected + 1).min(self.targets.len().saturating_sub(1));
    }

    pub fn select(&mut self, target: &ProjectNavigationTarget) {
        if let Some(selected) = self.targets.iter().position(|candidate| candidate == target) {
            self.selected = selected;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectOverview {
    pub devices: Vec<String>,
    pub nets: Vec<String>,
    pub keys: Vec<String>,
    pub state: Vec<String>,
}

/// Writable key slots shown by the project key editor. The model identifies
/// the destination only; secret bytes live solely in the transient input and
/// are passed directly to [`zweidraehte_project::ProjectKeyStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditableKey {
    DeviceFdsk(ProjectDeviceId),
    DeviceToolKey(ProjectDeviceId),
    /// A device's access key; `None` is the key every device without its
    /// own shares.
    AccessKey(Option<ProjectDeviceId>),
    GroupKey {
        net: NetId,
        epoch: KeyEpoch,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEditorEntry {
    pub target: EditableKey,
    pub label: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectKeyEditor {
    pub entries: Vec<KeyEditorEntry>,
    pub selected: usize,
    pub input: Option<String>,
}

impl ProjectKeyEditor {
    pub fn load(store: &ProjectStore) -> Result<Self, String> {
        let keys = store.keys().ok_or_else(|| "project keys are not initialized".to_string())?;
        let metadata = keys.list().map_err(|error| error.to_string())?;

        let mut by_id = BTreeMap::new();
        for key in metadata {
            by_id.insert((key.id.clone(), key.epoch), key);
        }

        let mut entries = Vec::new();
        let project_access_key = KeyId { scope: KeyScope::Project, kind: KeyKind::AccessKey };
        entries.push(KeyEditorEntry {
            target: EditableKey::AccessKey(None),
            label: "project access key".into(),
            status: masked_status(by_id.get(&(project_access_key, None))),
        });

        for device in store.authored().devices.keys() {
            for (kind, suffix) in
                [(KeyKind::Fdsk, "FDSK"), (KeyKind::ToolKey, "tool key"), (KeyKind::AccessKey, "access key")]
            {
                let id = KeyId { scope: KeyScope::Device(device.to_string()), kind };
                let key = by_id.get(&(id, None));
                entries.push(KeyEditorEntry {
                    target: match kind {
                        KeyKind::Fdsk => EditableKey::DeviceFdsk(device.clone()),
                        KeyKind::ToolKey => EditableKey::DeviceToolKey(device.clone()),
                        _ => EditableKey::AccessKey(Some(device.clone())),
                    },
                    label: format!("device {device} {suffix}"),
                    status: masked_status(key),
                });
            }
        }

        for net in store.authored().nets.keys() {
            let id = KeyId { scope: KeyScope::Group(net.to_string()), kind: KeyKind::GroupKey };
            let active = keys.read(&id, None).map_err(|error| error.to_string())?;
            let epoch = active.as_ref().and_then(|record| record.metadata.epoch).unwrap_or(KeyEpoch(1));
            entries.push(KeyEditorEntry {
                target: EditableKey::GroupKey { net: net.clone(), epoch },
                label: format!("net {net} group key epoch {}", epoch.0),
                status: active.as_ref().map_or_else(|| "unset".into(), |record| masked_record(&record.metadata)),
            });
        }

        Ok(Self { entries, selected: 0, input: None })
    }

    pub fn selected_target(&self) -> Option<&EditableKey> {
        self.entries.get(self.selected).map(|entry| &entry.target)
    }

    pub fn move_up(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    pub fn move_down(&mut self) {
        self.selected = (self.selected + 1).min(self.entries.len().saturating_sub(1));
    }
}

fn masked_status(metadata: Option<&zweidraehte_project::KeyMetadata>) -> String {
    metadata.map_or_else(|| "unset".into(), masked_record)
}

fn masked_record(metadata: &zweidraehte_project::KeyMetadata) -> String {
    format!(
        "set ({}…, {:?})",
        metadata.fingerprint[..4].iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
        metadata.origin
    )
}

impl ProjectOverview {
    pub fn load(store: &ProjectStore) -> Result<Self, String> {
        let devices = store
            .authored()
            .devices
            .values()
            .map(|device| {
                // Exact programming status needs product, key and compiler
                // inputs and is rendered by the topology view. This overview
                // reports only the physical evidence available in the store.
                let programming = store.state().map_or("never programmed", |state| {
                    if state.inconsistent_devices.iter().any(|inconsistent| inconsistent == device.id.as_str()) {
                        "programming inconsistent"
                    } else if state.programming.contains_key(device.id.as_str()) {
                        "programming recorded"
                    } else {
                        "never programmed"
                    }
                });

                format!(
                    "{}  {}  {}  Data Secure {}  {}",
                    device.id,
                    device.address,
                    device
                        .serial
                        .as_ref()
                        .map(zweidraehte_project::format_serial)
                        .unwrap_or_else(|| "no serial".into()),
                    if device.data_secure.is_enabled() { "enabled" } else { "disabled" },
                    if device.active { programming } else { "inactive" }
                )
            })
            .collect();

        let nets = store
            .authored()
            .nets
            .values()
            .map(|net| {
                let mut members = Vec::new();
                for device in store.authored().devices.values().filter(|device| device.active) {
                    for object in device.objects.values() {
                        for membership in &object.memberships {
                            if membership.net == net.id {
                                let role = match membership.role {
                                    MembershipRole::Primary => "primary",
                                    MembershipRole::Additional => "additional",
                                };

                                members.push(format!("{}:O{}:{role}", device.id, object.com_object));
                            }
                        }
                    }
                }

                for sender in store.authored().external_senders.values() {
                    if sender.nets.contains(&net.id) {
                        members.push(format!(
                            "external:{}@{}:DS-{}",
                            sender.id,
                            sender.address,
                            if sender.data_secure.is_enabled() { "on" } else { "off" }
                        ));
                    }
                }

                members.sort();

                let identity =
                    net.labels.name.as_ref().map_or_else(|| net.id.to_string(), |name| format!("{name} [{}]", net.id));
                format!(
                    "{identity}  {}  {}  {:?}  [{}]",
                    net.address,
                    net.dpt.as_deref().unwrap_or("no DPT"),
                    net.security,
                    members.join(", ")
                )
            })
            .collect();

        let keys = match store.keys() {
            Some(keys) => keys
                .list()
                .map_err(|error| error.to_string())?
                .into_iter()
                .map(|metadata| {
                    format!(
                        "{:?}  {:?}  epoch {:?}  {}…  {:?}",
                        metadata.id.scope,
                        metadata.id.kind,
                        metadata.epoch,
                        metadata.fingerprint[..4].iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
                        metadata.origin
                    )
                })
                .collect(),
            None => vec!["not initialized".into()],
        };

        let state = match store.state() {
            Some(state) => vec![
                format!("identity: {}", if store.secure_state_ready() { "ready" } else { "blocked" }),
                format!("client next: {}", state.client_next),
                format!("device observations: {}", state.devices.len()),
                format!("sender observations: {}", state.sender_floors.len()),
                format!("inconsistent devices: {}", state.inconsistent_devices.join(", ")),
            ],
            None => vec!["not initialized".into()],
        };

        Ok(Self { devices, nets, keys, state })
    }

    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for (title, values) in [
            ("Devices", &self.devices),
            ("Nets", &self.nets),
            ("Masked key metadata", &self.keys),
            ("Mutable state", &self.state),
        ] {
            lines.push(title.to_string());
            lines.extend(values.iter().map(|value| format!("  {value}")));
            lines.push(String::new());
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn project_navigation_groups_devices_and_lists_nets() {
        let project = AuthoredProject::parse(
            "ga lights = 1/0/1\n\
             net lights : 1.001 { name \"Ceiling lights\" security authentication_confidentiality }\n\
             area 1 bench { line 1 main { medium tp1\n\
               device button { product package:\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" catalog_item \"button\" address 1.1.10 data_secure enabled object 0 { on lights } }\n\
               device relay { active false product package:\"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" catalog_item \"relay\" address 1.1.20 data_secure enabled object 0 { on lights } }\n\
             } }\n",
        )
        .expect("project parses");
        let navigation =
            ProjectNavigation::from_project(&project, ProjectDeviceId::new("relay").expect("literal is an identifier"));

        assert_eq!(navigation.topology[0].label, "Area 1 bench");
        assert_eq!(navigation.topology[1].label, "Line 1.1 main  TP1");
        assert!(navigation.topology.iter().any(|row| row.label.contains("button  1.1.10  [DS]")));
        assert!(navigation.topology.iter().any(|row| row.label.contains("relay  1.1.20  [DS]  [inactive]")));
        assert_eq!(navigation.nets.len(), 1);
        assert!(navigation.nets[0].label.contains("1/0/1  Ceiling lights  [lights]"));
        assert_eq!(
            navigation.selected_target(),
            Some(&ProjectNavigationTarget::Device(ProjectDeviceId::new("relay").expect("literal is an identifier")))
        );
    }

    #[test]
    fn project_navigation_shows_every_container_and_selects_it() {
        let device = |id: &str, keyword: &str, address: &str| {
            format!(
                "{keyword} {id} {{ product package:\"sha256:{}\" catalog_item \"c\" address {address} }}\n",
                "a".repeat(64)
            )
        };
        let source = format!(
            "area 1 bench {{\n line 0 main {{ medium ip domain \"224.0.23.12\" project_installation_id 1.0 }}\n line 1 lighting {{ medium tp1\n{} segment 1 garden {{ medium rf domain \"00:FA:12:34:56:78\" {} {} }} }}\n line 2 attic {{ medium tp1 }}\n}}\n",
            device("switch", "device", "1.1.10"),
            device("media", "coupler", "1.1.200"),
            device("sensor", "device", "1.1.201"),
        );
        let project = AuthoredProject::parse(source).expect("project parses");
        let mut navigation = ProjectNavigation::from_project(&project, "switch".parse().expect("identifier"));

        let labels: Vec<_> = navigation.topology.iter().map(|row| (row.depth, row.label.as_str())).collect();

        assert_eq!(labels, [
            (0, "Area 1 bench"),
            (1, "Line 1.0 main  IP 224.0.23.12"),
            (1, "Line 1.1 lighting  TP1"),
            (2, "switch  1.1.10"),
            (2, "Segment 1.1/1 garden  RF 00:FA:12:34:56:78"),
            (3, "media  1.1.200  (coupler)"),
            (3, "sensor  1.1.201"),
            (1, "Line 1.2 attic  TP1"),
        ]);
        assert_eq!(
            navigation.selected_target(),
            Some(&ProjectNavigationTarget::Device("switch".parse().expect("identifier")))
        );

        navigation.move_up();

        assert_eq!(navigation.selected_target(), Some(&ProjectNavigationTarget::Line(1, 1)));

        navigation.select(&ProjectNavigationTarget::Segment(SegmentRef { area: 1, line: 1, segment: 1 }));
        navigation.move_down();

        assert_eq!(navigation.selected_target(), Some(&ProjectNavigationTarget::Device("media".parse().expect("id"))));
    }

    #[test]
    fn dashboard_never_contains_key_values() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("project.knx");
        fs::write(
            &path,
            "ga n = 1/0/1\nnet n : 1.001 { security plain }\narea 1 a { line 1 l { medium tp1 device d { product package:\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" catalog_item \"d\" address 1.1.1 object 0 { on n } } } }\n",
        )
        .expect("project writes");
        let mut store = ProjectStore::open(&path).expect("project opens");
        store = store.initialize().expect("store initializes");
        let overview = ProjectOverview::load(&store).expect("overview loads");
        assert!(overview.lines().iter().any(|line| line.contains("d  1.1.1")));
        assert!(!overview.lines().iter().any(|line| line.contains("value")));
    }

    #[test]
    fn key_editor_lists_device_and_net_slots_without_secret_values() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("project.knx");
        fs::write(
            &path,
            "ga n = 1/0/1\nnet n : 1.001 { security automatic }\narea 1 a { line 1 l { medium tp1 device d { product package:\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" catalog_item \"d\" address 1.1.1 object 0 { on n } } } }\n",
        )
        .expect("project writes");

        let mut store = ProjectStore::open(&path).expect("project opens");
        store = store.initialize().expect("store initializes");
        let mut writer = store.into_writer().expect("key writer");
        writer
            .keys_mut()
            .expect("keys exist")
            .put_device_tool_key("d", "00112233445566778899AABBCCDDEEFF", zweidraehte_project::KeyOrigin::Manual)
            .expect("tool key persists");

        let store = writer.into_store();
        let editor = ProjectKeyEditor::load(&store).expect("key editor loads");

        // The project access key, three device keys and the net's group key.
        assert_eq!(editor.entries.len(), 5);
        assert!(editor.entries.iter().any(|entry| entry.label == "device d tool key" && entry.status.contains("set")));
        assert!(!format!("{editor:?}").contains("00112233445566778899AABBCCDDEEFF"));
    }
}
