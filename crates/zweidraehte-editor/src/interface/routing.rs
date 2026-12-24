//! KNXnet/IP routing as the way to the bus.
//!
//! Routing has no interface that could be found and chosen: the tool becomes a
//! device on the KNX IP line, with an address of its own, and every router in
//! the multicast group passes on what it sends. So the operator says on which
//! network, in which group and as which address.
//!
//! Nothing of this can be verified by a connection, and a wrong value only
//! shows as silence. [`routing_warnings`] says beforehand what looks wrong next
//! to the project.

use std::collections::BTreeSet;
use std::fmt;
use std::net::Ipv4Addr;
use std::time::Duration;

use thiserror::Error;
use zweidraehte_client::cli::parse_hex_array;
use zweidraehte_client::connector::SYSTEM_SETUP_MULTICAST_ADDRESS;
use zweidraehte_client::{
    FoundInterface, IndividualAddress, InterfaceAccess, LocalNetwork, RoutingSecurity, RoutingTarget,
};
use zweidraehte_commissioning::interface::{InterfaceKey, InterfaceKnowledge, project_device};
use zweidraehte_project::{
    AuthoredProject, DomainAddress, IpLineConfiguration, IpServiceSecurity, LineTopology, Medium, ProjectDeviceId,
    SegmentRef,
};

/// How the routing group is secured. All its members share one key.
///
/// Exhaustive by design: every front end offers each of them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RoutingKey {
    None,
    /// The backbone key of the project, or of the keyring that stands in for
    /// its keys. It is read when an operation starts.
    Project,
    Entered([u8; 16]),
    /// One was entered before the project was closed. It is not kept, and has
    /// to be entered again.
    Forgotten,
}

impl fmt::Debug for RoutingKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::None => "None",
            Self::Project => "Project",
            Self::Entered(_) => "Entered(<redacted>)",
            Self::Forgotten => "Forgotten",
        })
    }
}

/// Routing, as the operator chose it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingSelection {
    /// The network of this machine, by name, as its address may change. `None`
    /// for the one the system sends multicast to.
    pub network: Option<String>,
    pub group: Ipv4Addr,
    /// The individual address the tool sends from.
    pub address: IndividualAddress,
    pub key: RoutingKey,
}

/// Why the network or the key of a [`RoutingSelection`] cannot be had now.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RoutingError {
    #[error("the network `{0}` selected for routing is not available")]
    NetworkGone(String),
    #[error("the network `{0}` selected for routing is down")]
    NetworkDown(String),
    #[error("the backbone key for secure routing is not available: {0}")]
    Key(String),
}

impl RoutingSelection {
    /// What opens it now, with the `present` networks. `project_key` is asked
    /// for the backbone key where that is the one to use.
    pub(crate) fn target(
        &self,
        project: &AuthoredProject,
        present: &[LocalNetwork],
        project_key: impl FnOnce() -> Result<[u8; 16], String>,
    ) -> Result<RoutingTarget, RoutingError> {
        let mut target = RoutingTarget::new(self.address);
        target.group = self.group;

        if let Some(name) = &self.network {
            target.interface = match present.iter().find(|network| &network.name == name) {
                Some(network) if network.up => network.address,
                Some(_) => return Err(RoutingError::NetworkDown(name.clone())),
                None => return Err(RoutingError::NetworkGone(name.clone())),
            };
        }

        let key = match self.key {
            RoutingKey::None => return Ok(target),
            RoutingKey::Project => project_key().map_err(RoutingError::Key)?,
            RoutingKey::Entered(key) => key,
            RoutingKey::Forgotten => {
                return Err(RoutingError::Key("it is not kept and has to be entered again".into()));
            }
        };

        // The members of a group discard frames by the time tolerances of
        // their line, so the tool has to go by the same ones.
        let line = line_with_group(project, self.group).and_then(|line| line.ip);
        let tolerance = IpLineConfiguration::multicast_latency_tolerance_ms_of(line.as_ref());
        let tolerance = Duration::from_millis(tolerance.into());
        let fraction = IpLineConfiguration::sync_latency_fraction_of(line.as_ref());
        target.security = Some(RoutingSecurity {
            latency_tolerance: tolerance,
            sync_latency_tolerance: tolerance * u32::from(fraction) / 255,
            ..RoutingSecurity::new(key)
        });

        Ok(target)
    }
}

// ================================================================================
// Entering it
// ================================================================================

/// Which key the operator wants, before it is checked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KeyChoice {
    #[default]
    None,
    Project,
    Entered,
}

/// Routing while it is typed.
#[derive(Clone, Default)]
pub struct EnteredRouting {
    pub network: Option<String>,
    pub group: String,
    pub address: String,
    pub key: KeyChoice,
    /// The key for [`KeyChoice::Entered`], in hexadecimal digits.
    pub key_text: String,
}

/// Why something entered does not do for routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RoutingProblem {
    #[error("the multicast address must be between 224.0.0.0 and 239.255.255.255")]
    Group,
    #[error("a valid device address is required, such as 1.0.250; coupler addresses cannot be used")]
    Address,
    #[error("this address is already used in the project")]
    AddressTaken,
    #[error("the backbone key must have 32 hexadecimal digits")]
    Key,
}

impl EnteredRouting {
    /// What suits the project for `devices`: the group of the KNX IP line
    /// above them, and a free address on it.
    pub fn proposed(project: &AuthoredProject, devices: &[ProjectDeviceId], has_project_key: bool) -> Self {
        let above = devices.iter().find_map(|device| ip_line_above(project, device));
        let line = above.or_else(|| ip_lines(project).next());

        // Routers pass on what is not for the lines below them, so without an
        // IP line in the project an address on the backbone reaches the tool
        // through every one.
        let place = line.map_or(SegmentRef::BACKBONE, |line| SegmentRef::main(line.area, line.line));
        let is_secured = line.is_some_and(|line| is_secured(&line));

        Self {
            network: None,
            group: line.and_then(|line| group_of(&line)).unwrap_or(default_group()).to_string(),
            address: project.free_address(place).map(|address| address.to_string()).unwrap_or_default(),
            key: match (is_secured, has_project_key) {
                (true, true) => KeyChoice::Project,
                (true, false) => KeyChoice::Entered,
                (false, _) => KeyChoice::None,
            },
            key_text: String::new(),
        }
    }

    /// What was chosen before, to be changed.
    pub fn from_selection(selection: &RoutingSelection) -> Self {
        let (key, key_text) = match selection.key {
            RoutingKey::None => (KeyChoice::None, String::new()),
            RoutingKey::Project => (KeyChoice::Project, String::new()),
            RoutingKey::Forgotten => (KeyChoice::Entered, String::new()),
            RoutingKey::Entered(key) => {
                (KeyChoice::Entered, key.iter().map(|octet| format!("{octet:02X}")).collect::<String>())
            }
        };

        Self {
            network: selection.network.clone(),
            group: selection.group.to_string(),
            address: selection.address.to_string(),
            key,
            key_text,
        }
    }

    /// The group, checked by itself so that each field can say what is wrong.
    pub fn check_group(&self) -> Result<Ipv4Addr, RoutingProblem> {
        self.group.trim().parse().ok().filter(Ipv4Addr::is_multicast).ok_or(RoutingProblem::Group)
    }

    pub fn check_address(&self, project: &AuthoredProject) -> Result<IndividualAddress, RoutingProblem> {
        let address: IndividualAddress = self.address.trim().parse().map_err(|_| RoutingProblem::Address)?;
        if address.device() == 0 {
            return Err(RoutingProblem::Address);
        }
        if project.used_addresses().contains(&address.0) {
            return Err(RoutingProblem::AddressTaken);
        }

        Ok(address)
    }

    pub fn check_key(&self) -> Result<RoutingKey, RoutingProblem> {
        match self.key {
            KeyChoice::None => Ok(RoutingKey::None),
            KeyChoice::Project => Ok(RoutingKey::Project),
            // Of zeros only is how a device says that it has none.
            KeyChoice::Entered => parse_hex_array(&self.key_text)
                .ok()
                .filter(|key| *key != [0; 16])
                .map(RoutingKey::Entered)
                .ok_or(RoutingProblem::Key),
        }
    }

    pub fn check(&self, project: &AuthoredProject) -> Result<RoutingSelection, RoutingProblem> {
        Ok(RoutingSelection {
            network: self.network.clone(),
            group: self.check_group()?,
            address: self.check_address(project)?,
            key: self.check_key()?,
        })
    }
}

/// The multicast groups there may be routers in: those of the KNX IP lines of
/// the project, and those that servers `found` say they route in.
pub fn known_groups<'a>(
    project: &AuthoredProject,
    found: impl IntoIterator<Item = &'a FoundInterface>,
) -> BTreeSet<Ipv4Addr> {
    let of_lines = ip_lines(project).filter_map(|line| group_of(&line));

    of_lines.chain(found.into_iter().filter_map(routes_in)).collect()
}

fn routes_in(found: &FoundInterface) -> Option<Ipv4Addr> {
    if let InterfaceAccess::Ip { routing, .. } = found.access { routing } else { None }
}

// ================================================================================
// What looks wrong
// ================================================================================

/// What speaks against a [`RoutingSelection`], without making it impossible.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum RoutingWarning {
    #[error("no KNX IP line in the project uses this multicast address")]
    UnknownGroup,
    /// The devices are below another KNX IP line.
    #[error("the selected devices belong to the KNX IP line {area}.{line}, which uses the multicast address {group}")]
    OtherLine { area: u8, line: u8, group: Ipv4Addr },
    /// Routers pass a frame down only for their own line, and up only for
    /// others: an answer to an address elsewhere may not come back.
    #[error("the address is not on the KNX IP line {area}.{line}, so responses may not be received")]
    AddressElsewhere { area: u8, line: u8 },
    #[error("secure routing is enabled for this line in the project; its devices ignore unsecured telegrams")]
    LineIsSecured,
    #[error("secure routing is disabled for this line in the project; its devices ignore secured telegrams")]
    LineIsPlain,
    #[error("unknown servers use the same multicast address: {}", .0.join(", "))]
    UnknownServers(Vec<String>),
}

/// What looks wrong with `selection` for loading `devices`, next to the project
/// and to the servers `found`.
pub fn routing_warnings<'a>(
    project: &AuthoredProject,
    selection: &RoutingSelection,
    devices: &[ProjectDeviceId],
    found: impl IntoIterator<Item = &'a FoundInterface>,
    knowledge: &InterfaceKnowledge,
) -> Vec<RoutingWarning> {
    let mut warnings = Vec::new();

    let other = devices.iter().filter_map(|device| ip_line_above(project, device)).find_map(|line| {
        let group = group_of(&line).filter(|group| *group != selection.group)?;

        Some(RoutingWarning::OtherLine { area: line.area, line: line.line, group })
    });
    match (other, line_with_group(project, selection.group)) {
        (Some(other), _) => warnings.push(other),
        (None, None) => warnings.push(RoutingWarning::UnknownGroup),
        (None, Some(line)) => {
            let at = (selection.address.area(), selection.address.line());
            // A router also passes up what is for a line above its own.
            if ![(line.area, line.line), (line.area, 0), (0, 0)].contains(&at) {
                warnings.push(RoutingWarning::AddressElsewhere { area: line.area, line: line.line });
            }

            match (is_secured(&line), selection.key) {
                (true, RoutingKey::None) => warnings.push(RoutingWarning::LineIsSecured),
                (false, RoutingKey::Project | RoutingKey::Entered(_) | RoutingKey::Forgotten) => {
                    warnings.push(RoutingWarning::LineIsPlain)
                }
                _ => {}
            }
        }
    }

    let is_unknown = |found: &&FoundInterface| {
        let is_confirmed = InterfaceKey::of(found).is_some_and(|key| knowledge.is_confirmed(&key));

        routes_in(found) == Some(selection.group) && !is_confirmed && project_device(project, found).is_none()
    };
    let unknown: Vec<_> = found.into_iter().filter(is_unknown).map(|found| found.name.clone()).collect();
    if !unknown.is_empty() {
        warnings.push(RoutingWarning::UnknownServers(unknown));
    }

    warnings
}

// ================================================================================
// The KNX IP lines of the project
// ================================================================================

fn default_group() -> Ipv4Addr {
    SYSTEM_SETUP_MULTICAST_ADDRESS
}

fn ip_lines(project: &AuthoredProject) -> impl Iterator<Item = LineTopology> + '_ {
    project.topology_lines().filter(|line| line.medium == Medium::Ip)
}

fn group_of(line: &LineTopology) -> Option<Ipv4Addr> {
    if let Some(DomainAddress::Ip(group)) = line.domain { Some(group.into()) } else { None }
}

fn line_with_group(project: &AuthoredProject, group: Ipv4Addr) -> Option<LineTopology> {
    ip_lines(project).find(|line| group_of(line) == Some(group))
}

fn is_secured(line: &LineTopology) -> bool {
    IpLineConfiguration::routing_of(line.ip.as_ref()) == IpServiceSecurity::Secure
}

/// The KNX IP line a device is on, or else the nearest one above it.
fn ip_line_above(project: &AuthoredProject, device: &ProjectDeviceId) -> Option<LineTopology> {
    let mut place = project.devices.get(device)?.place?;

    loop {
        let line = project.line_topology(place.area, place.line);
        if let Some(line) = line.filter(|line| line.medium == Medium::Ip) {
            return Some(line);
        }

        place = project.parent_segment(place)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRODUCT: &str =
        r#"product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000" catalog_item "x""#;

    /// Two KNX IP main lines with a group each. That of area 1 is secured.
    fn project() -> AuthoredProject {
        AuthoredProject::parse(format!(
            r#"area 1 house {{
    line 0 main {{
        medium ip
        domain "239.0.0.1"
        project_installation_id 1.0
        multicast_latency_tolerance 1000
        sync_latency_fraction 51
        ip_routing secure
        device router {{ {PRODUCT} address 1.0.1 serial "0083:00000001" }}
    }}
    line 1 floor {{ medium tp1 device button {{ {PRODUCT} address 1.1.10 }} }}
}}
area 2 barn {{
    line 0 main {{ medium ip domain "239.0.0.2" project_installation_id 1.0 }}
    line 1 floor {{ medium tp1 device lamp {{ {PRODUCT} address 2.1.10 }} }}
}}"#
        ))
        .expect("the project parses")
    }

    fn id(name: &str) -> ProjectDeviceId {
        ProjectDeviceId::new(name).expect("literal is an identifier")
    }

    fn router(name: &str, serial: u8, group: [u8; 4]) -> FoundInterface {
        let mut found = FoundInterface::new(name, InterfaceAccess::Ip {
            control: std::net::SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, serial), 3671),
            tunnelling: false,
            routing: Some(group.into()),
            device_management: None,
            secured: Default::default(),
        });
        found.serial_number = Some([0x00, 0x83, 0, 0, 0, serial]);

        found
    }

    #[test]
    fn what_is_proposed_suits_the_line_above_the_devices() {
        let project = project();

        let button = EnteredRouting::proposed(&project, &[id("button")], true);
        assert_eq!((button.group.as_str(), button.address.as_str()), ("239.0.0.1", "1.0.2"));
        assert_eq!(button.key, KeyChoice::Project);
        assert_eq!(EnteredRouting::proposed(&project, &[id("button")], false).key, KeyChoice::Entered);

        let lamp = EnteredRouting::proposed(&project, &[id("lamp")], true);
        assert_eq!((lamp.group.as_str(), lamp.address.as_str(), lamp.key), ("239.0.0.2", "2.0.1", KeyChoice::None));

        for (entered, devices) in [(button, [id("button")]), (lamp, [id("lamp")])] {
            let selection = entered.check(&project).expect("a proposal is complete");
            assert_eq!(routing_warnings(&project, &selection, &devices, [], &InterfaceKnowledge::default()), []);
        }

        // Without any IP line, on the backbone and in the group that every
        // device starts with.
        let plain = AuthoredProject::parse("area 1 house { line 1 floor { medium tp1 } }").expect("it parses");
        let entered = EnteredRouting::proposed(&plain, &[], false);
        assert_eq!((entered.group.as_str(), entered.address.as_str()), ("224.0.23.12", "0.0.1"));
    }

    #[test]
    fn what_is_entered_is_checked() {
        let project = project();
        let entered = EnteredRouting::proposed(&project, &[id("button")], true);
        let problem = |change: &dyn Fn(&mut EnteredRouting)| {
            let mut entered = entered.clone();
            change(&mut entered);
            entered.check(&project).err()
        };

        for group in ["", "192.0.2.1", "240.0.0.1", "239.0.0"] {
            assert_eq!(problem(&|entered| entered.group = group.into()), Some(RoutingProblem::Group), "{group}");
        }
        for address in ["", "1.0", "1.0.0"] {
            assert_eq!(
                problem(&|entered| entered.address = address.into()),
                Some(RoutingProblem::Address),
                "{address}"
            );
        }
        assert_eq!(problem(&|entered| entered.address = "1.1.10".into()), Some(RoutingProblem::AddressTaken));

        for key in ["", "0011", &"0".repeat(32)] {
            let wrong = problem(&|entered| {
                entered.key = KeyChoice::Entered;
                entered.key_text = key.into();
            });
            assert_eq!(wrong, Some(RoutingProblem::Key), "{key}");
        }

        // One that was chosen can be opened again as it was.
        let mut with_key = entered.clone();
        with_key.key = KeyChoice::Entered;
        with_key.key_text = " 000102030405060708090a0b0c0d0e0f ".into();
        let selection = with_key.check(&project).expect("it is complete");
        assert_eq!(EnteredRouting::from_selection(&selection).check(&project), Ok(selection.clone()));
        assert!(!format!("{selection:?}").contains("14"), "a key is not printed");
    }

    #[test]
    fn what_does_not_fit_the_project_is_warned_of() {
        let project = project();
        let knowledge = InterfaceKnowledge::default();
        let selection =
            |group: [u8; 4], address, key| RoutingSelection { network: None, group: group.into(), address, key };
        let warnings = |selection, device: &str| routing_warnings(&project, &selection, &[id(device)], [], &knowledge);
        let on_main = IndividualAddress::new(1, 0, 250);

        assert_eq!(warnings(selection([239, 0, 0, 1], on_main, RoutingKey::None), "button"), [
            RoutingWarning::LineIsSecured
        ]);
        assert_eq!(warnings(selection([239, 0, 0, 1], on_main, RoutingKey::Project), "lamp"), [
            RoutingWarning::OtherLine { area: 2, line: 0, group: [239, 0, 0, 2].into() }
        ]);
        let below = IndividualAddress::new(2, 1, 250);
        assert_eq!(warnings(selection([239, 0, 0, 2], below, RoutingKey::Project), "lamp"), [
            RoutingWarning::AddressElsewhere { area: 2, line: 0 },
            RoutingWarning::LineIsPlain
        ]);

        // Only servers in the same group count, and only unknown ones.
        let found = [
            router("Own", 1, [239, 0, 0, 1]),
            router("Next door", 9, [239, 0, 0, 1]),
            router("Far", 8, [239, 0, 0, 7]),
        ];
        let chosen = selection([239, 0, 0, 1], on_main, RoutingKey::Project);
        assert_eq!(routing_warnings(&project, &chosen, &[], &found, &knowledge), [RoutingWarning::UnknownServers(
            vec!["Next door".into()]
        )]);
        assert_eq!(known_groups(&project, &found).len(), 3);

        let unknown = selection([239, 0, 0, 7], on_main, RoutingKey::None);
        assert_eq!(routing_warnings(&project, &unknown, &[], [], &knowledge), [RoutingWarning::UnknownGroup]);
    }

    #[test]
    fn the_network_and_the_key_are_looked_up_for_each_operation() {
        let project = project();
        let selection = RoutingSelection {
            network: Some("eth1".into()),
            group: [239, 0, 0, 1].into(),
            address: IndividualAddress::new(1, 0, 250),
            key: RoutingKey::Project,
        };
        let network = |up| [LocalNetwork::new("eth1", Ipv4Addr::new(192, 0, 2, 5), up, false)];

        let target = selection.target(&project, &network(true), || Ok([7; 16])).expect("all of it is there");
        assert_eq!((target.interface, target.group), (Ipv4Addr::new(192, 0, 2, 5), selection.group));
        let security = target.security.expect("it is secured");
        assert_eq!(security.backbone_key, [7; 16]);
        assert_eq!(security.latency_tolerance, Duration::from_millis(1000), "as the line has it");
        assert_eq!(security.sync_latency_tolerance, Duration::from_millis(200));

        let error = |present: &[LocalNetwork]| selection.target(&project, present, || Err("none".into())).err();
        assert_eq!(error(&[]), Some(RoutingError::NetworkGone("eth1".into())));
        assert_eq!(error(&network(false)), Some(RoutingError::NetworkDown("eth1".into())));
        assert_eq!(error(&network(true)), Some(RoutingError::Key("none".into())));

        // Nobody asks for the key where routing is plain.
        let plain = RoutingSelection { network: None, key: RoutingKey::None, ..selection.clone() };
        let target = plain.target(&project, &[], || panic!("no key is needed")).expect("it needs nothing");
        assert_eq!((target.interface, target.security), (Ipv4Addr::UNSPECIFIED, None));
    }
}
