//! Choosing the interface project devices are reached through.
//!
//! A tool that is not told which interface to use picks one from what a
//! search found. The project says where each of its interfaces sits in the
//! topology and how its tunnelling is secured; the search says which of them
//! answer, and where.
//!
//! ```text
//! found ──┬─ serial number of a project device ──┐
//!         ├─ confirmed by the operator ──────────┼─> usable, nearest first
//!         └─ anything else ──────────────────────┴─> refused, with the reason
//! ```
//!
//! An installation next door uses the same addresses and may share the
//! network, so an individual address proves nothing. Only a serial number of
//! the project, or the operator's word, makes an interface usable. Whatever
//! else was found is refused, and the reasons are for a front end to show
//! when it asks the operator to choose.
//!
//! The usable ones are ordered by the couplers between them and the devices.
//! A device that is an interface itself comes before others that are as near:
//! a tunnel through it reaches its own management. Interfaces the project
//! does not have come last, as their place is only what they say themselves.
//!
//! An interface's tunnelling is secured where the project secures it or
//! where the server says so in its answer to the search. A server answers
//! no plain tunnel to a secured service, so its own word wins over a
//! project that has not caught up with it.

use std::net::SocketAddrV4;

use thiserror::Error;
use zweidraehte_client::security::Keyring;
use zweidraehte_client::{
    BusTarget, FoundInterface, IndividualAddress, InterfaceAccess, SecureCredentials, SecureTunnelTarget,
};
use zweidraehte_project::{AuthoredProject, IpServiceSecurity, ProjectDevice, ProjectDeviceId, SegmentRef};

/// What tells one interface from another between two searches.
///
/// Exhaustive by design: an interface without any of these could not be
/// recognised again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InterfaceKey {
    Serial([u8; 6]),
    /// A server that does not tell its serial number.
    Server(SocketAddrV4),
    // TODO: Tells the model and not the interface, as USB search does.
    Usb {
        vendor_id: u16,
        product_id: u16,
    },
}

impl InterfaceKey {
    /// The key of an interface a search found. `None` for a kind of access
    /// that this crate does not know.
    pub fn of(found: &FoundInterface) -> Option<Self> {
        match (found.serial_number, &found.access) {
            (Some(serial), _) => Some(Self::Serial(serial)),
            (None, InterfaceAccess::Ip { control, .. }) => Some(Self::Server(*control)),
            (None, InterfaceAccess::Usb { vendor_id, product_id }) => {
                Some(Self::Usb { vendor_id: *vendor_id, product_id: *product_id })
            }
            _ => None,
        }
    }
}

/// What the operator said about interfaces, beyond what the project holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterfaceKnowledge {
    /// Interfaces that belong to this installation.
    pub confirmed: Vec<InterfaceKey>,
    /// How to authenticate to secured interfaces. They go before the keys of
    /// the project, as they were entered because those did not do.
    pub credentials: Vec<(InterfaceKey, SecureCredentials)>,
}

impl InterfaceKnowledge {
    pub fn is_confirmed(&self, key: InterfaceKey) -> bool {
        self.confirmed.contains(&key)
    }

    pub fn credentials_of(&self, key: InterfaceKey) -> Option<&SecureCredentials> {
        self.credentials.iter().find(|(known, _)| *known == key).map(|(_, credentials)| credentials)
    }

    /// Take `credentials` in place of those entered before.
    pub fn set_credentials(&mut self, key: InterfaceKey, credentials: SecureCredentials) {
        self.credentials.retain(|(known, _)| *known != key);
        self.credentials.push((key, credentials));
    }
}

/// An interface that may be used without asking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsableInterface {
    pub found: FoundInterface,
    /// The project device it is. `None` for one the operator confirmed.
    pub device: Option<ProjectDeviceId>,
    /// The couplers between it and the devices, added up over all of them.
    /// `None` where its place in the topology is not known.
    pub couplers: Option<usize>,
    /// Whether a tunnel to it has to be a secure one.
    pub is_secured: bool,
}

/// An interface that was found and is not used without asking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedInterface {
    pub found: FoundInterface,
    pub reason: Refusal,
}

/// Why an interface is not used without asking.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum Refusal {
    #[error("the project does not know it")]
    Unknown,
    /// It has the address of a project device and is not known to be it: the
    /// device was replaced, or never loaded, or this is another installation.
    #[error("it has the address of `{device}`, but not a serial number the project knows it by")]
    OtherSerial { device: ProjectDeviceId },
    /// It is a project device, but not where the project has it.
    #[error("it is `{device}`, but reports the address {reported} and not that of the project")]
    OtherAddress { device: ProjectDeviceId, reported: IndividualAddress },
    #[error("it takes only secure tunnels, and its credentials are missing: {0}")]
    Credentials(String),
    #[error("it could not be connected to: {0}")]
    Connection(String),
}

/// The interfaces found, sorted by whether they may be used.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterfaceRanking {
    /// The best one first.
    pub usable: Vec<UsableInterface>,
    pub refused: Vec<RefusedInterface>,
}

/// Why the interfaces for some devices cannot be ranked.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum InterfaceRankingError {
    #[error("the project has no device `{0}`")]
    UnknownDevice(ProjectDeviceId),
    #[error("`{0}` is on no line yet")]
    NoLine(ProjectDeviceId),
}

/// Sort the interfaces a search `found` by whether and how well they reach
/// all of `devices`. Servers that offer no tunnel are left out.
pub fn rank_interfaces(
    project: &AuthoredProject,
    devices: &[ProjectDeviceId],
    found: &[FoundInterface],
    knowledge: &InterfaceKnowledge,
) -> Result<InterfaceRanking, InterfaceRankingError> {
    let destinations = devices
        .iter()
        .map(|id| {
            let device = project.devices.get(id).ok_or_else(|| InterfaceRankingError::UnknownDevice(id.clone()))?;

            device.place.ok_or_else(|| InterfaceRankingError::NoLine(id.clone()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let couplers_from =
        |place: SegmentRef| destinations.iter().map(|to| project.route(place, *to).len()).sum::<usize>();

    let mut ranking = InterfaceRanking::default();

    for interface in found {
        // A server on two networks is found twice under two endpoints. Both
        // stay, as only one of them may be reachable.
        let is_listed = ranking.usable.iter().any(|known| known.found.access == interface.access)
            || ranking.refused.iter().any(|known| known.found.access == interface.access);
        if is_listed || matches!(interface.access, InterfaceAccess::Ip { tunnelling: false, .. }) {
            continue;
        }

        let device = project_device(project, interface);
        let is_confirmed = InterfaceKey::of(interface).is_some_and(|key| knowledge.is_confirmed(key));

        let refusal = match device {
            _ if is_confirmed => None,
            // A device that is to be loaded may well not have its address yet.
            Some(device) if devices.contains(&device.id) => None,
            Some(device) => match (interface.individual_address, device.address) {
                (Some(reported), Some(address)) if reported != address => {
                    Some(Refusal::OtherAddress { device: device.id.clone(), reported })
                }
                _ => None,
            },
            None => Some(match device_at(project, interface.individual_address) {
                Some(device) => Refusal::OtherSerial { device: device.id.clone() },
                None => Refusal::Unknown,
            }),
        };
        if let Some(reason) = refusal {
            ranking.refused.push(RefusedInterface { found: interface.clone(), reason });
            continue;
        }

        let place = match device {
            Some(device) => device.place,
            None => interface
                .individual_address
                .and_then(|address| project.segments_at(address).candidates.first().copied()),
        };
        ranking.usable.push(UsableInterface {
            found: interface.clone(),
            device: device.map(|device| device.id.clone()),
            couplers: place.map(couplers_from),
            is_secured: reports_secured_tunnelling(interface) || device.is_some_and(is_tunnelling_secured),
        });
    }

    // The sort is stable, so of equal ones the first that answered wins.
    ranking.usable.sort_by_key(|interface| {
        let is_foreign = interface.device.is_none();
        let is_target = interface.device.as_ref().is_some_and(|device| devices.contains(device));

        (is_foreign, interface.couplers.unwrap_or(usize::MAX), !is_target)
    });

    Ok(ranking)
}

/// The project device a found interface is, by its serial number.
pub fn project_device<'a>(project: &'a AuthoredProject, found: &FoundInterface) -> Option<&'a ProjectDevice> {
    let serial = found.serial_number?;

    project.devices.values().find(|device| device.active && device.serial == Some(serial))
}

fn device_at(project: &AuthoredProject, address: Option<IndividualAddress>) -> Option<&ProjectDevice> {
    let address = address?;

    project.devices.values().find(|device| device.active && device.address == Some(address))
}

fn is_tunnelling_secured(device: &ProjectDevice) -> bool {
    let security = device.ip.as_ref().and_then(|ip| ip.security.as_ref());

    security.is_some_and(|security| security.tunnelling == IpServiceSecurity::Secure)
}

/// Whether the server says it takes tunnelling only secured.
fn reports_secured_tunnelling(interface: &FoundInterface) -> bool {
    matches!(interface.access, InterfaceAccess::Ip { secured, .. } if secured.tunnelling)
}

impl UsableInterface {
    /// What opens a tunnel through the interface. A secured one takes its
    /// credentials from what the operator entered, or else from `keyring`: an
    /// ETS keyring, or the one the project's keys make.
    pub fn target(
        &self,
        project: &AuthoredProject,
        knowledge: &InterfaceKnowledge,
        keyring: Option<&Keyring>,
    ) -> Result<BusTarget, Refusal> {
        let InterfaceAccess::Ip { control, .. } = self.found.access else {
            return self.found.target().ok_or_else(|| Refusal::Connection("USB is not supported here".into()));
        };
        if !self.is_secured {
            return Ok(BusTarget::Ip(control));
        }

        if let Some(entered) = InterfaceKey::of(&self.found).and_then(|key| knowledge.credentials_of(key)) {
            return Ok(BusTarget::IpSecureTunnel(SecureTunnelTarget::new(control, entered.clone())));
        }

        // The interface's own address opens the tunnel as its management
        // user, on whichever tunnelling address it gives. The keys are filed
        // under the address the project has for it.
        let missing = |reason: String| Refusal::Credentials(reason);
        let keyring = keyring.ok_or_else(|| missing("no keyring, and the project holds no keys".into()))?;
        let address = match &self.device {
            Some(device) => project.devices.get(device).and_then(|device| device.address),
            None => self.found.individual_address,
        };
        let address = address.ok_or_else(|| missing("its address is not known".into()))?;

        SecureTunnelTarget::from_keyring(control, keyring, address)
            .map(BusTarget::IpSecureTunnel)
            .map_err(|error| missing(error.to_string()))
    }
}

/// The interface in one line: what it is, where, and how far from the devices.
impl std::fmt::Display for UsableInterface {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.device {
            Some(device) => write!(formatter, "`{device}`")?,
            None => formatter.write_str(&self.found.name)?,
        }

        let secure = if self.is_secured { "secure " } else { "" };
        match self.found.access {
            InterfaceAccess::Ip { control, .. } => write!(formatter, ", {secure}tunnel {control}")?,
            _ => formatter.write_str(", USB")?,
        }

        match self.couplers {
            Some(0) => formatter.write_str(", no coupler between"),
            Some(1) => formatter.write_str(", 1 coupler between"),
            Some(couplers) => write!(formatter, ", {couplers} couplers between"),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests;
