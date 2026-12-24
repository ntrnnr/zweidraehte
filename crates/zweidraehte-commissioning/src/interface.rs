//! Choosing the interface a project device is reached through.
//!
//! A tool that is not told which interface to use picks one from what a
//! KNXnet/IP search found. The project says where each of its interfaces
//! sits in the topology and how its tunnelling is secured; the search
//! says which of them answer, and where. Matched by serial number, the two
//! give the interfaces the tool can open and the coupler path from each to
//! the device to be reached.
//!
//! The rule, in order of preference:
//!
//! 1. The device itself, where it is one of the KNXnet/IP servers found:
//!    a tunnel through it reaches its own management, as the management
//!    user where its tunnelling is secured.
//! 2. The project interface with the fewest couplers between it and the
//!    device, tunnelled into securely where its tunnelling is secured.
//! 3. A server the project does not know, plainly, and only where its own
//!    individual address puts it on the device's line or a line above.
//!    One that secures its tunnelling is passed over: nothing gives its
//!    credentials.
//!
//! An interface's tunnelling is secured where the project secures it or
//! where the server says so in its answer to the search. A server answers
//! no plain tunnel to a secured service, so its own word wins over a
//! project that has not caught up with it.
//!
//! A server found more than once (on several networks) is the same
//! candidate; the first of its answers is taken.
// TODO: KNX USB interfaces, which the search lists without saying where
// they are connected.

use thiserror::Error;
use zweidraehte_client::security::Keyring;
use zweidraehte_client::{BusTarget, FoundInterface, InterfaceAccess, SecureTunnelTarget};
use zweidraehte_project::{AuthoredProject, IpServiceSecurity, ProjectDeviceId, SegmentRef};

/// The interface chosen for a device, and how it is opened.
#[derive(Debug, Clone)]
pub struct InterfaceChoice {
    pub target: BusTarget,
    pub interface: ChosenInterface,
}

/// What the chosen interface is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChosenInterface {
    /// A device of the project, reached at `server`.
    Project { device: ProjectDeviceId, server: std::net::SocketAddrV4, secure: bool },
    /// A KNXnet/IP server the project does not know, by the name it gives
    /// itself.
    Found { name: String, server: std::net::SocketAddrV4 },
}

impl std::fmt::Display for ChosenInterface {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Project { device, server, secure: true } => write!(formatter, "`{device}`, secure tunnel {server}"),
            Self::Project { device, server, secure: false } => write!(formatter, "`{device}`, tunnel {server}"),
            Self::Found { name, server } => write!(formatter, "{name}, tunnel {server}"),
        }
    }
}

/// Why no interface was chosen.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum InterfaceChoiceError {
    #[error("the project has no device `{0}`")]
    UnknownDevice(ProjectDeviceId),
    #[error("`{0}` is on no line yet")]
    NoLine(ProjectDeviceId),
    #[error("no interface found reaches `{0}`; choose one")]
    NoInterface(ProjectDeviceId),
    #[error("`{interface}` secures its tunnelling, but its credentials are missing: {reason}")]
    Credentials { interface: ProjectDeviceId, reason: String },
    #[error("the devices need different interfaces ({0}); program them one interface at a time")]
    Mixed(String),
}

/// One KNXnet/IP server a tunnel can be opened to, and where it is.
struct Candidate<'a> {
    found: &'a FoundInterface,
    server: std::net::SocketAddrV4,
    /// The project device the server is, by its serial number.
    device: Option<&'a ProjectDeviceId>,
    segment: SegmentRef,
}

/// Choose the interface that reaches `device`, from what a search `found`.
/// A secured tunnel takes its credentials from `keyring`: an ETS keyring,
/// or the one the project's keys make.
pub fn choose_interface(
    project: &AuthoredProject,
    device: &ProjectDeviceId,
    found: &[FoundInterface],
    keyring: Option<&Keyring>,
) -> Result<InterfaceChoice, InterfaceChoiceError> {
    let target = project.devices.get(device).ok_or_else(|| InterfaceChoiceError::UnknownDevice(device.clone()))?;
    let destination = target.place.ok_or_else(|| InterfaceChoiceError::NoLine(device.clone()))?;

    // ========================================================================
    // Candidates: the tunnelling servers found, placed in the topology
    // ========================================================================

    let mut candidates: Vec<Candidate<'_>> = Vec::new();

    for interface in found {
        let InterfaceAccess::Ip { control, tunnelling: true, .. } = interface.access else { continue };

        if candidates.iter().any(|candidate| candidate.server == control) {
            continue;
        }

        // A project device is known by its serial number; its segment is
        // the project's. Any other server is placed by the address it
        // reports, on its line or the nearest line above that the project
        // declares.
        let project_device = interface
            .serial_number
            .and_then(|serial| project.devices.values().find(|device| device.active && device.serial == Some(serial)));

        let segment = match project_device {
            Some(device) => device.place,
            None if reports_secured_tunnelling(interface) => None,
            None => interface
                .individual_address
                .and_then(|address| project.segments_at(address).candidates.first().copied()),
        };
        let Some(segment) = segment else { continue };

        candidates.push(Candidate {
            found: interface,
            server: control,
            device: project_device.map(|device| &device.id),
            segment,
        });
    }

    // ========================================================================
    // Ranking: the device itself, then project interfaces by couplers, then
    // servers the project does not know
    // ========================================================================

    let rank = |candidate: &Candidate<'_>| -> Option<(u8, usize)> {
        match candidate.device {
            Some(interface) if interface == device => Some((0, 0)),
            Some(_) => Some((1, project.route(candidate.segment, destination).len())),
            // A server the project does not know reaches the device only
            // from the device's line or above it.
            None if project.is_within(destination, candidate.segment) => {
                Some((2, project.route(candidate.segment, destination).len()))
            }
            None => None,
        }
    };

    let best = candidates
        .iter()
        .enumerate()
        .filter_map(|(order, candidate)| rank(candidate).map(|rank| (rank, order, candidate)))
        .min_by_key(|(rank, order, _)| (*rank, *order))
        .map(|(_, _, candidate)| candidate)
        .ok_or_else(|| InterfaceChoiceError::NoInterface(device.clone()))?;

    // ========================================================================
    // Opening: securely where the project secures the interface's tunnelling
    // ========================================================================

    let Some(interface) = best.device else {
        return Ok(InterfaceChoice {
            target: BusTarget::Ip(best.server),
            interface: ChosenInterface::Found { name: best.found.name.clone(), server: best.server },
        });
    };

    let project_interface = &project.devices[interface];
    let secure = reports_secured_tunnelling(best.found)
        || project_interface
            .ip
            .as_ref()
            .and_then(|ip| ip.security.as_ref())
            .is_some_and(|security| security.tunnelling == IpServiceSecurity::Secure);

    let target = if secure {
        // The interface's own address opens the tunnel as its management
        // user, on whichever tunnelling address it gives.
        let credentials = || InterfaceChoiceError::Credentials {
            interface: interface.clone(),
            reason: "no keyring, and the project holds no keys".into(),
        };
        let keyring = keyring.ok_or_else(credentials)?;
        let refused = |reason| InterfaceChoiceError::Credentials { interface: interface.clone(), reason };
        let address = project_interface.address.ok_or_else(|| refused("it has no address in the project".into()))?;
        let tunnel = SecureTunnelTarget::from_keyring(best.server, keyring, address)
            .map_err(|error| refused(error.to_string()))?;

        BusTarget::IpSecureTunnel(tunnel)
    } else {
        BusTarget::Ip(best.server)
    };

    Ok(InterfaceChoice {
        target,
        interface: ChosenInterface::Project { device: interface.clone(), server: best.server, secure },
    })
}

/// Whether the server says it takes tunnelling only secured.
fn reports_secured_tunnelling(interface: &FoundInterface) -> bool {
    matches!(interface.access, InterfaceAccess::Ip { secured, .. } if secured.tunnelling)
}

/// Choose one interface that reaches every one of `devices`. Devices that
/// need different interfaces are refused, naming each choice.
// TODO: run such a batch as one group per interface instead.
pub fn choose_batch_interface(
    project: &AuthoredProject,
    devices: &[ProjectDeviceId],
    found: &[FoundInterface],
    keyring: Option<&Keyring>,
) -> Result<InterfaceChoice, InterfaceChoiceError> {
    let choices = devices
        .iter()
        .map(|device| choose_interface(project, device, found, keyring).map(|choice| (device, choice)))
        .collect::<Result<Vec<_>, _>>()?;

    let Some((_, first)) = choices.first() else { return Err(InterfaceChoiceError::Mixed("no device".into())) };

    if choices.iter().all(|(_, choice)| choice.interface == first.interface) {
        return Ok(first.clone());
    }

    let named: Vec<_> =
        choices.iter().map(|(device, choice)| format!("`{device}` through {}", choice.interface)).collect();

    Err(InterfaceChoiceError::Mixed(named.join(", ")))
}

#[cfg(test)]
mod tests;
