//! The interface the bus is reached through: what a search finds, and what
//! it takes to open one of the interfaces found.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;

use thiserror::Error;
use zweidraehte_client::cli::SecurityArgs;
use zweidraehte_client::security::Keyring;
use zweidraehte_client::{
    BusTarget, DeviceManagementTarget, FoundInterface, IndividualAddress, InterfaceAccess, IpSearch, LocalNetwork,
    SecureCredentials, SecureTunnelTarget, ask_server, local_networks, search_ip_on, search_usb,
};
use zweidraehte_commissioning::interface::{InterfaceKey, InterfaceKnowledge};
use zweidraehte_ets_files::keyring::{derive_ip_device_authentication_code, derive_ip_user_password_hash};
use zweidraehte_project::{ProjectStore, project_keyring};

use crate::error_message;

pub(crate) mod kept;
mod pinned;
mod routing;
pub(crate) mod usb;
mod watch;

pub use pinned::{EnteredServer, PinnedAccess, PinnedError, PinnedInterface, ServerProblem, ServerQuery};
pub use routing::{
    EnteredRouting, KeyChoice, RoutingError, RoutingKey, RoutingProblem, RoutingSelection, RoutingWarning,
    known_groups, routing_warnings,
};
pub use watch::{InterfaceWatch, ListedInterface, is_same_interface, reaches_a_bus};

/// How the interface an operation reaches the bus through is chosen.
#[derive(Debug, Clone, Default)]
pub enum InterfaceSelection {
    /// Searched for when an operation starts, for the devices it reaches:
    /// the interface of the project that is nearest to them. The operator is
    /// asked where the project knows none of those that were found.
    #[default]
    Automatic,
    /// The connection the program was started with, or one to a device itself.
    /// It is good for this session only.
    Fixed(BusTarget),
    /// An interface chosen by hand. It is looked up when an operation starts,
    /// and no other one takes its place.
    Pinned(PinnedInterface),
    /// KNXnet/IP routing. Its network and its key are looked up when an
    /// operation starts.
    Routing(RoutingSelection),
}

impl InterfaceSelection {
    /// Whether an operation may want to open `found`. One that is chosen when
    /// the operation starts may be any.
    pub fn may_use(&self, found: &FoundInterface) -> bool {
        let is_server =
            |server: SocketAddrV4| matches!(&found.access, InterfaceAccess::Ip { control, .. } if *control == server);

        match self {
            Self::Automatic => true,
            Self::Pinned(pinned) => pinned.is(found),
            Self::Fixed(BusTarget::Ip(server)) => is_server(*server),
            Self::Fixed(BusTarget::IpSecureTunnel(target)) => is_server(target.server),
            Self::Fixed(BusTarget::IpDeviceManagement(target)) => is_server(target.server()),
            // Which one that is shows only once it is opened.
            Self::Fixed(BusTarget::Usb(_)) => matches!(found.access, InterfaceAccess::Usb { .. }),
            Self::Fixed(_) | Self::Routing(_) => false,
        }
    }
}

impl InterfaceSelection {
    /// The selection in the operator's words.
    pub fn label(&self) -> String {
        match self {
            Self::Automatic => "automatic".into(),
            Self::Fixed(target) => target_label(target),
            Self::Pinned(pinned) => pinned.label(),
            Self::Routing(routing) => {
                let secure = if routing.key == RoutingKey::None { "" } else { "secure " };
                let network = routing.network.as_ref().map(|name| format!(" via {name}")).unwrap_or_default();
                format!("{secure}KNX/IP routing on {} as {}{network}", routing.group, routing.address)
            }
        }
    }
}

// ================================================================================
// Which networks to search
// ================================================================================

// A machine on a bench is often on several networks, and a KNXnet/IP server
// answers a search only on its own. The search therefore goes out on every
// IPv4 network that is up, unless the operator named the networks to search.
//
// A named network that is not there (a USB network adapter unplugged, a VPN
// down) stays in the operator's list and is not searched. It is searched
// again once it is back.

/// The networks to search and what the operator should know about the
/// choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchPlan {
    pub addresses: Vec<Ipv4Addr>,
    /// A server to ask besides, which a search may not reach.
    pub server: Option<SocketAddrV4>,
    /// Lines for the chooser: networks named but not there, and why
    /// nothing is searched where that is so.
    pub notes: Vec<String>,
}

/// The networks to search: those of `saved` that are present and up, or
/// every network that is up where nothing is saved.
pub fn plan(present: &[LocalNetwork], saved: Option<&[String]>) -> SearchPlan {
    let Some(saved) = saved else {
        let addresses = present.iter().filter(|network| network.up).map(|network| network.address).collect();

        return SearchPlan { addresses, server: None, notes: Vec::new() };
    };

    let mut addresses = Vec::new();
    let mut notes = Vec::new();

    for name in saved {
        match present.iter().find(|network| &network.name == name) {
            Some(network) if network.up => addresses.push(network.address),
            Some(_) => notes.push(format!("{name}: down, not searched")),
            None => notes.push(format!("{name}: not present, not searched (kept in the list)")),
        }
    }

    if addresses.is_empty() {
        notes.push("No chosen network is there to search".into());
    }

    SearchPlan { addresses, server: None, notes }
}

/// The networks to search on this machine now, as [`plan`] chooses them.
pub fn plan_here(saved: Option<&[String]>) -> SearchPlan {
    match local_networks() {
        Ok(present) => plan(&present, saved),
        Err(error) => {
            let notes = vec![format!("Listing this machine's networks: {error}")];

            SearchPlan { addresses: Vec::new(), server: None, notes }
        }
    }
}

// ================================================================================
// Searching
// ================================================================================

/// What a search for interfaces came back with: the interfaces found, and
/// what kept either search from running. A search that failed leaves the
/// other's findings standing.
#[derive(Debug, Default)]
pub struct InterfaceSearch {
    pub found: Vec<FoundInterface>,
    pub errors: Vec<String>,
}

/// Search for interfaces once. The plan's notes come back with what was found.
///
/// Nothing is opened and nothing reaches a bus: the search asks the
/// KNXnet/IP servers on the plan's networks who is there and lists the
/// machine's USB interfaces.
pub(crate) async fn search(plan: SearchPlan) -> InterfaceSearch {
    let ask = async {
        // One that cannot be sent to does not answer either.
        match plan.server {
            Some(server) => ask_server(server, IpSearch::new().wait).await.ok().flatten(),
            None => None,
        }
    };

    // None of them waits for the others.
    let (ip, usb, asked) = tokio::join!(search_ip_on(IpSearch::new(), &plan.addresses), search_usb(), ask);

    let mut search = InterfaceSearch { found: Vec::new(), errors: plan.notes };
    for (medium, result) in [("KNXnet/IP", ip), ("USB", usb)] {
        match result {
            Ok(found) => search.found.extend(found),
            Err(error) => search.errors.push(format!("{medium}: {error}")),
        }
    }

    // The answer to a search says more, where there is one.
    if let Some(asked) = asked
        && !search.found.iter().any(|found| is_same_interface(found, &asked))
    {
        search.found.push(asked);
    }

    search
}

/// One found interface as a line of the chooser: its name, its address
/// and medium where it says them, and how it is reached.
pub fn interface_label(interface: &FoundInterface) -> String {
    let access = match &interface.access {
        InterfaceAccess::Ip { control, tunnelling, routing, device_management, secured } => {
            // A secured service takes credentials, so it is named as such:
            // a plain connection to it goes unanswered.
            let secure = |is_secured: bool| if is_secured { "secure " } else { "" };
            let access = match (tunnelling, routing) {
                (true, _) => format!("KNX/IP {}tunnel {control}", secure(secured.tunnelling)),
                (false, Some(group)) => {
                    format!("KNX/IP {}router {control}, routes on {group}", secure(secured.routing))
                }
                (false, None) => format!("KNX/IP {control}, no bus access"),
            };

            // A device a load can run over directly.
            if device_management.is_some_and(|version| version >= 2) {
                format!("{access}, {}device management", secure(secured.device_management))
            } else {
                access
            }
        }
        InterfaceAccess::Usb { vendor_id, product_id, .. } => format!("USB {vendor_id:04X}:{product_id:04X}"),
        _ => "unknown".to_owned(),
    };

    let name = if interface.name.is_empty() { "(unnamed)" } else { interface.name.as_str() };

    let address = interface.individual_address.map(|address| format!(" {address}")).unwrap_or_default();
    let medium = interface.medium.map(|medium| format!(" {medium:?}")).unwrap_or_default();
    let tunnels = interface.tunnels.map(|tunnels| format!(", {} of {} tunnels free", tunnels.free, tunnels.total));
    format!("{name}{address}{medium} — {access}{}", tunnels.unwrap_or_default())
}

/// The interface in use, as the chooser names it. Written out and not
/// printed from the target: a secure tunnel's target holds its password.
pub fn target_label(target: &BusTarget) -> String {
    match target {
        BusTarget::Ip(server) => format!("KNX/IP tunnel {server}"),
        BusTarget::IpRouting(routing) => format!("KNX/IP routing on {} as {}", routing.group, routing.address),
        BusTarget::IpSecureTunnel(tunnel) => format!("secure KNX/IP tunnel {}", tunnel.server),
        BusTarget::IpDeviceManagement(DeviceManagementTarget::Secure(target)) => {
            format!("secure KNX/IP device management {}", target.server)
        }
        BusTarget::IpDeviceManagement(target) => format!("KNX/IP device management {}", target.server()),
        BusTarget::Usb(_) => "USB interface".to_owned(),
        _ => "interface".to_owned(),
    }
}

// ================================================================================
// Opening a found interface
// ================================================================================

/// Why an interface a search found cannot be used.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum InterfaceError {
    /// A router that offers no tunnel takes part in the routing only as a
    /// KNX device, with an individual address of the operator's choice.
    #[error("This interface only supports routing")]
    RoutingOnly,

    #[error("This interface requires secure tunnelling: {0}")]
    SecureTunnel(String),

    #[error("This interface does not support programming over device management")]
    NoDeviceManagement,

    #[error("This interface requires secure device management: {0}")]
    SecureManagement(String),

    #[error("This interface could not be remembered: {0}")]
    NotRemembered(String),
}

/// What the operator enters to get into a secured interface.
#[derive(Clone, Default)]
pub struct EnteredCredentials {
    /// 1 is the user that manages the interface; the others only use tunnels.
    pub user: String,
    pub password: String,
    /// The code the interface proves with who it is. It may be left out, and
    /// then nothing tells the interface from another that pretends to be it.
    pub authentication_code: String,
}

/// Why something entered is no credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum CredentialProblem {
    #[error("the user ID must be a number from 1 to 127")]
    User,
    #[error("a password is required")]
    Password,
}

impl EnteredCredentials {
    pub fn check(&self) -> Result<SecureCredentials, CredentialProblem> {
        let user_id = self.user.trim().parse().ok().filter(|user| (1..=127).contains(user));
        let user_id = user_id.ok_or(CredentialProblem::User)?;
        if self.password.is_empty() {
            return Err(CredentialProblem::Password);
        }

        // Neither is trimmed: a blank may be part of it.
        let code = Some(self.authentication_code.as_str()).filter(|code| !code.is_empty());

        Ok(SecureCredentials {
            user_id,
            password_hash: derive_ip_user_password_hash(&self.password),
            device_authentication_code: code.map(derive_ip_device_authentication_code),
        })
    }
}

/// Where the passwords of secured interfaces come from: what the operator
/// entered, else the keyring of `security` where it names one, else the
/// project's own keys.
#[derive(Clone, Copy)]
pub struct Credentials<'a> {
    pub security: &'a SecurityArgs,
    pub project_path: Option<&'a Path>,
    pub knowledge: &'a InterfaceKnowledge,
}

impl Credentials<'_> {
    fn keyring(&self) -> Result<Keyring, String> {
        if self.security.keyring_path().is_some() {
            let keyring = self.security.load_keyring().map_err(|error| error_message(&error))?;

            return keyring.ok_or_else(|| "no keyring holds its password".into());
        }

        let path = self.project_path.ok_or("no project is open")?;
        let store = ProjectStore::open(path).map_err(|error| error_message(&error))?;

        project_keyring(&store).map_err(|error| error_message(&error))
    }

    /// The secure connection `connect` makes to the interface found.
    fn secure<E: std::fmt::Display>(
        &self,
        found: &FoundInterface,
        connect: impl FnOnce(&Keyring, IndividualAddress) -> Result<SecureTunnelTarget, E>,
    ) -> Result<SecureTunnelTarget, String> {
        let address = found.individual_address.ok_or("the interface did not say its address")?;

        connect(&self.keyring()?, address).map_err(|error| error.to_string())
    }
}

/// The interface found, as what operations reach the bus through.
pub fn target_for(found: &FoundInterface, credentials: Credentials<'_>) -> Result<BusTarget, InterfaceError> {
    // A server that takes only secure tunnels does not answer a plain one:
    // it is opened as its management user, with the password the keyring or
    // the project holds for it.
    if let InterfaceAccess::Ip { control, tunnelling: true, secured, .. } = &found.access
        && secured.tunnelling
    {
        let key = InterfaceKey::of(found);
        if let Some(entered) = key.and_then(|key| credentials.knowledge.credentials_of(&key)) {
            return Ok(BusTarget::IpSecureTunnel(SecureTunnelTarget::new(*control, entered.clone())));
        }

        return credentials
            .secure(found, |keyring, address| SecureTunnelTarget::from_keyring(*control, keyring, address))
            .map(BusTarget::IpSecureTunnel)
            .map_err(InterfaceError::SecureTunnel);
    }

    found.target().ok_or(InterfaceError::RoutingOnly)
}

/// The KNXnet/IP device found, itself, over a device management
/// connection: it is then the only device there. Secured with its
/// management password where one is known.
pub fn direct_target_for(found: &FoundInterface, credentials: Credentials<'_>) -> Result<BusTarget, InterfaceError> {
    let (server, secured) = match &found.access {
        InterfaceAccess::Ip { control, device_management: Some(version), secured, .. } if *version >= 2 => {
            (*control, secured.device_management)
        }
        _ => return Err(InterfaceError::NoDeviceManagement),
    };

    let secure = credentials
        .secure(found, |keyring, address| SecureTunnelTarget::device_management_from_keyring(server, keyring, address));

    // A device that does not secure its management is still reached securely
    // where its password is known. Without one, the plain connection is no
    // reason to refuse; a secured device cannot be reached without it.
    let target = match (secure, secured) {
        (Ok(secure), _) => DeviceManagementTarget::Secure(secure),
        (Err(_), false) => DeviceManagementTarget::Plain(server),
        (Err(error), true) => return Err(InterfaceError::SecureManagement(error)),
    };

    Ok(BusTarget::IpDeviceManagement(target))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddrV4;

    use zweidraehte_client::{BusMedium, TunnelCount};

    use super::*;

    fn network(name: &str, address: [u8; 4], up: bool) -> LocalNetwork {
        LocalNetwork::new(name, Ipv4Addr::from(address), up, name == "lo")
    }

    #[test]
    fn a_named_network_that_is_gone_is_said_and_not_searched() {
        let present = [
            network("lo", [127, 0, 0, 1], true),
            network("eth0", [192, 168, 105, 2], true),
            network("eth1", [10, 0, 0, 2], false),
        ];

        // Without a list, every network that is up.
        let every = plan(&present, None);
        assert_eq!(every.addresses, [Ipv4Addr::new(127, 0, 0, 1), Ipv4Addr::new(192, 168, 105, 2)]);
        assert!(every.notes.is_empty());

        let named = plan(&present, Some(&["eth0".to_owned(), "wlan0".to_owned()]));
        assert_eq!(named.addresses, [Ipv4Addr::new(192, 168, 105, 2)]);
        assert_eq!(named.notes, ["wlan0: not present, not searched (kept in the list)"]);

        let gone = plan(&present, Some(&["wlan0".to_owned()]));
        assert!(gone.addresses.is_empty(), "nothing is searched while no named network is there");
        assert_eq!(gone.notes.len(), 2);
    }

    #[test]
    fn credentials_are_checked_before_they_are_used() {
        let entered = |user: &str, password: &str, code: &str| EnteredCredentials {
            user: user.into(),
            password: password.into(),
            authentication_code: code.into(),
        };

        for user in ["", "0", "128", "admin"] {
            assert_eq!(entered(user, "secret", "").check(), Err(CredentialProblem::User), "{user}");
        }
        assert_eq!(entered("2", "", "code").check(), Err(CredentialProblem::Password));

        let without_code = entered(" 2 ", "secret", "").check().expect("they are complete");
        assert_eq!((without_code.user_id, without_code.device_authentication_code), (2, None));
        assert!(
            entered("1", "secret", "code").check().expect("they are complete").device_authentication_code.is_some()
        );
    }

    #[test]
    fn an_interface_is_named_by_what_the_search_told() {
        let control = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 20), 3671);
        assert_eq!(target_label(&BusTarget::Ip(control)), "KNX/IP tunnel 192.168.1.20:3671");

        // A server says its address and medium; a USB interface says
        // neither before it is opened.
        let mut tunnel = FoundInterface::new("Line 1", InterfaceAccess::Ip {
            control,
            tunnelling: true,
            routing: None,
            device_management: None,
            secured: Default::default(),
        });
        tunnel.individual_address = Some(IndividualAddress::new(1, 1, 0));
        tunnel.medium = Some(BusMedium::Tp1);

        assert_eq!(interface_label(&tunnel), "Line 1 1.1.0 Tp1 — KNX/IP tunnel 192.168.1.20:3671");

        tunnel.tunnels = Some(TunnelCount::new(3, 4));
        assert_eq!(interface_label(&tunnel), "Line 1 1.1.0 Tp1 — KNX/IP tunnel 192.168.1.20:3671, 3 of 4 tunnels free");

        let usb = FoundInterface::new("", InterfaceAccess::Usb {
            vendor_id: 0x147B,
            product_id: 0x5120,
            path: "/sys/hidraw3".into(),
        });
        assert_eq!(interface_label(&usb), "(unnamed) — USB 147B:5120");

        let router = FoundInterface::new("Router", InterfaceAccess::Ip {
            control,
            tunnelling: false,
            routing: Some(Ipv4Addr::new(224, 0, 23, 12)),
            device_management: None,
            secured: Default::default(),
        });

        assert_eq!(interface_label(&router), "Router — KNX/IP router 192.168.1.20:3671, routes on 224.0.23.12");
        assert!(router.target().is_none());

        // A device a load can run over directly says so, and is named as
        // such once chosen.
        let managed = FoundInterface::new("IP router", InterfaceAccess::Ip {
            control,
            tunnelling: true,
            routing: None,
            device_management: Some(2),
            secured: Default::default(),
        });

        assert_eq!(interface_label(&managed), "IP router — KNX/IP tunnel 192.168.1.20:3671, device management");

        let direct = managed.device_management_target().expect("a device management target");
        assert_eq!(target_label(&direct), "KNX/IP device management 192.168.1.20:3671");
    }
}
