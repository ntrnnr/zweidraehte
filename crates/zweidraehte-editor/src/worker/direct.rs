//! Getting to a KNX IP device over a connection to itself.
//!
//! A KNXnet/IP device that offers device management version 2 takes a whole
//! load over it (03/08/03 §2.6). No interface is needed then, and no coupler
//! is on the way, so an operation tries this first, whichever interface was
//! chosen:
//!
//! ```text
//! a device with an IP side
//!   ├─ serial number known ──> the server with that number
//!   └─ not known, and the load gives the address
//!        └──────────────────> the one server in programming mode
//!              │
//!              ├─ reachable ──> connection to the device itself
//!              └─ otherwise ──> the chosen interface, and the reason is said
//! ```
//!
//! The connection carries nothing to the bus, so what has to be sent there
//! keeps an operation off it.
//
// TODO: a device whose IP configuration changes is waited for at the endpoint
// it had, and with the security it had. A load that restarts the device before
// its end loses it then. Searching for its serial number again would find it.

use thiserror::Error;
use zweidraehte_client::security::Keyring;
use zweidraehte_client::{
    BusTarget, DeviceManagementTarget, FoundInterface, IndividualAddress, InterfaceAccess, SecureTunnelTarget,
};
use zweidraehte_commissioning::interface::{InterfaceKey, InterfaceKnowledge, project_device};
use zweidraehte_commissioning::{PlannedProjectDevice, ProjectTask, has_ip_side};
use zweidraehte_project::{AuthoredProject, LoadedKeyRecord, Medium, ProjectDeviceId};

use super::{OperationRequest, ProgrammingOperation, UnloadScope};

/// The user that manages a KNXnet/IP device (03/08/09 §2.3.1.4).
const MANAGEMENT_USER: u8 = 1;

/// Whether an operation reaches its KNX IP device over a connection to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectAccess {
    pub device: ProjectDeviceId,
    /// Why the operation goes through an interface instead. `None` where it
    /// does not.
    pub refusal: Option<NotDirect>,
}

/// Why a KNX IP device is not reached over a connection to itself.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum NotDirect {
    #[error("the project does not know its serial number")]
    NoSerialNumber,
    #[error("it does not answer on the searched networks")]
    NotFound,
    #[error("its serial number is not known, and no KNX IP device is in programming mode")]
    NotInProgrammingMode,
    #[error("its serial number is not known, and {0} KNX IP devices are in programming mode")]
    SeveralInProgrammingMode(usize),
    #[error("the KNX IP device in programming mode is `{0}`")]
    OtherDevice(ProjectDeviceId),
    #[error("it offers no device management that takes a load")]
    NoDeviceManagement,
    #[error("it has the address {0}, and this operation gives it no other")]
    OtherAddress(IndividualAddress),
    /// A device in Security Mode takes an address only over the bus: its local
    /// management may not write it (AN203 §2.2.1).
    // TODO: write it through the secured transport layer instead.
    #[error("it has the address {0}, and is secured, so that only the bus gives it another")]
    SecuredAddress(IndividualAddress),
    #[error("its address is taken from it over the bus")]
    UnloadsAddress,
    #[error("it secures its management, and its password is missing: {0}")]
    Credentials(String),
    #[error("it could not be connected to: {0}")]
    Connection(String),
}

/// A device of an operation, which may be reached directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DirectDevice {
    pub id: ProjectDeviceId,
    serial: Option<[u8; 6]>,
    address: IndividualAddress,
    /// The operation gives the device its address.
    gives_address: bool,
    unloads_address: bool,
    /// The project left it with a key.
    is_secured: bool,
}

impl DirectDevice {
    /// The device of `planned`, if a direct connection to it is thinkable at
    /// all: it has an IP side, and is not the one that answers at an address
    /// the operator named.
    pub fn of(planned: &PlannedProjectDevice, project: &AuthoredProject) -> Option<Self> {
        let product = planned.device().product();
        let medium = project.devices.get(planned.id())?.medium.unwrap_or(Medium::Tp1);
        if planned.current_address().is_some()
            || !has_ip_side(medium, product.mask_version_id(), product.hardware_ip_enabled())
        {
            return None;
        }

        let is_unload = matches!(planned.task(), ProjectTask::Unload(_));

        Some(Self {
            id: planned.id().clone(),
            serial: planned.serial_number().filter(|serial| *serial != [0; 6]),
            address: planned.device().individual_address(),
            gives_address: planned.mutates_address() && !is_unload,
            unloads_address: planned.mutates_address() && is_unload,
            is_secured: planned.record().is_some_and(|record| matches!(record.loaded_key, LoadedKeyRecord::Key { .. })),
        })
    }

    /// What rules a direct connection out before anything is searched for.
    pub fn ruled_out(&self) -> Option<NotDirect> {
        if self.unloads_address {
            Some(NotDirect::UnloadsAddress)
        } else if self.serial.is_none() && !self.gives_address {
            Some(NotDirect::NoSerialNumber)
        } else {
            None
        }
    }

    /// The device among the interfaces `found`. It is there once for every
    /// network it was found on.
    fn select<'f>(
        &self,
        project: &AuthoredProject,
        found: &'f [FoundInterface],
    ) -> Result<Vec<&'f FoundInterface>, NotDirect> {
        let mut servers: Vec<_> =
            found.iter().filter(|found| matches!(found.access, InterfaceAccess::Ip { .. })).collect();

        match self.serial {
            Some(serial) => {
                servers.retain(|server| server.serial_number == Some(serial));
                if servers.is_empty() {
                    return Err(NotDirect::NotFound);
                }
            }
            // As on the bus, the button says which device is meant, and it is
            // only clear while it was pressed on one.
            None => {
                servers.retain(|server| server.in_programming_mode);

                let mut pressed: Vec<_> = servers.iter().map(|server| InterfaceKey::of(server)).collect();
                pressed.sort_by_key(|key| format!("{key:?}"));
                pressed.dedup();
                match pressed.len() {
                    0 => return Err(NotDirect::NotInProgrammingMode),
                    1 => {}
                    several => return Err(NotDirect::SeveralInProgrammingMode(several)),
                }

                if let Some(other) = project_device(project, servers[0]) {
                    return Err(NotDirect::OtherDevice(other.id.clone()));
                }
            }
        }

        servers.retain(|server| {
            matches!(server.access, InterfaceAccess::Ip { device_management: Some(version), .. } if version >= 2)
        });
        let Some(server) = servers.first() else { return Err(NotDirect::NoDeviceManagement) };

        match server.individual_address {
            Some(reported) if reported != self.address && !self.gives_address => Err(NotDirect::OtherAddress(reported)),
            Some(reported) if reported != self.address && self.is_secured => Err(NotDirect::SecuredAddress(reported)),
            _ => Ok(servers),
        }
    }

    /// What opens a connection to `server`, the best one first.
    fn targets(
        &self,
        server: &FoundInterface,
        knowledge: &InterfaceKnowledge,
        keyring: Option<&Keyring>,
    ) -> Result<Vec<DeviceManagementTarget>, NotDirect> {
        let InterfaceAccess::Ip { control, secured, .. } = server.access else {
            return Err(NotDirect::NoDeviceManagement);
        };

        let entered = InterfaceKey::of(server)
            .and_then(|key| knowledge.credentials_of(&key))
            .filter(|credentials| credentials.user_id == MANAGEMENT_USER);
        let secure = match (entered, keyring) {
            (Some(entered), _) => Ok(SecureTunnelTarget::device_management(
                control,
                entered.password_hash,
                entered.device_authentication_code,
            )),
            (None, Some(keyring)) => SecureTunnelTarget::device_management_from_keyring(control, keyring, self.address)
                .map_err(|error| error.to_string()),
            (None, None) => Err("no keyring, and the project holds no keys".to_owned()),
        };

        // A device that does not secure its management yet may not have the
        // password of the project either, and takes a plain connection.
        let plain = DeviceManagementTarget::Plain(control);
        match (secure, secured.device_management) {
            (Ok(secure), true) => Ok(vec![DeviceManagementTarget::Secure(secure)]),
            (Ok(secure), false) => Ok(vec![DeviceManagementTarget::Secure(secure), plain]),
            (Err(_), false) => Ok(vec![plain]),
            (Err(reason), true) => Err(NotDirect::Credentials(reason)),
        }
    }

    /// What opens a connection to the device, which `connect` got through to.
    /// It returns the serial number that the device gives itself there.
    pub async fn target(
        &self,
        project: &AuthoredProject,
        found: &[FoundInterface],
        knowledge: &InterfaceKnowledge,
        keyring: Option<&Keyring>,
        connect: impl AsyncFn(&BusTarget) -> Result<Option<[u8; 6]>, String>,
    ) -> Result<BusTarget, NotDirect> {
        let mut refusal = NotDirect::NotFound;

        for server in self.select(project, found)? {
            for target in self.targets(server, knowledge, keyring)? {
                let target = BusTarget::IpDeviceManagement(target);

                match connect(&target).await {
                    // Addresses are given out anew on a network, so the search
                    // alone does not prove who answers there now.
                    Ok(serial) if serial == server.serial_number => return Ok(target),
                    Ok(_) => refusal = NotDirect::Connection("another device answers at its IP address".to_owned()),
                    Err(error) => refusal = NotDirect::Connection(error),
                }
            }
        }

        Err(refusal)
    }
}

/// Whether `request`, which is still queued, is sure to need an interface. The
/// device is not planned yet, so this only says no where a direct connection is
/// likely; if it fails after all, the operation asks when it is its turn.
pub(super) fn needs_interface(
    request: &OperationRequest,
    project: &AuthoredProject,
    found: &[FoundInterface],
) -> Option<ProjectDeviceId> {
    let device = project.devices.get(request.device()?)?;
    // One on no line has no place to look for an interface from.
    device.place?;

    let is_kept_on_the_bus = matches!(
        request,
        OperationRequest::Unload { scope: UnloadScope::All, .. }
            | OperationRequest::Program { operation: ProgrammingOperation::OverwriteIndividualAddress, .. }
    );
    let is_likely_direct = match device.serial {
        Some(serial) => found.iter().any(|server| {
            server.serial_number == Some(serial)
                && matches!(server.access, InterfaceAccess::Ip { device_management: Some(version), .. } if version >= 2)
        }),
        // Its programming button decides, which is pressed for its own turn.
        None => device.ip.is_some() || device.medium == Some(Medium::Ip),
    };

    (is_kept_on_the_bus || !is_likely_direct).then(|| device.id.clone())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::net::{Ipv4Addr, SocketAddrV4};

    use zweidraehte_client::SecureCredentials;

    use super::*;

    const SERIAL: [u8; 6] = [0x00, 0x83, 0, 0, 0, 1];
    const OTHER: [u8; 6] = [0x00, 0x83, 0, 0, 0, 2];
    const FACTORY: IndividualAddress = IndividualAddress::new(15, 15, 255);

    fn project() -> AuthoredProject {
        const PRODUCT: &str = r#"product package:"sha256:0000000000000000000000000000000000000000000000000000000000000000" catalog_item "x""#;

        AuthoredProject::parse(format!(
            r#"area 1 bench {{
    line 1 floor {{
        medium tp1
        device router {{ {PRODUCT} address 1.1.0 serial "0083:00000001" routing filter }}
        device spare {{ {PRODUCT} address 1.1.2 serial "0083:00000002" }}
    }}
}}"#
        ))
        .expect("the project parses")
    }

    fn device() -> DirectDevice {
        DirectDevice {
            id: ProjectDeviceId::new("router").expect("literal is an identifier"),
            serial: Some(SERIAL),
            address: IndividualAddress::new(1, 1, 0),
            gives_address: false,
            unloads_address: false,
            is_secured: false,
        }
    }

    /// A server at 192.0.2.`last` that says it is `serial`.
    fn server(last: u8, serial: [u8; 6]) -> FoundInterface {
        let access = InterfaceAccess::Ip {
            control: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, last), 3671),
            tunnelling: false,
            routing: None,
            device_management: Some(2),
            secured: Default::default(),
        };
        let mut found = FoundInterface::new("server", access);
        found.individual_address = Some(IndividualAddress::new(1, 1, 0));
        found.serial_number = Some(serial);

        found
    }

    fn pressed(last: u8, serial: [u8; 6]) -> FoundInterface {
        let mut found = server(last, serial);
        found.individual_address = Some(FACTORY);
        found.in_programming_mode = true;

        found
    }

    fn secured(mut found: FoundInterface) -> FoundInterface {
        if let InterfaceAccess::Ip { secured, .. } = &mut found.access {
            secured.device_management = true;
        }

        found
    }

    /// Reach `device` among `found`, where `answers` tells who answers at the
    /// last octet of an address. Returns what was tried with it: the octet,
    /// and whether the connection was a secure one.
    fn reach(
        device: &DirectDevice,
        found: &[FoundInterface],
        knowledge: &InterfaceKnowledge,
        answers: impl Fn(u8, bool) -> Result<[u8; 6], String>,
    ) -> (Result<(), NotDirect>, Vec<(u8, bool)>) {
        let tried = RefCell::new(Vec::new());
        let connect = async |target: &BusTarget| {
            let BusTarget::IpDeviceManagement(target) = target else { panic!("device management, not {target:?}") };
            let attempt = (target.server().ip().octets()[3], matches!(target, DeviceManagementTarget::Secure(_)));
            tried.borrow_mut().push(attempt);

            answers(attempt.0, attempt.1).map(Some)
        };

        let runtime = tokio::runtime::Builder::new_current_thread().build().expect("a runtime for the test");
        let project = project();
        let result = runtime.block_on(device.target(&project, found, knowledge, None, connect));

        (result.map(|_| ()), tried.into_inner())
    }

    #[test]
    fn a_device_is_found_by_its_serial_number_alone() {
        let nobody = InterfaceKnowledge::default();
        let found = [server(9, OTHER), server(1, SERIAL), server(2, SERIAL)];

        // Found on two networks, it is reached on the one that works.
        let answers = |last, _| if last == 2 { Ok(SERIAL) } else { Err("no route".to_owned()) };
        assert_eq!(reach(&device(), &found, &nobody, answers), (Ok(()), vec![(1, false), (2, false)]));

        let (result, tried) = reach(&device(), &found[..1], &nobody, |_, _| Ok(SERIAL));
        assert_eq!((result, tried.len()), (Err(NotDirect::NotFound), 0), "the address of the device is no proof");

        // Another device took over the IP address since the search.
        let (result, _) = reach(&device(), &found[1..2], &nobody, |_, _| Ok(OTHER));
        assert!(matches!(result, Err(NotDirect::Connection(_))), "{result:?}");
    }

    #[test]
    fn another_address_needs_an_operation_that_gives_it() {
        let nobody = InterfaceKnowledge::default();
        let mut moved = server(1, SERIAL);
        moved.individual_address = Some(FACTORY);
        let found = [moved];
        let result_of = |device: &DirectDevice| reach(device, &found, &nobody, |_, _| Ok(SERIAL)).0;

        assert_eq!(result_of(&device()), Err(NotDirect::OtherAddress(FACTORY)));

        let giving = DirectDevice { gives_address: true, ..device() };
        assert_eq!(result_of(&giving), Ok(()));
        assert_eq!(
            result_of(&DirectDevice { is_secured: true, ..giving }),
            Err(NotDirect::SecuredAddress(FACTORY)),
            "Security Mode locks the address against local management"
        );
    }

    #[test]
    fn a_device_without_a_serial_number_is_the_one_whose_button_was_pressed() {
        const NEW: [u8; 6] = [0x00, 0x83, 0, 0, 0, 7];

        let nobody = InterfaceKnowledge::default();
        let unknown = DirectDevice { serial: None, gives_address: true, ..device() };
        let result_of = |found: &[FoundInterface]| reach(&unknown, found, &nobody, |_, _| Ok(NEW)).0;

        assert_eq!(result_of(&[server(1, NEW)]), Err(NotDirect::NotInProgrammingMode));
        assert_eq!(result_of(&[server(1, SERIAL), pressed(3, NEW)]), Ok(()));
        assert_eq!(result_of(&[pressed(3, NEW), pressed(4, NEW)]), Ok(()), "one device on two networks");
        assert_eq!(
            result_of(&[pressed(3, NEW), pressed(5, [0x00, 0xC5, 0, 0, 0, 1])]),
            Err(NotDirect::SeveralInProgrammingMode(2))
        );

        let spare = ProjectDeviceId::new("spare").expect("literal is an identifier");
        assert_eq!(result_of(&[pressed(3, OTHER)]), Err(NotDirect::OtherDevice(spare)));
    }

    #[test]
    fn a_queue_needs_an_interface_where_a_device_is_not_likely_reached_directly() {
        let project = project();
        let found = [server(1, SERIAL)];
        let ask = |device: &str| OperationRequest::Task {
            device: ProjectDeviceId::new(device).expect("literal is an identifier"),
            task: super::super::DeviceTask::Info,
        };
        let needs = |request: &OperationRequest| needs_interface(request, &project, &found).is_some();

        assert!(!needs(&ask("router")), "it answers and takes a direct connection");
        assert!(needs(&ask("spare")), "it did not answer the search");

        let device = ProjectDeviceId::new("router").expect("literal is an identifier");
        assert!(needs(&OperationRequest::Unload { device, scope: UnloadScope::All }), "its address goes over the bus");
    }

    #[test]
    fn what_needs_the_bus_is_not_even_searched_for() {
        assert_eq!(device().ruled_out(), None);
        assert_eq!(
            DirectDevice { unloads_address: true, ..device() }.ruled_out(),
            Some(NotDirect::UnloadsAddress),
            "a connection to the device itself carries no broadcast"
        );

        let unknown = DirectDevice { serial: None, ..device() };
        assert_eq!(unknown.ruled_out(), Some(NotDirect::NoSerialNumber));
        assert_eq!(DirectDevice { gives_address: true, ..unknown }.ruled_out(), None);
    }

    #[test]
    fn a_secured_device_is_connected_to_with_its_management_password_only() {
        let nobody = InterfaceKnowledge::default();
        let found = [secured(server(1, SERIAL))];
        let (result, tried) = reach(&device(), &found, &nobody, |_, _| Ok(SERIAL));
        assert!(matches!(result, Err(NotDirect::Credentials(_))), "{result:?}");
        assert!(tried.is_empty());

        // The password of a tunnel does not manage the device.
        let mut knowledge = InterfaceKnowledge::default();
        let mut credentials =
            SecureCredentials { user_id: 2, password_hash: [1; 16], device_authentication_code: None };
        knowledge.set_credentials(InterfaceKey::Serial(SERIAL), credentials.clone());
        let (result, _) = reach(&device(), &found, &knowledge, |_, _| Ok(SERIAL));
        assert!(matches!(result, Err(NotDirect::Credentials(_))), "{result:?}");

        credentials.user_id = MANAGEMENT_USER;
        knowledge.set_credentials(InterfaceKey::Serial(SERIAL), credentials);
        assert_eq!(reach(&device(), &found, &knowledge, |_, _| Ok(SERIAL)), (Ok(()), vec![(1, true)]));

        // One that is not secured yet does not have the password either.
        let fresh = |_, is_secure| if is_secure { Err("authentication failed".to_owned()) } else { Ok(SERIAL) };
        let (result, tried) = reach(&device(), &[server(1, SERIAL)], &knowledge, fresh);
        assert_eq!((result, tried), (Ok(()), vec![(1, true), (1, false)]));
    }
}
