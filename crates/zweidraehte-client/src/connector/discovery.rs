//! Discover KNXnet/IP servers on the local network and KNX USB interfaces on the
//! host.
//!
//! Use discovery to populate an interface picker. A caller that already has an
//! endpoint can open it directly.
//!
//! ```text
//! search_ip:   SEARCH_REQUEST and SEARCH_REQUEST_EXTENDED to the system
//!              setup multicast address
//!                -> a SEARCH_RESPONSE from each server, and a
//!                   SEARCH_RESPONSE_EXTENDED from each Core v2 server,
//!                   until the wait is over
//!                -> one FoundInterface for each control endpoint
//! search_usb:  the HID devices of the machine
//!                -> one FoundInterface for each known KNX interface
//! ```
//!
//! Discovery returns interface descriptions. [`FoundInterface::target`] constructs a
//! [`BusTarget`] when the discovery result contains enough information to open the
//! interface.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::time::Instant;
use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::messages::knxip::substructs::{
    DescriptionInformationBlock, DeviceInformation, DeviceStatus, HPAI, KNXMedium, SearchRequestParameterBuilder,
    ServiceFamily, SupportedService,
};
use zweidraehte_proto::messages::knxip::{
    DescriptionRequestBuilder, DescriptionResponse, KNXnetIPServiceFamily, SearchRequestBuilder,
    SearchRequestExtendedBuilder, SearchResponse, SearchResponseExtended,
};
use zweidraehte_proto::util::packets::{ParseBuffer, SerializablePacket, SerializeBuffer};

use super::ip_routing::{KNXNETIP_PORT, SYSTEM_SETUP_MULTICAST_ADDRESS};
use super::{BusMedium, BusTarget};
use crate::bus::BusResult as Result;

/// Information available about a discovered interface.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FoundInterface {
    /// The name the interface gives itself.
    pub name: String,
    /// The interface's own individual address. `None` for a USB
    /// interface, which says it only once it is opened
    /// ([`identify_usb`](super::identify_usb)).
    pub individual_address: Option<IndividualAddress>,
    /// Bus medium, if advertised by the interface.
    pub medium: Option<BusMedium>,
    /// KNX serial number, if advertised by the interface.
    pub serial_number: Option<[u8; 6]>,
    /// Whether it was in programming mode when it answered. `false` also for
    /// one that does not say.
    pub in_programming_mode: bool,
    /// How many of its tunnels are free, if the interface says so.
    pub tunnels: Option<TunnelCount>,
    /// Transport used to access the interface.
    pub access: InterfaceAccess,
}

/// The tunnels of a KNXnet/IP server, as its Tunnelling Information DIB lists
/// them (03/08/02 §7.5.4.8). They are those of the moment it answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TunnelCount {
    /// Tunnels that are neither in use nor kept from being used.
    pub free: usize,
    pub total: usize,
}

impl TunnelCount {
    pub fn new(free: usize, total: usize) -> Self {
        Self { free, total }
    }
}

/// Connection details reported by interface discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum InterfaceAccess {
    /// A KNXnet/IP server.
    Ip {
        /// Server control endpoint for new connections.
        control: SocketAddrV4,
        /// Whether it offers tunnelling.
        tunnelling: bool,
        /// Multicast group advertised by a routing server.
        routing: Option<Ipv4Addr>,
        /// Advertised KNXnet/IP device-management version, if supported. Version 2
        /// can carry the cEMI transport services used by a download (03/08/03 §2.6).
        device_management: Option<u8>,
        /// The service families the server takes only secured.
        secured: SecuredServices,
    },
    /// A KNX USB interface.
    Usb {
        /// The USB vendor and product ID, which name the model.
        vendor_id: u16,
        product_id: u16,
        /// Where the system has it, which tells it from another one of its
        /// model. It has a new path once it was unplugged.
        path: String,
    },
}

/// The service families a KNXnet/IP server takes only secured, as its
/// answer to an extended search says (03/08/09 §2.6.2.2). A server that
/// answers only the plain search secures nothing: KNX IP Secure needs the
/// extended search of Core v2, and a secured server leaves out of its
/// plain answer what it secures.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SecuredServices {
    pub tunnelling: bool,
    pub routing: bool,
    pub device_management: bool,
}

impl SecuredServices {
    /// The families of a Secured service families DIB.
    fn from_families(families: impl IntoIterator<Item = ServiceFamily>) -> Self {
        let mut secured = Self::default();

        for family in families {
            match family {
                ServiceFamily::Tunneling => secured.tunnelling = true,
                ServiceFamily::Routing => secured.routing = true,
                ServiceFamily::DeviceManagement => secured.device_management = true,
                _ => {}
            }
        }

        secured
    }
}

impl FoundInterface {
    /// An interface of `name` reached by `access` that said nothing more
    /// about itself, for frontends that replay or simulate a search.
    pub fn new(name: impl Into<String>, access: InterfaceAccess) -> Self {
        Self {
            name: name.into(),
            individual_address: None,
            medium: None,
            serial_number: None,
            in_programming_mode: false,
            tunnels: None,
            access,
        }
    }

    /// Construct a tunnel or USB target from this discovery result. A routing-only
    /// server also needs an individual address for the tool, which discovery cannot
    /// supply, and a server that secures tunnelling needs credentials, which a
    /// keyring supplies ([`SecureTunnelTarget::from_keyring`]). Return `None`
    /// for such a server or when USB support is unavailable for a USB target.
    ///
    /// [`SecureTunnelTarget::from_keyring`]: super::SecureTunnelTarget
    pub fn target(&self) -> Option<BusTarget> {
        match &self.access {
            InterfaceAccess::Ip { control, tunnelling: true, secured, .. } if !secured.tunnelling => {
                Some(BusTarget::Ip(*control))
            }
            InterfaceAccess::Ip { .. } => None,
            #[cfg(feature = "usb")]
            InterfaceAccess::Usb { path, .. } => Some(BusTarget::Usb(super::UsbSelector::Path(path.clone()))),
            #[cfg(not(feature = "usb"))]
            InterfaceAccess::Usb { .. } => None,
        }
    }
}

impl FoundInterface {
    /// Construct a plaintext device-management target when the server supports
    /// version 2 and does not secure it. For a device requiring secure
    /// management, use
    /// [`SecureTunnelTarget::device_management_from_keyring`](super::SecureTunnelTarget)
    /// with its keyring entry.
    pub fn device_management_target(&self) -> Option<BusTarget> {
        match self.access {
            InterfaceAccess::Ip { control, device_management: Some(version), secured, .. }
                if version >= 2 && !secured.device_management =>
            {
                Some(BusTarget::IpDeviceManagement(super::DeviceManagementTarget::Plain(control)))
            }
            _ => None,
        }
    }
}

/// Search endpoint, local interface and timeout for KNXnet/IP discovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct IpSearch {
    /// Destination for the search request. Use the system setup multicast group for
    /// discovery or a unicast address to query one server.
    pub destination: SocketAddrV4,
    /// The local address the search leaves from. Unspecified leaves the
    /// choice to the machine's routes, which name one network; a machine
    /// on several is searched network by network.
    pub interface: Ipv4Addr,
    /// How long answers are waited for. A server may take up to this long
    /// with its answer and still be found.
    pub wait: Duration,
}

impl Default for IpSearch {
    fn default() -> Self {
        Self {
            destination: SocketAddrV4::new(SYSTEM_SETUP_MULTICAST_ADDRESS, KNXNETIP_PORT),
            interface: Ipv4Addr::UNSPECIFIED,
            // The time a server has for its answer to a search.
            wait: Duration::from_secs(3),
        }
    }
}

impl IpSearch {
    /// The search of the local network: [`Self::default`].
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_interface(mut self, interface: Ipv4Addr) -> Self {
        self.interface = interface;
        self
    }

    pub fn to(mut self, destination: SocketAddrV4) -> Self {
        self.destination = destination;
        self
    }

    pub fn waiting(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }
}

/// One network of this machine a search can go out on: the interface's
/// name and its IPv4 address.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LocalNetwork {
    /// The interface's name, as the system names it (`eth0`, `enp3s0`).
    pub name: String,
    pub address: Ipv4Addr,
    /// Up and carrying a link: a search can go out on it.
    pub up: bool,
    pub loopback: bool,
}

impl LocalNetwork {
    /// A network of `name` at `address`, for frontends that keep or
    /// simulate the list.
    pub fn new(name: impl Into<String>, address: Ipv4Addr, up: bool, loopback: bool) -> Self {
        Self { name: name.into(), address, up, loopback }
    }
}

/// The IPv4 networks of this machine, one per interface.
///
/// # Errors
///
/// The system's list of interfaces cannot be read.
pub fn local_networks() -> Result<Vec<LocalNetwork>> {
    let interfaces = zweidraehte_platform::ipv4_interfaces()
        .map_err(|error| crate::bus::BusError::Io(std::io::Error::from(error)))?;

    Ok(interfaces
        .into_iter()
        .map(|interface| LocalNetwork {
            name: interface.name,
            address: interface.address,
            up: interface.up,
            loopback: interface.loopback,
        })
        .collect())
}

/// Search on each of `networks` at once, each from its own address, and
/// return every server that answered on any of them, once.
///
/// A server is found where a search reaches it: a machine on several
/// networks, as a tool on a bench often is, finds the servers of each only
/// by searching each. A network a search cannot go out on (its link went
/// down since it was listed) is passed over.
///
/// # Errors
///
/// No search could go out at all, with the first network's reason.
pub async fn search_ip_on(search: IpSearch, networks: &[Ipv4Addr]) -> Result<Vec<FoundInterface>> {
    let mut searches = tokio::task::JoinSet::new();

    for (index, network) in networks.iter().enumerate() {
        let search = search.from_interface(*network);
        searches.spawn(async move { (index, search_ip(search).await) });
    }

    let mut results: Vec<_> = searches.join_all().await;
    results.sort_by_key(|(index, _)| *index);

    let mut found: Vec<FoundInterface> = Vec::new();
    let mut first_error = None;
    let mut any_went_out = false;

    for (_, result) in results {
        match result {
            Ok(answers) => {
                any_went_out = true;

                for answer in answers {
                    if !found.iter().any(|known| known.access == answer.access) {
                        found.push(answer);
                    }
                }
            }
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }

    match first_error {
        Some(error) if !any_went_out => Err(error),
        _ => Ok(found),
    }
}

/// Search for KNXnet/IP servers and return those that answered, in the
/// order of their answers.
///
/// Search the network selected by `search.interface`, or let the operating system
/// choose the outgoing interface. Use [`search_ip_on`] to search several networks.
///
/// # Errors
///
/// Return socket setup and send errors. An unanswered search returns an empty
/// result.
pub async fn search_ip(search: IpSearch) -> Result<Vec<FoundInterface>> {
    let (socket, endpoint) = search_socket(search.interface, search.destination)?;

    // A Core v2 server answers the extended search as well, and only
    // there says which services it secures. A server of Core v1 does not
    // know the extended search and answers the plain one alone.
    socket.send_to(&search_request(endpoint), search.destination).await?;
    socket.send_to(&search_request_extended(endpoint), search.destination).await?;

    let mut found: Vec<FoundInterface> = Vec::new();
    // Whether each found endpoint was described by an extended answer.
    let mut extended: Vec<bool> = Vec::new();
    let deadline = Instant::now() + search.wait;

    let mut datagram = [0u8; 1024];

    loop {
        let received = tokio::time::timeout_at(deadline, socket.recv_from(&mut datagram)).await;

        let Ok(received) = received else { break };
        let (length, SocketAddr::V4(sender)) = received? else { continue };

        // Whatever else arrives on the port is not an answer to a search.
        let Some((interface, is_extended)) = search_response(&datagram[..length], sender) else { continue };

        // A server that answers on several of its addresses, or twice, is
        // one interface for each endpoint it names. Of its two answers the
        // extended one says more, whichever comes first.
        let known = found.iter().position(|known| control_endpoint(known) == control_endpoint(&interface));
        let is_first_extended = is_extended && known.is_none_or(|index| !extended[index]);

        // The basic descriptions leave the tunnels out, and only a server
        // that answers the extended search can be asked for them. It is asked
        // alone, and what it said already stands if it does not answer.
        if is_first_extended
            && interface.tunnels.is_none()
            && let InterfaceAccess::Ip { control, tunnelling: true, .. } = interface.access
        {
            // A server that cannot be sent to stays found without them.
            let _ = socket.send_to(&tunnelling_information_request(endpoint), control).await;
        }

        match known {
            Some(index) if is_first_extended => {
                found[index] = interface;
                extended[index] = true;
            }
            Some(index) => found[index].tunnels = interface.tunnels.or(found[index].tunnels),
            None => {
                found.push(interface);
                extended.push(is_extended);
            }
        }
    }

    Ok(found)
}

/// A socket that sends requests to `destination` from `interface`, and the
/// endpoint they name for the answers.
fn search_socket(interface: Ipv4Addr, destination: SocketAddrV4) -> Result<(UdpSocket, SocketAddrV4)> {
    // A server answers to the endpoint the request names. The address the
    // machine would send from is asked of its routes by a socket that
    // sends nothing: connecting a datagram socket only looks the route up.
    let local = if interface.is_unspecified() {
        let probe = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        probe.connect(destination)?;

        match probe.local_addr()? {
            SocketAddr::V4(local) => *local.ip(),
            SocketAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        }
    } else {
        interface
    };

    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::V4(SocketAddrV4::new(local, 0)).into())?;

    // Outgoing multicast follows the default route unless pinned.
    if !local.is_unspecified() && destination.ip().is_multicast() {
        socket.set_multicast_if_v4(&local)?;
    }

    let socket = UdpSocket::from_std(socket.into())?;

    let SocketAddr::V4(endpoint) = socket.local_addr()? else {
        unreachable!("a socket bound to an IPv4 address has one");
    };

    Ok((socket, endpoint))
}

/// The control endpoint a found KNXnet/IP server is reached at.
fn control_endpoint(interface: &FoundInterface) -> Option<SocketAddrV4> {
    match interface.access {
        InterfaceAccess::Ip { control, .. } => Some(control),
        InterfaceAccess::Usb { .. } => None,
    }
}

/// The SEARCH_REQUEST of a client that takes answers at `endpoint`.
fn search_request(endpoint: SocketAddrV4) -> Vec<u8> {
    let request = SearchRequestBuilder::new(HPAI::Ipv4Udp { addr: *endpoint.ip(), port: endpoint.port() });
    let mut octets = vec![0u8; request.bytes_len()];
    {
        let mut slice: &mut [u8] = &mut octets;
        slice.serialize(&request);
    }

    octets
}

/// The SEARCH_REQUEST_EXTENDED of a client that takes answers at
/// `endpoint`. It carries no search parameter: a server answers it with
/// its basic descriptions and, where it secures a service, with its
/// Secured service families (03/08/09 §2.6.2.2), and a parameter that a
/// server does not know would keep it from answering at all.
fn search_request_extended(endpoint: SocketAddrV4) -> Vec<u8> {
    extended_request(endpoint, &[])
}

/// The SEARCH_REQUEST_EXTENDED that asks one server for its tunnels as well
/// (03/08/02 §7.6.3.3.6). It asks for the basic descriptions again, since an
/// answer without them describes no interface.
fn tunnelling_information_request(endpoint: SocketAddrV4) -> Vec<u8> {
    const WANTED: [KNXnetIPServiceFamily; 4] = [
        KNXnetIPServiceFamily::DeviceInfo,
        KNXnetIPServiceFamily::SupportedServiceFamilies,
        KNXnetIPServiceFamily::SecuredServices,
        KNXnetIPServiceFamily::TunnelingInfo,
    ];

    extended_request(endpoint, &[SearchRequestParameterBuilder::RequestDIBs { selectors: &WANTED }])
}

fn extended_request(endpoint: SocketAddrV4, parameters: &[SearchRequestParameterBuilder<'_>]) -> Vec<u8> {
    let endpoint = HPAI::Ipv4Udp { addr: *endpoint.ip(), port: endpoint.port() };
    let request = SearchRequestExtendedBuilder::new(endpoint, parameters);
    let mut octets = vec![0u8; request.bytes_len()];
    {
        let mut slice: &mut [u8] = &mut octets;
        slice.serialize(&request);
    }

    octets
}

/// The interface a SEARCH_RESPONSE or SEARCH_RESPONSE_EXTENDED from
/// `sender` describes, and whether it was the extended one. `None` for a
/// datagram that is neither, and for an extended answer that leaves out
/// the device or its services.
fn search_response(datagram: &[u8], sender: SocketAddrV4) -> Option<(FoundInterface, bool)> {
    let mut slice = datagram;

    if let Ok(response) = slice.parse::<SearchResponse<&[u8]>>() {
        let services: Vec<SupportedService> = response.supported_services.iter().collect();
        let interface = describe(
            response.control_endpoint,
            sender,
            &response.device_hardware,
            &services,
            SecuredServices::default(),
        );

        return Some((interface, false));
    }

    let mut slice = datagram;
    let response = slice.parse::<SearchResponseExtended<&[u8]>>().ok()?;

    let mut device = None;
    let mut services = None;
    let mut secured = SecuredServices::default();
    let mut tunnels = None;

    for dib in response.description_information_blocks.iter() {
        match dib {
            DescriptionInformationBlock::DeviceInformation(information) => device = Some(information),
            DescriptionInformationBlock::SupportedServiceFamilies(supported) => {
                services = Some(supported.iter().collect::<Vec<_>>());
            }
            DescriptionInformationBlock::SecuredServiceFamilies(families) => {
                secured = SecuredServices::from_families(families.iter().map(|service| service.family));
            }
            DescriptionInformationBlock::TunnelingInfo(information) => {
                // Bit 0 is set while the tunnel is free, bit 2 while it can
                // be used: two tunnels may share one address.
                const FREE_AND_USABLE: u16 = 0b101;

                tunnels = Some(TunnelCount {
                    free: information
                        .slots_iter()
                        .filter(|slot| slot.status.get() & FREE_AND_USABLE == FREE_AND_USABLE)
                        .count(),
                    total: information.slot_count(),
                });
            }
            _ => {}
        }
    }

    let interface = describe(response.control_endpoint, sender, &device?, &services?, secured);

    Some((FoundInterface { tunnels, ..interface }, true))
}

/// The interface a server describes with `device` and `services`, at the
/// control endpoint it names or else at `sender`.
fn describe(
    control_endpoint: HPAI,
    sender: SocketAddrV4,
    device: &DeviceInformation,
    services: &[SupportedService],
    secured: SecuredServices,
) -> FoundInterface {
    // A server behind address translation names no endpoint of its own:
    // it is reached where its answer came from.
    let control = match control_endpoint {
        HPAI::Ipv4Udp { addr, port } | HPAI::Ipv4Tcp { addr, port } if !addr.is_unspecified() && port != 0 => {
            SocketAddrV4::new(addr, port)
        }
        _ => sender,
    };

    let offers = |family: ServiceFamily| services.iter().any(|service| service.family == family);

    // The name is ISO 8859-1, of which each octet is the character of
    // that number, and ends at its first zero.
    let name: String =
        device.friendly_name.iter().take_while(|octet| **octet != 0).map(|octet| char::from(*octet)).collect();

    let medium = match device.medium {
        KNXMedium::TP1 => Some(BusMedium::Tp1),
        KNXMedium::PL110 => Some(BusMedium::Pl110),
        KNXMedium::RF => Some(BusMedium::Rf),
        KNXMedium::KNXIP => Some(BusMedium::Ip),
        _ => None,
    };

    FoundInterface {
        name: name.trim().to_owned(),
        individual_address: Some(device.individual_address),
        medium,
        serial_number: Some(device.knx_serial_number).filter(|serial| *serial != [0; 6]),
        in_programming_mode: device.device_status == DeviceStatus::ProgrammingMode,
        tunnels: None,
        access: InterfaceAccess::Ip {
            control,
            tunnelling: offers(ServiceFamily::Tunneling),
            routing: offers(ServiceFamily::Routing).then_some(device.routing_multicast_address),
            device_management: services
                .iter()
                .filter(|service| service.family == ServiceFamily::DeviceManagement)
                .map(|service| service.version)
                .max(),
            secured,
        },
    }
}

/// The KNXnet/IP device with serial number `serial`, as a search finds it.
///
/// KNXnet/IP search has no serial-number filter (03/08/02 §7.8). Check all responses
/// and return the first endpoint advertising the requested serial number.
///
/// # Errors
///
/// As [`search_ip`].
pub async fn find_by_serial(serial: [u8; 6], search: IpSearch) -> Result<Option<FoundInterface>> {
    Ok(search_ip(search).await?.into_iter().find(|found| found.serial_number == Some(serial)))
}

/// Ask the one KNXnet/IP server at `server` what it is, and return as soon as
/// it has said so. It needs no multicast: the server may be behind a router
/// that passes none on. `None` if nothing answers within `wait`.
///
/// The interface is reached at `server`, whatever endpoint it names itself.
///
/// # Errors
///
/// Return socket setup and send errors.
pub async fn ask_server(server: SocketAddrV4, wait: Duration) -> Result<Option<FoundInterface>> {
    // A Core v1 server knows no unicast search and answers only the
    // description request. Only the extended search says what is secured, so a
    // description has to wait a little for it.
    const WAIT_FOR_EXTENDED: Duration = Duration::from_millis(500);
    const REPEAT: Duration = Duration::from_secs(1);

    let (socket, endpoint) = search_socket(Ipv4Addr::UNSPECIFIED, server)?;
    let requests = [description_request(endpoint), search_request_extended(endpoint)];
    let mut deadline = Instant::now() + wait;
    let mut next_request = Instant::now();
    let mut described = None;
    let mut datagram = [0u8; 1024];

    while Instant::now() < deadline {
        if described.is_none() && Instant::now() >= next_request {
            for request in &requests {
                socket.send_to(request, server).await?;
            }
            next_request += REPEAT;
        }

        let until = if described.is_some() { deadline } else { deadline.min(next_request) };
        let Ok(received) = tokio::time::timeout_at(until, socket.recv_from(&mut datagram)).await else { continue };
        let (length, SocketAddr::V4(sender)) = received? else { continue };
        let datagram = &datagram[..length];

        if let Some((found, true)) = search_response(datagram, sender) {
            return Ok(Some(at_endpoint(found, server)));
        }
        if let Some(found) = description_response(datagram, server) {
            described = Some(found);
            deadline = deadline.min(Instant::now() + WAIT_FOR_EXTENDED);
        }
    }

    Ok(described)
}

/// The same interface, reached at `server`.
fn at_endpoint(mut found: FoundInterface, server: SocketAddrV4) -> FoundInterface {
    if let InterfaceAccess::Ip { control, .. } = &mut found.access {
        *control = server;
    }

    found
}

/// The interface that a DESCRIPTION_RESPONSE from `server` describes.
fn description_response(datagram: &[u8], server: SocketAddrV4) -> Option<FoundInterface> {
    let mut slice = datagram;
    let response = slice.parse::<DescriptionResponse<&[u8]>>().ok()?;
    let services: Vec<SupportedService> = response.supported_services.iter().collect();

    let mut secured = SecuredServices::default();
    for dib in response.additional_dibs.iter() {
        if let DescriptionInformationBlock::SecuredServiceFamilies(families) = dib {
            secured = SecuredServices::from_families(families.iter().map(|service| service.family));
        }
    }

    // The answer names no endpoint: it is a description of the server asked.
    let control = HPAI::Ipv4Udp { addr: *server.ip(), port: server.port() };

    Some(describe(control, server, &response.device_hardware, &services, secured))
}

/// The DESCRIPTION_REQUEST of a client that takes the answer at `endpoint`.
fn description_request(endpoint: SocketAddrV4) -> Vec<u8> {
    let request = DescriptionRequestBuilder::new(HPAI::Ipv4Udp { addr: *endpoint.ip(), port: endpoint.port() });
    let mut octets = vec![0u8; request.bytes_len()];
    {
        let mut slice: &mut [u8] = &mut octets;
        slice.serialize(&request);
    }

    octets
}

/// The KNX USB interfaces plugged into this machine, by the vendor and
/// product IDs known to be KNX interfaces.
///
/// # Errors
///
/// The machine's HID devices cannot be listed.
#[cfg(feature = "usb")]
pub async fn search_usb() -> Result<Vec<FoundInterface>> {
    use async_hid::HidBackend;
    use futures_lite::StreamExt;
    use zweidraehte_proto::usb_hid::is_known_knx_device;

    let backend = HidBackend::default();
    let mut devices = backend
        .enumerate()
        .await
        .map_err(|error| crate::bus::BusError::Usb(format!("enumeration failed: {error:?}")))?;

    let mut found = Vec::new();

    while let Some(device) = devices.next().await {
        if !is_known_knx_device(device.vendor_id, device.product_id) {
            continue;
        }

        let interface = FoundInterface {
            name: device.name.trim().to_owned(),
            individual_address: None,
            medium: None,
            serial_number: None,
            in_programming_mode: false,
            tunnels: None,
            access: InterfaceAccess::Usb {
                vendor_id: device.vendor_id,
                product_id: device.product_id,
                path: super::usb::path_of(&device.id),
            },
        };

        found.push(interface);
    }
    keep_one_of_each(&mut found);

    Ok(found)
}

/// Keep one entry for each USB interface. The system lists it once for each of
/// its HID collections, and the first is the one to open.
#[cfg(feature = "usb")]
fn keep_one_of_each(found: &mut Vec<FoundInterface>) {
    let mut devices = Vec::new();

    found.retain(|interface| {
        let InterfaceAccess::Usb { path, .. } = &interface.access else { return true };
        let device = usb_device_of(path).to_owned();
        let is_new = !devices.contains(&device);
        devices.push(device);

        is_new
    });
}

/// The part of a HID path that names the USB device. On Linux that is what
/// comes before its USB interface, such as `1-4.2:1.0`. A PCI address, such as
/// `0000:00:14.0`, has no dash.
#[cfg(feature = "usb")]
fn usb_device_of(path: &str) -> &str {
    let is_usb_interface =
        |part: &&str| part.split_once(':').is_some_and(|(port, function)| port.contains('-') && function.contains('.'));

    match path.split('/').find(is_usb_interface).and_then(|interface| path.find(interface)) {
        Some(end) if path.starts_with("/sys/") => &path[..end],
        _ => path,
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use zweidraehte_proto::messages::knxip::substructs::{
        DescriptionInformationBlockBuilder, SecuredServiceFamiliesBuilder, SupportedServiceFamiliesBuilder,
        TunnelingInfoBuilder, TunnelingSlotInfo,
    };
    use zweidraehte_proto::messages::knxip::{SearchRequest, SearchResponseBuilder, SearchResponseExtendedBuilder};

    /// The interface a datagram describes, whichever search it answers.
    fn answered(datagram: &[u8], sender: SocketAddrV4) -> Option<FoundInterface> {
        search_response(datagram, sender).map(|(interface, _)| interface)
    }

    /// The description of a server named `name`.
    fn device(name: &str) -> DeviceInformation {
        let mut friendly_name = [0u8; 30];
        friendly_name[..name.len()].copy_from_slice(name.as_bytes());

        DeviceInformation {
            medium: KNXMedium::TP1,
            device_status: DeviceStatus::None,
            individual_address: IndividualAddress::new(1, 1, 0),
            project_installation_identifier: 0,
            knx_serial_number: [0x00, 0xFA, 1, 2, 3, 4],
            routing_multicast_address: SYSTEM_SETUP_MULTICAST_ADDRESS,
            mac_address: Default::default(),
            friendly_name,
        }
    }

    /// `families` in the versions a server offers them.
    fn services(families: &[ServiceFamily]) -> Vec<SupportedService> {
        families
            .iter()
            .map(|family| SupportedService {
                family: *family,
                // Device management is offered in its version with
                // the cEMI transport layer.
                version: if *family == ServiceFamily::DeviceManagement { 2 } else { 1 },
            })
            .collect()
    }

    /// The SEARCH_RESPONSE_EXTENDED of a server at `control` that offers
    /// `families` and secures `secured` of them.
    pub(in crate::connector) fn extended_response(
        control: HPAI,
        name: &str,
        families: &[ServiceFamily],
        secured: &[ServiceFamily],
    ) -> Vec<u8> {
        extended_response_with(control, name, families, secured, None)
    }

    /// The same, of a server that lists its tunnels as well.
    fn extended_response_with(
        control: HPAI,
        name: &str,
        families: &[ServiceFamily],
        secured: &[ServiceFamily],
        tunnels: Option<&[TunnelingSlotInfo]>,
    ) -> Vec<u8> {
        let device = device(name);
        let offered = services(families);
        let secured = services(secured);
        let mut dibs = vec![
            DescriptionInformationBlockBuilder::DeviceInformation(&device),
            DescriptionInformationBlockBuilder::SupportedServiceFamilies(SupportedServiceFamiliesBuilder::new(
                &offered,
            )),
        ];

        // A server that secures nothing sends no Secured service families.
        if !secured.is_empty() {
            dibs.push(DescriptionInformationBlockBuilder::SecuredServiceFamilies(SecuredServiceFamiliesBuilder::new(
                &secured,
            )));
        }

        if let Some(tunnels) = tunnels {
            dibs.push(DescriptionInformationBlockBuilder::TunnelingInfo(TunnelingInfoBuilder::new(254, tunnels)));
        }

        let builder = SearchResponseExtendedBuilder::new(control, &dibs);
        let mut octets = vec![0u8; builder.bytes_len()];
        {
            let mut slice: &mut [u8] = &mut octets;
            slice.serialize(&builder);
        }

        octets
    }

    /// The SEARCH_RESPONSE of a server at `control` that offers `families`.
    fn response(control: HPAI, name: &str, families: &[ServiceFamily]) -> Vec<u8> {
        let services = services(families);
        let builder = SearchResponseBuilder::new(control, device(name), &services);
        let mut octets = vec![0u8; builder.bytes_len()];
        {
            let mut slice: &mut [u8] = &mut octets;
            slice.serialize(&builder);
        }

        octets
    }

    #[test]
    fn an_answer_tells_a_pressed_programming_button() {
        let services = services(&[ServiceFamily::Core]);
        let pressed = DeviceInformation { device_status: DeviceStatus::ProgrammingMode, ..device("Line 1") };
        let control = HPAI::Ipv4Udp { addr: Ipv4Addr::new(192, 168, 1, 21), port: 3671 };
        let builder = SearchResponseBuilder::new(control, pressed, &services);
        let mut octets = vec![0u8; builder.bytes_len()];
        {
            let mut slice: &mut [u8] = &mut octets;
            slice.serialize(&builder);
        }

        let sender = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 21), 3671);
        assert!(answered(&octets, sender).expect("a search response").in_programming_mode);
    }

    #[test]
    fn an_answer_describes_the_server_and_what_it_offers() {
        let sender = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 20), 3671);
        let named = HPAI::Ipv4Udp { addr: Ipv4Addr::new(192, 168, 1, 21), port: 3671 };
        let found = answered(&response(named, "Line 1", &[ServiceFamily::Core, ServiceFamily::Tunneling]), sender)
            .expect("a search response");

        assert_eq!(found.name, "Line 1");
        assert_eq!(found.individual_address, Some(IndividualAddress::new(1, 1, 0)));
        assert_eq!(found.medium, Some(BusMedium::Tp1));
        assert_eq!(found.serial_number, Some([0x00, 0xFA, 1, 2, 3, 4]));
        assert!(!found.in_programming_mode);

        // The endpoint the server names goes before where it answered from.
        let control = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 21), 3671);
        assert_eq!(found.access, InterfaceAccess::Ip {
            control,
            tunnelling: true,
            routing: None,
            device_management: None,
            secured: SecuredServices::default(),
        });
        assert!(matches!(found.target(), Some(BusTarget::Ip(target)) if target == control));

        // A server that offers device management says in which version.
        let managed =
            answered(&response(named, "Router", &[ServiceFamily::Core, ServiceFamily::DeviceManagement]), sender)
                .expect("a search response");

        assert!(matches!(managed.access, InterfaceAccess::Ip { device_management: Some(2), .. }));
        assert!(matches!(managed.device_management_target(), Some(BusTarget::IpDeviceManagement(_))));
        assert!(found.device_management_target().is_none());

        // A server behind address translation is reached where it answered
        // from; one that only routes cannot be opened without an address.
        let unnamed = HPAI::Ipv4Udp { addr: Ipv4Addr::UNSPECIFIED, port: 0 };
        let router = answered(&response(unnamed, "Router", &[ServiceFamily::Core, ServiceFamily::Routing]), sender)
            .expect("a search response");

        assert_eq!(router.access, InterfaceAccess::Ip {
            control: sender,
            tunnelling: false,
            routing: Some(SYSTEM_SETUP_MULTICAST_ADDRESS),
            device_management: None,
            secured: SecuredServices::default(),
        });
        assert!(router.target().is_none());

        // Anything else on the port is passed over.
        assert!(answered(&search_request(sender), sender).is_none());
        assert!(answered(&[], sender).is_none());
    }

    #[test]
    fn an_extended_answer_says_which_services_are_secured() {
        let sender = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 20), 3671);
        let named = HPAI::Ipv4Udp { addr: *sender.ip(), port: sender.port() };
        let families = [ServiceFamily::Core, ServiceFamily::Tunneling, ServiceFamily::DeviceManagement];
        let answer = extended_response(named, "Secure line", &families, &[ServiceFamily::Tunneling]);
        let (found, extended) = search_response(&answer, sender).expect("an extended search response");

        assert!(extended);
        assert_eq!(found.name, "Secure line");

        let InterfaceAccess::Ip { tunnelling, secured, .. } = found.access else { panic!("a KNXnet/IP server") };

        assert!(tunnelling);
        assert_eq!(secured, SecuredServices { tunnelling: true, ..SecuredServices::default() });

        // A plain tunnel to it would go unanswered; its management is plain.
        assert!(found.target().is_none());
        assert!(matches!(found.device_management_target(), Some(BusTarget::IpDeviceManagement(_))));

        // A server that secures nothing says so by leaving the DIB out.
        let plain = answered(&extended_response(named, "Line", &families, &[]), sender).expect("an answer");

        assert!(matches!(plain.access, InterfaceAccess::Ip { secured, .. } if secured == SecuredServices::default()));
        assert!(plain.target().is_some());
    }

    /// A Core v2 server answers both searches; its extended answer stands,
    /// whichever arrives first.
    #[tokio::test]
    async fn the_extended_answer_of_a_server_stands_for_its_plain_one() {
        use zweidraehte_proto::messages::knxip::SearchRequestExtended;

        for extended_first in [false, true] {
            let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("a loopback socket");

            let SocketAddr::V4(at) = server.local_addr().expect("a bound socket") else { panic!("an IPv4 socket") };

            let serving = tokio::spawn(async move {
                let control = HPAI::Ipv4Udp { addr: *at.ip(), port: at.port() };
                let families = [ServiceFamily::Core, ServiceFamily::Tunneling];
                let mut answers = Vec::new();

                for _ in 0..2 {
                    let mut datagram = [0u8; 64];
                    let (length, _) = server.recv_from(&mut datagram).await.expect("a request");

                    let mut slice = &datagram[..length];
                    let (endpoint, answer) = if let Ok(request) = slice.parse::<SearchRequest>() {
                        (request.discovery_endpoint, response(control, "Secure line", &families))
                    } else {
                        let mut slice = &datagram[..length];
                        let request = slice.parse::<SearchRequestExtended<&[u8]>>().expect("an extended request");
                        let answer = extended_response(control, "Secure line", &families, &[ServiceFamily::Tunneling]);
                        (request.discovery_endpoint, answer)
                    };

                    let HPAI::Ipv4Udp { addr, port } = endpoint else { panic!("a UDP endpoint") };
                    answers.push((answer, (addr, port)));
                }

                // The requests came plain first; the answers go in either order.
                if extended_first {
                    answers.reverse();
                }

                for (answer, to) in answers {
                    server.send_to(&answer, to).await.expect("an answer");
                }
            });

            let found = search_ip(IpSearch::new().to(at).waiting(Duration::from_millis(300))).await.expect("a search");
            serving.await.expect("the server ran");

            assert_eq!(found.len(), 1);
            assert!(
                matches!(found[0].access, InterfaceAccess::Ip { secured, .. } if secured.tunnelling),
                "extended answer first: {extended_first}"
            );
        }
    }

    /// A Core v2 server leaves its tunnels out of the first answer. It is asked
    /// for them alone, and only those count that are free and can be used.
    #[tokio::test]
    async fn a_server_is_asked_how_many_tunnels_are_free() {
        use zweidraehte_proto::messages::knxip::SearchRequestExtended;

        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("a loopback socket");

        let SocketAddr::V4(at) = server.local_addr().expect("a bound socket") else { panic!("an IPv4 socket") };

        let serving = tokio::spawn(async move {
            let control = HPAI::Ipv4Udp { addr: *at.ip(), port: at.port() };
            let families = [ServiceFamily::Core, ServiceFamily::Tunneling];
            let mut extended_requests = 0;

            while extended_requests < 2 {
                let mut datagram = [0u8; 64];
                let (length, _) = server.recv_from(&mut datagram).await.expect("a request");

                let mut slice = &datagram[..length];
                let Ok(request) = slice.parse::<SearchRequestExtended<&[u8]>>() else { continue };
                extended_requests += 1;

                // Occupied, free, and free but with the address of one that
                // is occupied.
                let slot = |status: u16| TunnelingSlotInfo {
                    individual_address: IndividualAddress::new(1, 1, 250),
                    status: status.into(),
                };
                let slots = [slot(0xFFFE), slot(0xFFFF), slot(0xFFFB)];
                let tunnels = (extended_requests == 2).then_some(slots.as_slice());

                let HPAI::Ipv4Udp { addr, port } = request.discovery_endpoint else { panic!("a UDP endpoint") };
                let answer = extended_response_with(control, "Line", &families, &[], tunnels);
                server.send_to(&answer, (addr, port)).await.expect("an answer");
            }
        });

        let found = search_ip(IpSearch::new().to(at).waiting(Duration::from_millis(300))).await.expect("a search");
        serving.await.expect("the server ran");

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].tunnels, Some(TunnelCount { free: 1, total: 3 }));
    }

    /// A search sent to one address finds the server there: the request
    /// names the endpoint the client listens at, and the answer sent to
    /// that endpoint is taken, once.
    #[tokio::test]
    async fn a_search_finds_the_server_that_answers_it() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("a loopback socket");

        let SocketAddr::V4(at) = server.local_addr().expect("a bound socket") else { panic!("an IPv4 socket") };

        let serving = tokio::spawn(async move {
            let mut datagram = [0u8; 64];
            let (length, _) = server.recv_from(&mut datagram).await.expect("a request");

            let mut slice = &datagram[..length];
            let request = slice.parse::<SearchRequest>().expect("a search request");

            let HPAI::Ipv4Udp { addr, port } = request.discovery_endpoint else { panic!("a UDP endpoint") };

            let answer = response(HPAI::Ipv4Udp { addr: *at.ip(), port: at.port() }, "Loopback", &[
                ServiceFamily::Core,
                ServiceFamily::Tunneling,
            ]);

            // A server that answers twice is still one.
            for _ in 0..2 {
                server.send_to(&answer, (addr, port)).await.expect("an answer");
            }
        });

        let found = search_ip(IpSearch::new().to(at).waiting(Duration::from_millis(300))).await.expect("a search");
        serving.await.expect("the server ran");

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "Loopback");
        assert_eq!(found[0].access, InterfaceAccess::Ip {
            control: at,
            tunnelling: true,
            routing: None,
            device_management: None,
            secured: SecuredServices::default(),
        });
    }

    /// The device of a serial number is the server that names it; another
    /// number finds nothing.
    #[tokio::test]
    async fn a_search_on_several_networks_finds_each_server_once_and_passes_over_a_dead_one() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("a loopback socket");

        let SocketAddr::V4(at) = server.local_addr().expect("a bound socket") else { panic!("an IPv4 socket") };

        let serving = tokio::spawn(async move {
            // Both searches reach it, and it answers both plain requests.
            // Their extended requests go unanswered, as by a Core v1 server.
            let mut answered = 0;

            while answered < 2 {
                let mut datagram = [0u8; 64];
                let (length, _) = server.recv_from(&mut datagram).await.expect("a request");

                let mut slice = &datagram[..length];
                let Ok(request) = slice.parse::<SearchRequest>() else { continue };
                answered += 1;

                let HPAI::Ipv4Udp { addr, port } = request.discovery_endpoint else { panic!("a UDP endpoint") };

                let answer = response(HPAI::Ipv4Udp { addr: *at.ip(), port: at.port() }, "Loopback", &[
                    ServiceFamily::Core,
                    ServiceFamily::Tunneling,
                ]);
                server.send_to(&answer, (addr, port)).await.expect("an answer");
            }
        });

        // 192.0.2.1 is no address of this machine: no search goes out there.
        let search = IpSearch::new().to(at).waiting(Duration::from_millis(300));

        let networks = [Ipv4Addr::LOCALHOST, Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::LOCALHOST];
        let found = search_ip_on(search, &networks).await.expect("two searches went out");
        serving.await.expect("the server ran");

        assert_eq!(found.len(), 1, "one server, found twice");

        let error = search_ip_on(search, &[Ipv4Addr::new(192, 0, 2, 1)]).await;

        assert!(error.is_err(), "no search could go out");
        assert!(search_ip_on(search, &[]).await.expect("nothing to search").is_empty());
    }

    #[test]
    fn the_local_networks_include_the_loopback() {
        let networks = local_networks().expect("the interfaces are listed");
        assert!(networks.iter().any(|network| network.loopback && network.address == Ipv4Addr::LOCALHOST));
    }

    #[tokio::test]
    async fn a_device_is_found_by_its_serial_number() {
        for (serial, found) in [([0x00, 0xFA, 1, 2, 3, 4], true), ([0x00, 0xFA, 9, 9, 9, 9], false)] {
            let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("a loopback socket");

            let SocketAddr::V4(at) = server.local_addr().expect("a bound socket") else { panic!("an IPv4 socket") };

            let serving = tokio::spawn(async move {
                let mut datagram = [0u8; 64];
                let (length, _) = server.recv_from(&mut datagram).await.expect("a request");

                let mut slice = &datagram[..length];
                let request = slice.parse::<SearchRequest>().expect("a search request");

                let HPAI::Ipv4Udp { addr, port } = request.discovery_endpoint else { panic!("a UDP endpoint") };

                let answer = response(HPAI::Ipv4Udp { addr: *at.ip(), port: at.port() }, "Router", &[
                    ServiceFamily::Core,
                    ServiceFamily::DeviceManagement,
                ]);
                server.send_to(&answer, (addr, port)).await.expect("an answer");
            });
            let search = IpSearch::new().to(at).waiting(Duration::from_millis(300));
            let device = find_by_serial(serial, search).await.expect("a search");
            serving.await.expect("the server ran");

            assert_eq!(device.is_some(), found, "serial {serial:02x?}");
        }
    }

    #[tokio::test]
    async fn a_search_nobody_answers_finds_nothing() {
        // A bound socket that never answers: the port is taken, so nobody
        // else answers there either.
        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("a loopback socket");

        let SocketAddr::V4(at) = silent.local_addr().expect("a bound socket") else { panic!("an IPv4 socket") };

        let found = search_ip(IpSearch::new().to(at).waiting(Duration::from_millis(100))).await.expect("a search");

        assert!(found.is_empty());
    }

    /// A server that is asked alone is reached where it was asked, though it
    /// names another endpoint. An old one only describes itself.
    #[tokio::test]
    async fn one_server_is_asked_without_multicast() {
        use zweidraehte_proto::messages::knxip::{
            DescriptionRequest, DescriptionResponseBuilder, SearchRequestExtended,
        };

        for is_old in [true, false] {
            let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("a loopback socket");
            let SocketAddr::V4(at) = server.local_addr().expect("a bound socket") else { panic!("an IPv4 socket") };

            let serving = tokio::spawn(async move {
                let families = [ServiceFamily::Core, ServiceFamily::Tunneling];

                for _ in 0..2 {
                    let mut datagram = [0u8; 64];
                    let (length, from) = server.recv_from(&mut datagram).await.expect("a request");
                    let datagram = &datagram[..length];

                    let (mut plain, mut extended) = (datagram, datagram);
                    let answer = if plain.parse::<DescriptionRequest>().is_ok() {
                        let services = services(&families);
                        let builder = DescriptionResponseBuilder::new(device("Old"), &services);
                        let mut octets = vec![0u8; builder.bytes_len()];
                        {
                            let mut slice: &mut [u8] = &mut octets;
                            slice.serialize(&builder);
                        }
                        octets
                    } else {
                        extended.parse::<SearchRequestExtended<&[u8]>>().expect("an extended request");
                        if is_old {
                            continue;
                        }
                        let own = HPAI::Ipv4Udp { addr: Ipv4Addr::new(10, 0, 0, 9), port: 3671 };
                        extended_response(own, "New", &families, &[ServiceFamily::Tunneling])
                    };
                    server.send_to(&answer, from).await.expect("an answer");
                }
            });

            let found = ask_server(at, Duration::from_secs(3)).await.expect("the request goes out");
            serving.await.expect("the server ran");

            let found = found.expect("the server answered");
            assert_eq!(found.name, if is_old { "Old" } else { "New" });
            let InterfaceAccess::Ip { control, tunnelling, secured, .. } = found.access else { panic!("a server") };
            assert_eq!((control, tunnelling, secured.tunnelling), (at, true, !is_old));
        }
    }

    #[tokio::test]
    async fn a_server_that_is_not_there_is_none() {
        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("a loopback socket");
        let SocketAddr::V4(at) = silent.local_addr().expect("a bound socket") else { panic!("an IPv4 socket") };

        assert_eq!(ask_server(at, Duration::from_millis(100)).await.expect("the request goes out"), None);
    }

    #[cfg(feature = "usb")]
    #[test]
    fn usb_interfaces_of_one_model_are_told_apart() {
        let stick = |path: &str| {
            let access = InterfaceAccess::Usb { vendor_id: 0x147B, product_id: 0x5120, path: path.into() };
            FoundInterface::new("Stick", access)
        };
        let bus = "/sys/devices/pci0000:00/0000:00:14.0/usb1";
        let first = stick(&format!("{bus}/1-4/1-4:1.0/0003:147B:5120.0005/hidraw/hidraw3"));
        let again = stick(&format!("{bus}/1-4/1-4:1.1/0003:147B:5120.0006/hidraw/hidraw4"));
        let second = stick(&format!("{bus}/1-4.2/1-4.2:1.0/0003:147B:5120.0007/hidraw/hidraw5"));

        let mut found = vec![first.clone(), first.clone(), again, second.clone()];
        keep_one_of_each(&mut found);
        assert_eq!(found, [first.clone(), second]);

        let InterfaceAccess::Usb { path, .. } = &first.access else { panic!("a USB interface") };
        let target = first.target();
        assert!(matches!(target, Some(BusTarget::Usb(crate::connector::UsbSelector::Path(chosen))) if chosen == *path));
    }
}
