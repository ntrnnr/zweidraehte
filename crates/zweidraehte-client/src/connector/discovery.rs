//! Discover KNXnet/IP servers on the local network and KNX USB interfaces on the
//! host.
//!
//! Use discovery to populate an interface picker. A caller that already has an
//! endpoint can open it directly.
//!
//! ```text
//! search_ip:   SEARCH_REQUEST to the system setup multicast address
//!                -> a SEARCH_RESPONSE from each server, until the wait is over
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
use zweidraehte_proto::messages::knxip::substructs::{HPAI, KNXMedium, ServiceFamily};
use zweidraehte_proto::messages::knxip::{SearchRequestBuilder, SearchResponse};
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
    /// interface, which says it only once it is opened.
    pub individual_address: Option<IndividualAddress>,
    /// Bus medium, if advertised by the interface.
    pub medium: Option<BusMedium>,
    /// KNX serial number, if advertised by the interface.
    pub serial_number: Option<[u8; 6]>,
    /// Transport used to access the interface.
    pub access: InterfaceAccess,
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
    },
    /// A KNX USB interface, by its USB vendor and product ID.
    Usb { vendor_id: u16, product_id: u16 },
}

impl FoundInterface {
    /// An interface of `name` reached by `access` that said nothing more
    /// about itself, for frontends that replay or simulate a search.
    pub fn new(name: impl Into<String>, access: InterfaceAccess) -> Self {
        Self { name: name.into(), individual_address: None, medium: None, serial_number: None, access }
    }

    /// Construct a tunnel or USB target from this discovery result. A routing-only
    /// server also needs an individual address for the tool, which discovery cannot
    /// supply. Return `None` for such a server or when USB support is unavailable
    /// for a USB target.
    // TODO: a server that takes secure tunnels only is not told apart
    // from a plain one; the extended search says which services a server
    // secures.
    pub fn target(&self) -> Option<BusTarget> {
        match self.access {
            InterfaceAccess::Ip { control, tunnelling: true, .. } => Some(BusTarget::Ip(control)),
            InterfaceAccess::Ip { .. } => None,
            #[cfg(feature = "usb")]
            InterfaceAccess::Usb { vendor_id, product_id } => {
                Some(BusTarget::Usb(super::UsbSelector::VidPid { vendor_id, product_id }))
            }
            #[cfg(not(feature = "usb"))]
            InterfaceAccess::Usb { .. } => None,
        }
    }
}

impl FoundInterface {
    /// Construct a plaintext device-management target when the server supports
    /// version 2. For a device requiring secure management, use
    /// [`SecureTunnelTarget::device_management_from_keyring`](super::SecureTunnelTarget)
    /// with its keyring entry.
    pub fn device_management_target(&self) -> Option<BusTarget> {
        match self.access {
            InterfaceAccess::Ip { control, device_management: Some(version), .. } if version >= 2 => {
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
    // A server answers to the endpoint the request names. The address the
    // machine would send from is asked of its routes by a socket that
    // sends nothing: connecting a datagram socket only looks the route up.
    let local = if search.interface.is_unspecified() {
        let probe = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        probe.connect(search.destination)?;

        match probe.local_addr()? {
            SocketAddr::V4(local) => *local.ip(),
            SocketAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        }
    } else {
        search.interface
    };

    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::V4(SocketAddrV4::new(local, 0)).into())?;

    // Outgoing multicast follows the default route unless pinned.
    if !local.is_unspecified() && search.destination.ip().is_multicast() {
        socket.set_multicast_if_v4(&local)?;
    }

    let socket = UdpSocket::from_std(socket.into())?;

    let SocketAddr::V4(endpoint) = socket.local_addr()? else {
        unreachable!("a socket bound to an IPv4 address has one");
    };

    socket.send_to(&search_request(endpoint), search.destination).await?;

    let mut found: Vec<FoundInterface> = Vec::new();
    let deadline = Instant::now() + search.wait;

    let mut datagram = [0u8; 1024];

    loop {
        let received = tokio::time::timeout_at(deadline, socket.recv_from(&mut datagram)).await;

        let Ok(received) = received else { break };
        let (length, SocketAddr::V4(sender)) = received? else { continue };

        // Whatever else arrives on the port is not an answer to a search.
        let Some(interface) = search_response(&datagram[..length], sender) else { continue };

        // A server that answers on several of its addresses, or twice, is
        // one interface for each endpoint it names.
        if !found.iter().any(|known| known.access == interface.access) {
            found.push(interface);
        }
    }

    Ok(found)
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

/// The interface a SEARCH_RESPONSE from `sender` describes. `None` for a
/// datagram that is none.
fn search_response(datagram: &[u8], sender: SocketAddrV4) -> Option<FoundInterface> {
    let mut slice = datagram;
    let response = slice.parse::<SearchResponse<&[u8]>>().ok()?;

    // A server behind address translation names no endpoint of its own:
    // it is reached where its answer came from.
    let control = match response.control_endpoint {
        HPAI::Ipv4Udp { addr, port } | HPAI::Ipv4Tcp { addr, port } if !addr.is_unspecified() && port != 0 => {
            SocketAddrV4::new(addr, port)
        }
        _ => sender,
    };

    let device = &response.device_hardware;
    let offers = |family: ServiceFamily| response.supported_services.iter().any(|service| service.family == family);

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

    Some(FoundInterface {
        name: name.trim().to_owned(),
        individual_address: Some(device.individual_address),
        medium,
        serial_number: Some(device.knx_serial_number).filter(|serial| *serial != [0; 6]),
        access: InterfaceAccess::Ip {
            control,
            tunnelling: offers(ServiceFamily::Tunneling),
            routing: offers(ServiceFamily::Routing).then_some(device.routing_multicast_address),
            device_management: response
                .supported_services
                .iter()
                .filter(|service| service.family == ServiceFamily::DeviceManagement)
                .map(|service| service.version)
                .max(),
        },
    })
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

/// The KNX USB interfaces plugged into this machine, by the vendor and
/// product IDs known to be KNX interfaces.
///
/// # Errors
///
/// The machine's HID devices cannot be listed.
// TODO: two interfaces of one vendor and product are found as two and
// opened as the first; a selector by serial number or path tells them
// apart.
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
            access: InterfaceAccess::Usb { vendor_id: device.vendor_id, product_id: device.product_id },
        };

        // An interface with several HID collections is listed once for
        // each; it is one interface.
        if !found.contains(&interface) {
            found.push(interface);
        }
    }

    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zweidraehte_proto::messages::knxip::substructs::{DeviceInformation, DeviceStatus, SupportedService};
    use zweidraehte_proto::messages::knxip::{SearchRequest, SearchResponseBuilder};

    /// The SEARCH_RESPONSE of a server at `control` that offers `families`.
    fn response(control: HPAI, name: &str, families: &[ServiceFamily]) -> Vec<u8> {
        let mut friendly_name = [0u8; 30];
        friendly_name[..name.len()].copy_from_slice(name.as_bytes());

        let device = DeviceInformation {
            medium: KNXMedium::TP1,
            device_status: DeviceStatus::None,
            individual_address: IndividualAddress::new(1, 1, 0),
            project_installation_identifier: 0,
            knx_serial_number: [0x00, 0xFA, 1, 2, 3, 4],
            routing_multicast_address: SYSTEM_SETUP_MULTICAST_ADDRESS,
            mac_address: Default::default(),
            friendly_name,
        };
        let services: Vec<SupportedService> = families
            .iter()
            .map(|family| SupportedService {
                family: *family,
                // Device management is offered in its version with
                // the cEMI transport layer.
                version: if *family == ServiceFamily::DeviceManagement { 2 } else { 1 },
            })
            .collect();

        let builder = SearchResponseBuilder::new(control, device, &services);
        let mut octets = vec![0u8; builder.bytes_len()];
        {
            let mut slice: &mut [u8] = &mut octets;
            slice.serialize(&builder);
        }

        octets
    }

    #[test]
    fn an_answer_describes_the_server_and_what_it_offers() {
        let sender = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 20), 3671);
        let named = HPAI::Ipv4Udp { addr: Ipv4Addr::new(192, 168, 1, 21), port: 3671 };
        let found =
            search_response(&response(named, "Line 1", &[ServiceFamily::Core, ServiceFamily::Tunneling]), sender)
                .expect("a search response");

        assert_eq!(found.name, "Line 1");
        assert_eq!(found.individual_address, Some(IndividualAddress::new(1, 1, 0)));
        assert_eq!(found.medium, Some(BusMedium::Tp1));
        assert_eq!(found.serial_number, Some([0x00, 0xFA, 1, 2, 3, 4]));

        // The endpoint the server names goes before where it answered from.
        let control = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 21), 3671);
        assert_eq!(found.access, InterfaceAccess::Ip {
            control,
            tunnelling: true,
            routing: None,
            device_management: None
        });
        assert!(matches!(found.target(), Some(BusTarget::Ip(target)) if target == control));

        // A server that offers device management says in which version.
        let managed = search_response(
            &response(named, "Router", &[ServiceFamily::Core, ServiceFamily::DeviceManagement]),
            sender,
        )
        .expect("a search response");

        assert!(matches!(managed.access, InterfaceAccess::Ip { device_management: Some(2), .. }));
        assert!(matches!(managed.device_management_target(), Some(BusTarget::IpDeviceManagement(_))));
        assert!(found.device_management_target().is_none());

        // A server behind address translation is reached where it answered
        // from; one that only routes cannot be opened without an address.
        let unnamed = HPAI::Ipv4Udp { addr: Ipv4Addr::UNSPECIFIED, port: 0 };
        let router =
            search_response(&response(unnamed, "Router", &[ServiceFamily::Core, ServiceFamily::Routing]), sender)
                .expect("a search response");

        assert_eq!(router.access, InterfaceAccess::Ip {
            control: sender,
            tunnelling: false,
            routing: Some(SYSTEM_SETUP_MULTICAST_ADDRESS),
            device_management: None
        });
        assert!(router.target().is_none());

        // Anything else on the port is passed over.
        assert!(search_response(&search_request(sender), sender).is_none());
        assert!(search_response(&[], sender).is_none());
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
            device_management: None
        });
    }

    /// The device of a serial number is the server that names it; another
    /// number finds nothing.
    #[tokio::test]
    async fn a_search_on_several_networks_finds_each_server_once_and_passes_over_a_dead_one() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("a loopback socket");

        let SocketAddr::V4(at) = server.local_addr().expect("a bound socket") else { panic!("an IPv4 socket") };

        let serving = tokio::spawn(async move {
            // Both searches reach it, and it answers both.
            for _ in 0..2 {
                let mut datagram = [0u8; 64];
                let (length, _) = server.recv_from(&mut datagram).await.expect("a request");

                let mut slice = &datagram[..length];
                let request = slice.parse::<SearchRequest>().expect("a search request");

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
}
