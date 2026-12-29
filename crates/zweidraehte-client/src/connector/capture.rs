//! Listening to a bus without a way to send.
//!
//! [`KnxBus`](crate::KnxBus) is no source for a monitor: it drops what is
//! wrongly secured or repeated, and keeps sequence numbers of what it sees. A
//! [`CaptureConnection`] passes on every cEMI message of the interface as it
//! came. A monitor that has to send as well takes a bus with a
//! [tap](KnxBusBuilder::with_tap), opened by [`KnxBusBuilder::connect_timed`].

use std::net::SocketAddrV4;
use std::time::Duration;

use zweidraehte_proto::encoding::cemi::{AdditionalInfoIter, AdditionalInfoType, BusmonitorStatus, CemiMessageCode};

use crate::bus::{BusError, BusResult, KnxBus, KnxBusBuilder};
use crate::connector::ip_device_management::ask_time_base;
use crate::connector::{
    BusMedium, BusTarget, DeviceManagementTarget, FoundInterface, InterfaceAccess, IpRoutingConnector,
    IpSecureTunnelConnector, IpTunnelConnector, KnxConnector, SecureTunnelTarget, ask_server,
};

/// How long a server has to describe itself. It is asked first, so a server that
/// does not answer delays the capture by as much.
const DESCRIPTION_TIMEOUT: Duration = Duration::from_secs(1);

/// The only user that a server gives a secured device management connection
/// (03/08/09 §2.3.1).
const MANAGEMENT_USER: u8 = 1;

/// How long a secure tunnel may take to open. The states behind it have
/// shorter limits of their own, but nothing else limits the TCP connection.
const SECURE_OPEN_TIMEOUT: Duration = Duration::from_secs(20);

/// What a [`CaptureConnection`] listens to. Exhaustive by design: these are
/// the two ways an interface can deliver traffic that a monitor has a use for.
/// The raw mode of the standard shows less than the bus monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaptureMode {
    /// What the interface passes on to its clients, as `L_Data`. Telegrams
    /// between two other devices are usually not among it (03/06/03, table 13).
    Telegrams,
    /// Every frame on the medium with its acknowledgements, as
    /// `L_Busmon.ind`. The interface may give no other service meanwhile
    /// (03/08/04 §2.2.4).
    BusMonitor,
}

/// What [`CaptureConnection::recv`] returns.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Captured {
    /// A cEMI message as the interface delivered it.
    Frame(Vec<u8>),
    /// The interface missed frames before the next one, as many as it says.
    Lost(Option<u16>),
}

/// A connection to an interface that only listens.
///
/// It has no way to send, whatever the interface would allow. Close it with
/// [`close`](Self::close): a USB interface that is dropped stays in bus monitor
/// mode, and a tunnel stays taken until the server misses its heartbeat.
pub struct CaptureConnection {
    access: Access,
    mode: CaptureMode,
    medium: Option<BusMedium>,
    /// See [`time_base`](Self::time_base).
    time_base: Option<u32>,
    /// A frame whose [`Captured::Lost`] went out ahead of it.
    pending: Option<Vec<u8>>,
}

/// The connectors that can listen. `KnxConnector` returns futures of unnamed
/// types, so there is no trait object of it.
enum Access {
    Tunnel(Box<IpTunnelConnector>),
    SecureTunnel(Box<IpSecureTunnelConnector>),
    Routing(Box<IpRoutingConnector>),
    #[cfg(feature = "usb")]
    Usb(Box<super::UsbConnector>),
}

impl CaptureConnection {
    /// Open `target` for listening in `mode`.
    ///
    /// # Errors
    ///
    /// [`BusMonitorRefused`](BusError::BusMonitorRefused) if the interface has
    /// no bus monitor mode, which shows only here.
    /// [`Unsupported`](BusError::Unsupported) for device management, which is
    /// no way to a bus, and for bus monitor mode over routing. Otherwise the
    /// errors of the connection.
    pub async fn open(target: &BusTarget, mode: CaptureMode) -> BusResult<Self> {
        // These questions come ahead of the tunnel. A server may do nothing else
        // while it has one for bus monitor mode (03/08/04 §2.2.4), and one that
        // brings telegrams ends if nobody acknowledges them meanwhile.
        let (described_medium, time_base) = match target {
            BusTarget::Ip(server) => ask_about(*server, None).await,
            BusTarget::IpSecureTunnel(target) => ask_about(target.server, Some(target)).await,
            _ => (None, None),
        };

        let (access, medium) = match (target, mode) {
            (BusTarget::Ip(server), CaptureMode::Telegrams) => {
                let (connector, info) = IpTunnelConnector::connect(*server).await?;

                (Access::Tunnel(Box::new(connector)), info.medium)
            }
            (BusTarget::Ip(server), CaptureMode::BusMonitor) => {
                let (connector, _) = IpTunnelConnector::connect_bus_monitor(*server).await?;

                (Access::Tunnel(Box::new(connector)), described_medium)
            }

            // A TCP connection that is given up leaves nothing behind: the
            // server ends what was in it (03/08/02 §8.4.3.3).
            (BusTarget::IpSecureTunnel(target), CaptureMode::Telegrams) => {
                let open = IpSecureTunnelConnector::connect(target.clone());
                let (connector, info) =
                    tokio::time::timeout(SECURE_OPEN_TIMEOUT, open).await.map_err(|_| BusError::Timeout)??;

                (Access::SecureTunnel(Box::new(connector)), info.medium)
            }
            (BusTarget::IpSecureTunnel(target), CaptureMode::BusMonitor) => {
                let open = IpSecureTunnelConnector::connect_bus_monitor(target.clone());
                let (connector, _) =
                    tokio::time::timeout(SECURE_OPEN_TIMEOUT, open).await.map_err(|_| BusError::Timeout)??;

                (Access::SecureTunnel(Box::new(connector)), described_medium)
            }

            (BusTarget::IpRouting(target), CaptureMode::Telegrams) => {
                let (mut connector, info) = IpRoutingConnector::connect(*target).await?;
                connector.keep_own_frames();

                (Access::Routing(Box::new(connector)), info.medium)
            }
            (BusTarget::IpRouting(_), CaptureMode::BusMonitor) => {
                return Err(BusError::Unsupported("bus monitor mode over KNXnet/IP routing"));
            }

            #[cfg(feature = "usb")]
            (BusTarget::Usb(selector), CaptureMode::Telegrams) => {
                let (mut connector, info) = super::UsbConnector::connect(selector).await?;
                connector.read_time_base().await;

                (Access::Usb(Box::new(connector)), info.medium)
            }
            #[cfg(feature = "usb")]
            (BusTarget::Usb(selector), CaptureMode::BusMonitor) => {
                let (connector, info) = super::UsbConnector::connect_bus_monitor(selector).await?;

                (Access::Usb(Box::new(connector)), info.medium)
            }

            (BusTarget::IpDeviceManagement(_), _) => {
                return Err(BusError::Unsupported("listening to a bus over device management"));
            }
        };

        let time_base = match &access {
            #[cfg(feature = "usb")]
            Access::Usb(connector) => connector.time_base(),
            _ => time_base,
        };

        Ok(Self { access, mode, medium, time_base, pending: None })
    }

    pub fn mode(&self) -> CaptureMode {
        self.mode
    }

    /// The medium behind the interface, which decides how the raw frames of
    /// bus monitor mode are built. `None` if the interface does not say.
    pub fn medium(&self) -> Option<BusMedium> {
        self.medium
    }

    /// How many nanoseconds a tick of the interface's extended timestamps takes
    /// (additional information 06h, 03/06/03 §4.1.4.3.3). `None` if it did not
    /// say, or could not be asked: a KNXnet/IP server that secures its device
    /// management answers only the management user. Over routing there are many
    /// servers, and no telling whose count it would be.
    pub fn time_base(&self) -> Option<u32> {
        self.time_base
    }

    /// Wait for the next message, and keep the connection alive meanwhile: a
    /// call has to be pending most of the time, or the server gives up.
    ///
    /// Cancel-safe: dropping the future loses nothing.
    ///
    /// # Errors
    ///
    /// The connection is lost, and later calls fail as well.
    pub async fn recv(&mut self) -> BusResult<Captured> {
        if let Some(frame) = self.pending.take() {
            return Ok(Captured::Frame(frame));
        }

        let captured = match &mut self.access {
            Access::Tunnel(connector) => Captured::Frame(connector.recv_cemi().await?),
            Access::SecureTunnel(connector) => Captured::Frame(connector.recv_cemi().await?),
            Access::Routing(connector) => connector.recv_captured().await?,
            #[cfg(feature = "usb")]
            Access::Usb(connector) => Captured::Frame(connector.recv_cemi().await?),
        };

        // In bus monitor mode the report comes with the frame after the gap.
        Ok(match captured {
            Captured::Frame(frame) if follows_a_loss(&frame) => {
                self.pending = Some(frame);

                Captured::Lost(None)
            }
            captured => captured,
        })
    }

    /// Give the interface back as it was, out of bus monitor mode.
    ///
    /// # Errors
    ///
    /// The interface did not confirm it. A USB interface may then still be in
    /// bus monitor mode, until something opens it again.
    pub async fn close(mut self) -> BusResult<()> {
        match &mut self.access {
            Access::Tunnel(connector) => connector.close().await,
            Access::SecureTunnel(connector) => connector.close().await,
            Access::Routing(connector) => connector.close().await,
            #[cfg(feature = "usb")]
            Access::Usb(connector) => connector.close().await,
        }
    }
}

impl KnxBusBuilder {
    /// Open a built-in endpoint like [`connect`](Self::connect), and ask first
    /// how many nanoseconds a tick of its extended timestamps takes. `None` for
    /// the latter is as with [`CaptureConnection::time_base`].
    ///
    /// This is for a [tap](Self::with_tap) that wants exact times. Nothing has
    /// reached it yet when this returns to a runtime of one thread.
    pub async fn connect_timed(self, target: &BusTarget) -> BusResult<(KnxBus, Option<u32>)> {
        match target {
            BusTarget::Ip(server) => {
                let (_, time_base) = ask_about(*server, None).await;

                Ok((self.connect(target).await?, time_base))
            }
            BusTarget::IpSecureTunnel(tunnel) => {
                let (_, time_base) = ask_about(tunnel.server, Some(tunnel)).await;
                let bus = tokio::time::timeout(SECURE_OPEN_TIMEOUT, self.connect(target)).await;

                Ok((bus.map_err(|_| BusError::Timeout)??, time_base))
            }
            #[cfg(feature = "usb")]
            BusTarget::Usb(selector) => {
                let (mut connector, info) = super::UsbConnector::connect(selector).await?;
                connector.read_time_base().await;
                let time_base = connector.time_base();

                Ok((self.attach(connector, info), time_base))
            }
            // There is none over routing, and nothing to time on a connection
            // to a device itself.
            BusTarget::IpRouting(_) | BusTarget::IpDeviceManagement(_) => Ok((self.connect(target).await?, None)),
        }
    }
}

/// The medium that `server` is on and the time base of its timestamps, as far
/// as it says. `tunnel` is how a secure tunnel to it would be opened.
///
/// A tunnel is asked for the medium over the tunnelling features, but one for bus
/// monitor mode may have none.
async fn ask_about(server: SocketAddrV4, tunnel: Option<&SecureTunnelTarget>) -> (Option<BusMedium>, Option<u32>) {
    let found = match ask_server(server, DESCRIPTION_TIMEOUT).await {
        Ok(Some(found)) => found,
        Ok(None) => return (None, None),
        Err(error) => {
            log::debug!("{server} was not asked about itself: {error}");

            return (None, None);
        }
    };

    let time_base = match management_of(&found, server, tunnel) {
        Some(target) => ask_time_base(&target).await.unwrap_or_else(|error| {
            log::debug!("{server} did not report its time base: {error}");

            None
        }),
        None => None,
    };

    (found.medium, time_base)
}

/// The device management connection that `found` would give to a client with the
/// credentials of `tunnel`, if any.
fn management_of(
    found: &FoundInterface,
    server: SocketAddrV4,
    tunnel: Option<&SecureTunnelTarget>,
) -> Option<DeviceManagementTarget> {
    // Local management is in every version (03/08/03 §4.2.5).
    let InterfaceAccess::Ip { device_management: Some(_), secured, .. } = found.access else { return None };
    if !secured.device_management {
        return Some(DeviceManagementTarget::Plain(server));
    }

    tunnel
        .filter(|tunnel| tunnel.credentials.user_id == MANAGEMENT_USER)
        .map(|tunnel| DeviceManagementTarget::Secure(tunnel.clone()))
}

/// The value of `PID_TIME_BASE`: nanoseconds in two octets (03/05/01 §4.7.5).
pub(super) fn time_base_from(value: &[u8]) -> Option<u32> {
    <[u8; 2]>::try_from(value).ok().map(|octets| u16::from_be_bytes(octets).into())
}

/// Whether `cemi` is a frame of bus monitor mode whose status says that others
/// were lost before it (03/06/03 §4.1.5.8.1).
fn follows_a_loss(cemi: &[u8]) -> bool {
    let [code, length, rest @ ..] = cemi else { return false };

    if CemiMessageCode::from(*code) != CemiMessageCode::LBusmonInd {
        return false;
    }

    AdditionalInfoIter::new(rest.get(..usize::from(*length)).unwrap_or_default())
        .filter(|info| info.info_type == AdditionalInfoType::BusmonitorStatus)
        .filter_map(|info| info.data.first())
        .any(|status| BusmonitorStatus::from(*status).lost)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use tokio::net::UdpSocket;
    use zweidraehte_proto::encoding::cemi::CemiLocalMgmtBuilder;
    use zweidraehte_proto::messages::knxip::substructs::{
        CRD, CRI, DeviceManagementCRD, HPAI, ServiceFamily, TunnelingCRD, TunnelingLayer,
    };
    use zweidraehte_proto::messages::knxip::{
        ConnectRequest, ConnectResponseBuilder, ConnectionStatus, DeviceConfigurationAckBuilder,
        DeviceConfigurationRequestBuilder, DisconnectResponseBuilder, KNXnetIPServiceType, TunnelingRequestBuilder,
        peek_service_type,
    };
    use zweidraehte_proto::util::packets::{ParseBuffer, SerializablePacket, SerializeBuffer};

    use super::*;
    use crate::IndividualAddress;
    use crate::connector::discovery::tests::extended_response;
    use crate::connector::{RoutingTarget, SecureCredentials, SecuredServices};

    const CHANNEL: u8 = 7;

    fn octets(packet: &impl SerializablePacket) -> Vec<u8> {
        let mut octets = vec![0; packet.bytes_len()];
        let mut slice: &mut [u8] = &mut octets;
        slice.serialize(packet);

        octets
    }

    /// A server for one connection, which answers the connection request with
    /// `status`, sends `frames` and stops once it is told to disconnect.
    async fn serve(server: UdpSocket, status: ConnectionStatus, frames: Vec<Vec<u8>>) -> TunnelingLayer {
        let SocketAddr::V4(at) = server.local_addr().expect("a bound socket") else { panic!("an IPv4 socket") };
        let here = HPAI::Ipv4Udp { addr: *at.ip(), port: at.port() };
        let mut layer = None;
        let mut datagram = [0; 256];

        loop {
            let (length, client) = server.recv_from(&mut datagram).await.expect("a datagram");
            let request = &datagram[..length];

            match peek_service_type(request) {
                Ok(KNXnetIPServiceType::SearchRequestExtended) => {
                    let families = [ServiceFamily::Core, ServiceFamily::Tunneling];
                    let answer = extended_response(here, "Line", &families, &[]);
                    server.send_to(&answer, client).await.expect("an answer");
                }
                Ok(KNXnetIPServiceType::ConnectRequest) => {
                    let connect = { request }.parse::<ConnectRequest>().expect("a CONNECT_REQUEST");
                    let CRI::Tunnel(tunnel) = connect.cri else { panic!("a tunnel") };
                    let refused = status != ConnectionStatus::NoError;

                    let crd = CRD::Tunnel(TunnelingCRD::new(IndividualAddress::new(1, 1, 250)));
                    let answer = ConnectResponseBuilder::new(CHANNEL, status, here, (!refused).then_some(crd));
                    server.send_to(&octets(&answer), client).await.expect("an answer");

                    if refused {
                        return tunnel.knx_layer;
                    }

                    layer = Some(tunnel.knx_layer);
                    for (sequence, frame) in (0..).zip(&frames) {
                        let request = TunnelingRequestBuilder::with_payload(CHANNEL, sequence, frame);
                        server.send_to(&octets(&request), client).await.expect("a frame");
                    }
                }
                Ok(KNXnetIPServiceType::DisconnectRequest) => {
                    let answer = DisconnectResponseBuilder::new(CHANNEL, ConnectionStatus::NoError);
                    server.send_to(&octets(&answer), client).await.expect("an answer");

                    return layer.expect("it was connected");
                }
                _ => {}
            }
        }
    }

    async fn loopback() -> (UdpSocket, BusTarget) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("a loopback socket");
        let SocketAddr::V4(at) = socket.local_addr().expect("a bound socket") else { panic!("an IPv4 socket") };

        (socket, BusTarget::Ip(at))
    }

    #[tokio::test]
    async fn bus_monitor_mode_delivers_raw_frames_with_the_medium_and_the_gaps() {
        let (socket, target) = loopback().await;
        let acknowledge = vec![0x2B, 0x03, 0x03, 0x01, 0x00, 0xCC];
        let after_a_gap = vec![0x2B, 0x03, 0x03, 0x01, 0x09, 0x0C];
        let frames = vec![acknowledge.clone(), after_a_gap.clone()];
        let server = tokio::spawn(serve(socket, ConnectionStatus::NoError, frames));

        let mut capture = CaptureConnection::open(&target, CaptureMode::BusMonitor).await.expect("it opens");
        assert_eq!(capture.medium(), Some(BusMedium::Tp1));

        for expected in [Captured::Frame(acknowledge), Captured::Lost(None), Captured::Frame(after_a_gap)] {
            assert_eq!(capture.recv().await.expect("a message"), expected);
        }

        capture.close().await.expect("the server confirms");
        assert_eq!(server.await.expect("the server ran"), TunnelingLayer::BusMonitor);
    }

    /// Describe itself as a server with device management, and give one such
    /// connection, or refuse it with `status`. `answer` is what follows the
    /// property in the confirmation. Returns once the connection is closed.
    async fn serve_management(server: &UdpSocket, status: ConnectionStatus, answer: (u16, &[u8])) {
        let SocketAddr::V4(at) = server.local_addr().expect("a bound socket") else { panic!("an IPv4 socket") };
        let here = HPAI::Ipv4Udp { addr: *at.ip(), port: at.port() };
        let mut datagram = [0; 256];

        loop {
            let (length, client) = server.recv_from(&mut datagram).await.expect("a datagram");
            let request = &datagram[..length];
            let send = async |packet: Vec<u8>| {
                server.send_to(&packet, client).await.expect("an answer");
            };

            match peek_service_type(request) {
                Ok(KNXnetIPServiceType::SearchRequestExtended) => {
                    let families = [ServiceFamily::Core, ServiceFamily::DeviceManagement, ServiceFamily::Tunneling];
                    send(extended_response(here, "Line", &families, &[])).await;
                }
                Ok(KNXnetIPServiceType::ConnectRequest) => {
                    let connect = { request }.parse::<ConnectRequest>().expect("a CONNECT_REQUEST");
                    assert!(matches!(connect.cri, CRI::DeviceManagement(_)), "the question comes first");

                    let refused = status != ConnectionStatus::NoError;
                    let crd = (!refused).then_some(CRD::DeviceManagement(DeviceManagementCRD));
                    send(octets(&ConnectResponseBuilder::new(CHANNEL, status, here, crd))).await;
                    if refused {
                        return;
                    }
                }
                Ok(KNXnetIPServiceType::DeviceConfigurationRequest) => {
                    // M_PropRead.req for one element of PID 55 of the cEMI
                    // server object (03/06/03 §4.1.7.3.2).
                    assert_eq!(request[10..], [0xFC, 0x00, 0x08, 0x01, 0x37, 0x10, 0x01]);
                    send(octets(&DeviceConfigurationAckBuilder::new(CHANNEL, 0, ConnectionStatus::NoError))).await;

                    let (count, data) = answer;
                    let confirmation = CemiLocalMgmtBuilder {
                        message_code: CemiMessageCode::MPropReadCon,
                        object_type: 8,
                        object_instance: 1,
                        property_id: 55,
                        count,
                        start_index: 1,
                        data,
                    };
                    let confirmation = octets(&confirmation);
                    send(octets(&DeviceConfigurationRequestBuilder::with_payload(CHANNEL, 0, &confirmation))).await;
                }
                Ok(KNXnetIPServiceType::DisconnectRequest) => {
                    send(octets(&DisconnectResponseBuilder::new(CHANNEL, ConnectionStatus::NoError))).await;

                    return;
                }
                _ => {}
            }
        }
    }

    #[tokio::test]
    async fn a_server_is_asked_for_its_time_base_before_the_tunnel_is_opened() {
        const VOID_DP: &[u8] = &[0x07];

        for (status, answer, time_base) in [
            (ConnectionStatus::NoError, (1, &[0x03, 0xE8][..]), Some(1000)),
            (ConnectionStatus::NoError, (0, VOID_DP), None),
            (ConnectionStatus::NoMoreConnections, (0, VOID_DP), None),
        ] {
            let (socket, target) = loopback().await;
            let frame = vec![0x2B, 0x03, 0x03, 0x01, 0x00, 0xCC];
            let frames = vec![frame.clone()];
            let server = tokio::spawn(async move {
                serve_management(&socket, status, answer).await;
                serve(socket, ConnectionStatus::NoError, frames).await
            });

            let mut capture = CaptureConnection::open(&target, CaptureMode::BusMonitor).await.expect("it opens");
            assert_eq!(capture.time_base(), time_base);
            assert_eq!(capture.medium(), Some(BusMedium::Tp1));
            assert_eq!(capture.recv().await.expect("a message"), Captured::Frame(frame));

            capture.close().await.expect("the server confirms");
            server.await.expect("the server ran");
        }
    }

    #[test]
    fn only_the_management_user_asks_a_server_that_secures_its_management() {
        let server = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 3671);
        let tunnel = |user_id| {
            let credentials = SecureCredentials { user_id, password_hash: [0; 16], device_authentication_code: None };
            SecureTunnelTarget::new(server, credentials)
        };
        let found = |device_management, is_secured| {
            let secured = SecuredServices { device_management: is_secured, ..SecuredServices::default() };

            FoundInterface::new("Line", InterfaceAccess::Ip {
                control: server,
                tunnelling: true,
                routing: None,
                device_management,
                secured,
            })
        };

        let open = found(Some(1), false);
        let plain = Some(DeviceManagementTarget::Plain(server));
        assert_eq!(management_of(&open, server, None), plain);
        assert_eq!(management_of(&open, server, Some(&tunnel(2))), plain);

        let closed = found(Some(2), true);
        assert_eq!(management_of(&closed, server, None), None);
        assert_eq!(management_of(&closed, server, Some(&tunnel(2))), None);
        assert_eq!(management_of(&closed, server, Some(&tunnel(1))), Some(DeviceManagementTarget::Secure(tunnel(1))));

        assert_eq!(management_of(&found(None, false), server, Some(&tunnel(1))), None);
    }

    #[test]
    fn a_time_base_has_two_octets() {
        assert_eq!(time_base_from(&[0x00, 0x7D]), Some(125));
        assert_eq!(time_base_from(&[]), None);
        assert_eq!(time_base_from(&[0x7D]), None);
    }

    #[tokio::test]
    async fn an_interface_without_bus_monitor_mode_is_told_from_other_refusals() {
        for status in [ConnectionStatus::LayerNotSupported, ConnectionStatus::NoMoreConnections] {
            let (socket, target) = loopback().await;
            let server = tokio::spawn(serve(socket, status, Vec::new()));

            let error = CaptureConnection::open(&target, CaptureMode::BusMonitor).await.err().expect("it is refused");
            match status {
                ConnectionStatus::LayerNotSupported => assert!(matches!(error, BusError::BusMonitorRefused)),
                _ => assert!(matches!(error, BusError::ConnectionRefused { .. })),
            }

            server.await.expect("the server ran");
        }
    }

    /// These are refused before anything is sent.
    #[tokio::test]
    async fn what_cannot_be_listened_to_is_unsupported() {
        let server = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 3671);
        let routing = BusTarget::IpRouting(RoutingTarget::new(IndividualAddress::new(1, 0, 250)));
        let management = BusTarget::IpDeviceManagement(DeviceManagementTarget::Plain(server));

        for (target, mode) in [(routing, CaptureMode::BusMonitor), (management, CaptureMode::Telegrams)] {
            let error = CaptureConnection::open(&target, mode).await.err().expect("it is refused");
            assert!(matches!(error, BusError::Unsupported(_)), "{error}");
        }
    }

    #[test]
    fn only_the_status_of_a_monitored_frame_tells_of_a_loss() {
        assert!(follows_a_loss(&[0x2B, 0x03, 0x03, 0x01, 0x08, 0xCC]));
        // The timestamp in front of the status is passed over.
        assert!(follows_a_loss(&[0x2B, 0x07, 0x04, 0x02, 0x08, 0x08, 0x03, 0x01, 0x08, 0xCC]));

        assert!(!follows_a_loss(&[0x2B, 0x03, 0x03, 0x01, 0xF7, 0xCC]));
        assert!(!follows_a_loss(&[0x29, 0x03, 0x03, 0x01, 0x08, 0xCC]));
        // Cut off, or without a status.
        assert!(!follows_a_loss(&[0x2B, 0x03, 0x03, 0x01]));
        assert!(!follows_a_loss(&[0x2B, 0x00, 0xCC]));
        assert!(!follows_a_loss(&[]));
    }
}
