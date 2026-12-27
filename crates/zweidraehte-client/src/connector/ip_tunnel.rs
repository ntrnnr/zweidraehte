//! KNX/IP tunneling connector: a thin tokio I/O shell around the sans-io
//! [`TunnelSession`].
//!
//! The shell owns the UDP socket and executes the session's effects; every
//! protocol decision (sequence numbers, ACK retries, heartbeat, disconnect
//! handling) is made by the state machine in
//! [`crate::connector::ip_tunnel::session`]. Received cEMI frames and send completions are
//! buffered in queues, which keeps `recv_cemi` cancel-safe: a dropped
//! future leaves the frame in the inbox for the next call.

use std::collections::VecDeque;
use std::net::{SocketAddr, SocketAddrV4};
use std::time::Instant;

use tokio::net::UdpSocket;

use crate::bus::{BusError as Error, BusResult as Result};
use crate::connector::ip_tunnel::session::{ConnectionKind, Effect, SessionError, Transport, TunnelSession};
use crate::connector::{ConnectorInfo, KnxConnector};
use zweidraehte_proto::messages::knxip::substructs::HPAI;
use zweidraehte_proto::messages::knxip::{KNXnetIPServiceType, peek_service_type};

/// Maximum size of a KNXnet/IP packet we expect to receive.
const MAX_PACKET_SIZE: usize = 512;

pub struct IpTunnelConnector {
    socket: UdpSocket,
    server: SocketAddrV4,
    session: TunnelSession,
    /// UDP packets the session asked us to send, not yet on the wire.
    outbox: VecDeque<Vec<u8>>,
    /// Received cEMI frames awaiting a `recv_cemi` call.
    inbox: VecDeque<Vec<u8>>,
    /// FIFO completions for `send_cemi` calls in flight.
    completions: VecDeque<core::result::Result<(), SessionError>>,
    /// First fatal session error; sticky — every later call reports it.
    fatal: Option<SessionError>,
    closed: bool,
}

/// The service a plain connection of `kind` asked `server` for, where the
/// server takes it only secured. A server that secures the service ignores
/// a plain request for it (03/08/09), so the connection times out with no
/// word of why; its answer to an extended search says why. `None` where it
/// does not answer that search or does not secure the service.
async fn secured_service(server: SocketAddrV4, kind: ConnectionKind) -> Option<&'static str> {
    let search = super::IpSearch::new().to(server).waiting(std::time::Duration::from_secs(1));
    let found = super::search_ip(search).await.ok()?;

    // Only the server asked answers; it may name another endpoint of its
    // own than the one it was asked at.
    let secured = found.iter().find_map(|interface| match interface.access {
        super::InterfaceAccess::Ip { secured, .. } => Some(secured),
        super::InterfaceAccess::Usb { .. } => None,
    })?;

    match kind {
        ConnectionKind::Tunnel(_) | ConnectionKind::BusMonitor if secured.tunnelling => Some("tunnelling"),
        ConnectionKind::DeviceManagement if secured.device_management => Some("device management"),
        _ => None,
    }
}

impl IpTunnelConnector {
    /// Open a tunneling connection to a KNX/IP interface.
    pub async fn connect(server: SocketAddrV4) -> Result<(Self, ConnectorInfo)> {
        Self::open(server, ConnectionKind::Tunnel(None)).await
    }

    /// Open a device management connection to the KNXnet/IP device at
    /// `server` (03/08/03): the frames it carries are the device's own
    /// cEMI local management and, where it offers that, its cEMI transport
    /// layer, not bus traffic. The info names no address: the device's
    /// own is read through the connection.
    pub async fn connect_device_management(server: SocketAddrV4) -> Result<(Self, ConnectorInfo)> {
        Self::open(server, ConnectionKind::DeviceManagement).await
    }

    /// Open a bus monitor tunnel (03/08/04 §2.2.4). Sending over it is not
    /// allowed (§2.4), so only [`CaptureConnection`](super::CaptureConnection)
    /// hands it out, which cannot.
    pub(super) async fn connect_bus_monitor(server: SocketAddrV4) -> Result<(Self, ConnectorInfo)> {
        Self::open(server, ConnectionKind::BusMonitor).await
    }

    async fn open(server: SocketAddrV4, kind: ConnectionKind) -> Result<(Self, ConnectorInfo)> {
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        let (session, effects) = TunnelSession::start_kind(Instant::now(), Transport::Udp, kind);

        let mut connector = Self {
            socket,
            server,
            session,
            outbox: VecDeque::new(),
            inbox: VecDeque::new(),
            completions: VecDeque::new(),
            fatal: None,
            closed: false,
        };
        let mut opened = connector.process_effects(effects);

        // Drive the handshake until the session reports Opened (the
        // connect timeout inside the session bounds this loop).
        while opened.is_none() {
            if let Some(err) = connector.fatal {
                if err == SessionError::ConnectTimeout
                    && let Some(service) = secured_service(server, kind).await
                {
                    return Err(Error::PlainConnectionToSecuredService { addr: server, service });
                }

                return Err(connector.map_error(err));
            }

            opened = connector.drive_once().await?;
        }

        let info = opened.expect("loop exits only with Some");

        Ok((connector, info))
    }

    /// Execute one batch of session effects. Returns the `Opened` info if
    /// this batch contained it.
    fn process_effects(&mut self, effects: Vec<Effect>) -> Option<ConnectorInfo> {
        let mut opened = None;

        for effect in effects {
            match effect {
                Effect::Send(packet) => self.outbox.push_back(packet),
                Effect::DeliverCemi(cemi) => self.inbox.push_back(cemi),
                Effect::SendComplete(result) => self.completions.push_back(result),
                Effect::Opened { assigned_address, max_apdu, medium } => {
                    opened = Some(ConnectorInfo::new(assigned_address, max_apdu).with_medium(medium));
                }
                Effect::Fatal(err) => self.fatal = Some(err),
                Effect::Closed => self.closed = true,
            }
        }

        opened
    }

    /// One step of the I/O loop: flush pending packets, then wait for
    /// either a received packet or the session's next timer.
    ///
    /// Cancel-safe: packets stay queued until their `send_to` succeeded
    /// (at worst a cancelled step re-sends one packet, which the tunneling
    /// protocol tolerates as a repeat), and received frames land in queues
    /// before this returns.
    async fn drive_once(&mut self) -> Result<Option<ConnectorInfo>> {
        self.flush().await?;

        let mut buf = [0u8; MAX_PACKET_SIZE];
        let effects = match self.session.next_deadline() {
            Some(deadline) => {
                match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), self.socket.recv_from(&mut buf))
                    .await
                {
                    Ok(received) => {
                        let (len, source) = received?;
                        self.handle_datagram(source, &buf[..len])
                    }
                    Err(_) => self.session.poll(Instant::now()),
                }
            }
            None => {
                let (len, source) = self.socket.recv_from(&mut buf).await?;
                self.handle_datagram(source, &buf[..len])
            }
        };

        let opened = self.process_effects(effects);

        // There is no next step after a failure, and a server that ended the
        // connection waits for the answer (03/08/02 §5.5). That it cannot be
        // sent is no news then: the failure is what gets reported.
        if self.fatal.is_some()
            && let Err(error) = self.flush().await
        {
            log::debug!("The end of the connection was not answered: {error}");
        }

        Ok(opened)
    }

    /// Send what the session wants sent.
    async fn flush(&mut self) -> Result<()> {
        while let Some(packet) = self.outbox.front() {
            let endpoint = if is_tunnel_packet(packet) {
                data_endpoint(self.server, self.session.data_endpoint())
            } else {
                self.server
            };
            self.socket.send_to(packet, SocketAddr::V4(endpoint)).await?;
            self.outbox.pop_front();
        }

        Ok(())
    }

    fn map_error(&self, err: SessionError) -> Error {
        match err {
            SessionError::Refused(status) => Error::ConnectionRefused { addr: self.server, status },
            SessionError::BusMonitorRefused => Error::BusMonitorRefused,
            SessionError::ConnectTimeout => Error::Timeout,
            SessionError::Malformed => Error::Parse("malformed CONNECT_RESPONSE"),
            SessionError::AckTimeout => Error::AckTimeout,
            SessionError::NegativeAck(_) => Error::NegativeConfirmation,
            SessionError::HeartbeatLost => Error::HeartbeatLost,
            SessionError::Disconnected => Error::Disconnected,
        }
    }

    fn handle_datagram(&mut self, source: SocketAddr, data: &[u8]) -> Vec<Effect> {
        if !accepts_source(self.server, self.session.data_endpoint(), source, data) {
            return Vec::new();
        }
        self.session.handle_packet(data, Instant::now())
    }
}

fn data_endpoint(server: SocketAddrV4, advertised: Option<HPAI>) -> SocketAddrV4 {
    match advertised {
        Some(HPAI::Ipv4Udp { addr, port }) => SocketAddrV4::new(
            if addr.is_unspecified() { *server.ip() } else { addr },
            if port == 0 { server.port() } else { port },
        ),
        _ => server,
    }
}

/// Whether `packet` travels on the data endpoint: the services of an open
/// tunnel or device management connection (03/08/02 §5.3).
fn is_tunnel_packet(packet: &[u8]) -> bool {
    matches!(
        peek_service_type(packet),
        Ok(KNXnetIPServiceType::TunnelingRequest
            | KNXnetIPServiceType::TunnelingAck
            | KNXnetIPServiceType::TunnelingFeatureGet
            | KNXnetIPServiceType::TunnelingFeatureResponse
            | KNXnetIPServiceType::TunnelingFeatureSet
            | KNXnetIPServiceType::TunnelingFeatureInfo
            | KNXnetIPServiceType::DeviceConfigurationRequest
            | KNXnetIPServiceType::DeviceConfigurationAck)
    )
}

fn accepts_source(server: SocketAddrV4, advertised: Option<HPAI>, source: SocketAddr, packet: &[u8]) -> bool {
    // Control traffic must come from the configured server. Tunnel traffic
    // also accepts its negotiated data endpoint; NAT zeros inherit the server.
    source == SocketAddr::V4(server)
        || is_tunnel_packet(packet) && source == SocketAddr::V4(data_endpoint(server, advertised))
}

impl KnxConnector for IpTunnelConnector {
    async fn send_cemi(&mut self, cemi: &[u8]) -> Result<()> {
        if let Some(err) = self.fatal {
            return Err(self.map_error(err));
        }

        let effects = self.session.send_cemi(cemi.to_vec(), Instant::now());
        self.process_effects(effects);

        loop {
            if let Some(result) = self.completions.pop_front() {
                return result.map_err(|e| self.map_error(e));
            }

            if let Some(err) = self.fatal {
                return Err(self.map_error(err));
            }

            self.drive_once().await?;
        }
    }

    async fn recv_cemi(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some(cemi) = self.inbox.pop_front() {
                return Ok(cemi);
            }

            if let Some(err) = self.fatal {
                return Err(self.map_error(err));
            }

            self.drive_once().await?;
        }
    }

    async fn close(&mut self) -> Result<()> {
        if self.fatal.is_some() || self.closed {
            return Ok(());
        }

        let effects = self.session.close(Instant::now());
        self.process_effects(effects);

        while !self.closed && self.fatal.is_none() {
            self.drive_once().await?;
        }

        Ok(())
    }
}

pub(crate) mod session;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// A server that takes tunnelling only secured says so to the extended
    /// search that follows a plain connection it left unanswered.
    #[tokio::test]
    async fn a_secured_server_is_named_as_the_cause_of_an_unanswered_connection() {
        use crate::connector::discovery::tests::extended_response;
        use zweidraehte_proto::messages::knxip::SearchRequestExtended;
        use zweidraehte_proto::messages::knxip::substructs::{HPAI, ServiceFamily};
        use zweidraehte_proto::util::packets::ParseBuffer;

        let families = [ServiceFamily::Core, ServiceFamily::Tunneling, ServiceFamily::DeviceManagement];

        for (secured, kind, cause) in [
            (&[ServiceFamily::Tunneling][..], ConnectionKind::Tunnel(None), Some("tunnelling")),
            (&[ServiceFamily::Tunneling][..], ConnectionKind::DeviceManagement, None),
            (&[][..], ConnectionKind::Tunnel(None), None),
        ] {
            let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("a loopback socket");

            let SocketAddr::V4(at) = server.local_addr().expect("a bound socket") else { panic!("an IPv4 socket") };

            let answer =
                extended_response(HPAI::Ipv4Udp { addr: *at.ip(), port: at.port() }, "Line", &families, secured);
            let serving = tokio::spawn(async move {
                // The plain search goes unanswered here; the extended one
                // is answered.
                loop {
                    let mut datagram = [0u8; 64];
                    let (length, _) = server.recv_from(&mut datagram).await.expect("a request");

                    let mut slice = &datagram[..length];
                    let Ok(request) = slice.parse::<SearchRequestExtended<&[u8]>>() else { continue };
                    let HPAI::Ipv4Udp { addr, port } = request.discovery_endpoint else { panic!("a UDP endpoint") };
                    server.send_to(&answer, (addr, port)).await.expect("an answer");

                    break;
                }
            });

            assert_eq!(secured_service(at, kind).await, cause, "{secured:?}, {kind:?}");
            serving.await.expect("the server ran");
        }
    }

    /// A server that ends the connection gets its answer, although nothing is
    /// received any more after it.
    #[tokio::test]
    async fn a_server_that_ends_the_connection_is_answered() {
        use zweidraehte_proto::address::IndividualAddress;
        use zweidraehte_proto::messages::knxip::substructs::{CRD, TunnelingCRD};
        use zweidraehte_proto::messages::knxip::{ConnectResponseBuilder, ConnectionStatus, DisconnectRequestBuilder};
        use zweidraehte_proto::util::packets::{SerializablePacket, SerializeBuffer};

        fn octets(packet: &impl SerializablePacket) -> Vec<u8> {
            let mut octets = vec![0; packet.bytes_len()];
            let mut slice: &mut [u8] = &mut octets;
            slice.serialize(packet);

            octets
        }

        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("a loopback socket");
        let SocketAddr::V4(at) = server.local_addr().expect("a bound socket") else { panic!("an IPv4 socket") };

        let serving = tokio::spawn(async move {
            let here = HPAI::Ipv4Udp { addr: *at.ip(), port: at.port() };
            let mut datagram = [0u8; 64];
            let (_, client) = server.recv_from(&mut datagram).await.expect("a CONNECT_REQUEST");

            let crd = CRD::Tunnel(TunnelingCRD::new(IndividualAddress::new(1, 1, 250)));
            let accepted = ConnectResponseBuilder::new(7, ConnectionStatus::NoError, here, Some(crd));
            server.send_to(&octets(&accepted), client).await.expect("an answer");
            server.send_to(&octets(&DisconnectRequestBuilder::new(7, here)), client).await.expect("a request");

            // The client may ask for the features of its tunnel before.
            loop {
                let (length, _) = server.recv_from(&mut datagram).await.expect("a datagram");

                if peek_service_type(&datagram[..length]) == Ok(KNXnetIPServiceType::DisconnectResponse) {
                    break;
                }
            }
        });

        assert!(matches!(IpTunnelConnector::connect(at).await.err(), Some(Error::Disconnected)));

        let answered = tokio::time::timeout(std::time::Duration::from_secs(5), serving).await;
        answered.expect("the server is answered").expect("the server ran");
    }

    #[test]
    fn provenance_preserves_negotiated_and_nat_endpoints() {
        let server = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 3671);
        let data = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4000);
        let advertised = Some(HPAI::Ipv4Udp { addr: *data.ip(), port: data.port() });
        let tunnel = [6, 0x10, 4, 0x20, 0, 6];
        let disconnect = [6, 0x10, 2, 9, 0, 6];
        assert!(accepts_source(server, advertised, server.into(), &tunnel));
        assert!(accepts_source(server, advertised, data.into(), &tunnel));
        assert!(!accepts_source(server, advertised, data.into(), &disconnect));
        assert!(!accepts_source(server, advertised, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9999).into(), &tunnel));
        assert_eq!(data_endpoint(server, Some(HPAI::Ipv4Udp { addr: Ipv4Addr::UNSPECIFIED, port: 0 })), server);
    }
}
