//! KNX IP Secure tunnelling connector: a tokio I/O shell that runs a
//! tunnelling connection inside a secure session inside one TCP
//! connection (03/08/09 §2.4.1, 03/08/02 §6.5.1).
//!
//! ```text
//! TCP stream ── KNXnet/IP frames (03/08/02 §8.4.3.3)
//!   └─ SecureSession: handshake, SECURE_WRAPPER, keepalive
//!        └─ TunnelSession (TCP mode): CONNECT, TUNNELLING_REQUEST, heartbeat
//! ```
//!
//! Both state machines are sans-io; this shell owns the stream, recovers
//! frames from it by their header's total length, and moves effects
//! between the two layers. Received cEMI frames and send completions are
//! queued, which keeps `recv_cemi` cancel-safe as in the UDP connector.

mod session;

use std::collections::VecDeque;
use std::net::SocketAddrV4;
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zweidraehte_proto::address::IndividualAddress;

use self::session::{Effect as SecureEffect, SecureSession};
pub use self::session::{SecureCredentials, SecureError};
use crate::bus::{BusError as Error, BusResult as Result};
use crate::connector::ip_tunnel::session::{
    ConnectionKind, Effect as TunnelEffect, SessionError, Transport, TunnelSession,
};
use crate::connector::{ConnectorInfo, KnxConnector};

/// The KNXnet/IP header: length 06h and protocol version 10h.
const HEADER: [u8; 2] = [0x06, 0x10];
const HEADER_LENGTH: usize = 6;

/// A KNX IP Secure tunnelling server and how to authenticate to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureTunnelTarget {
    /// The server's control endpoint, reached over TCP.
    pub server: SocketAddrV4,
    pub credentials: SecureCredentials,
    /// The tunnelling address to open the tunnel on (an extended CRI);
    /// `None` lets the server choose among the user's addresses. A
    /// [`CaptureConnection`](super::CaptureConnection) in bus monitor mode
    /// leaves the choice to the server too, as it sends nothing.
    pub tunnel_address: Option<IndividualAddress>,
    /// The KNX serial number the client's wrappers carry.
    pub serial: [u8; 6],
    /// Open a device management connection to the server itself instead
    /// of a tunnel (03/08/03); `tunnel_address` is then not asked for.
    /// Only the management user (01h) may open one (03/08/09 §2.3.1).
    pub device_management: bool,
}

impl SecureTunnelTarget {
    pub fn new(server: SocketAddrV4, credentials: SecureCredentials) -> Self {
        Self { server, credentials, tunnel_address: None, serial: [0; 6], device_management: false }
    }

    /// A secure device management connection to the server at `server`,
    /// as the management user under the device management password's
    /// hash `password_hash` (§2.3.1.3).
    pub fn device_management(
        server: SocketAddrV4,
        password_hash: [u8; 16],
        device_authentication_code: Option<[u8; 16]>,
    ) -> Self {
        let credentials = SecureCredentials { user_id: 1, password_hash, device_authentication_code };
        Self { device_management: true, ..Self::new(server, credentials) }
    }

    /// The secure device management connection an ETS keyring describes
    /// for the KNXnet/IP device at `address`, served at `server`: its
    /// device management password and its Device Authentication Code.
    #[cfg(feature = "keyring")]
    pub fn device_management_from_keyring(
        server: SocketAddrV4,
        keyring: &crate::security::Keyring,
        address: IndividualAddress,
    ) -> core::result::Result<Self, KeyringTunnelError> {
        use zweidraehte_ets_files::keyring::{derive_ip_device_authentication_code, derive_ip_user_password_hash};

        let device = keyring
            .devices
            .iter()
            .find(|device| device.individual_address == address)
            .ok_or(KeyringTunnelError::NoDevice(address))?;
        let password = device.management_password().ok_or(KeyringTunnelError::NoManagementPassword(address))?;

        Ok(Self::device_management(
            server,
            derive_ip_user_password_hash(password),
            device.authentication().map(derive_ip_device_authentication_code),
        ))
    }

    fn kind(&self) -> ConnectionKind {
        if self.device_management {
            ConnectionKind::DeviceManagement
        } else {
            ConnectionKind::Tunnel(self.tunnel_address)
        }
    }

    /// The secure tunnel an ETS keyring describes for tunnelling address
    /// `tunnel_address` of the interface at `server`: the slot's user and
    /// password, and the Device Authentication Code of the slot or of the
    /// device hosting it, both hashed as the specification derives them
    /// (§2.3.1.3, §2.3.1.4). The tunnel is requested on that address.
    /// The address of an interface itself opens the tunnel as its
    /// management user, on an address the interface chooses.
    #[cfg(feature = "keyring")]
    pub fn from_keyring(
        server: SocketAddrV4,
        keyring: &crate::security::Keyring,
        tunnel_address: IndividualAddress,
    ) -> core::result::Result<Self, KeyringTunnelError> {
        use zweidraehte_ets_files::keyring::{
            KeyringInterfaceType, derive_ip_device_authentication_code, derive_ip_user_password_hash,
        };

        let interface = keyring.interfaces.iter().find(|interface| {
            interface.interface_type == KeyringInterfaceType::Tunneling
                && interface.individual_address == tunnel_address
        });

        // The interface's own address names no tunnelling address: the
        // tunnel is opened as the management user (user 1), under the
        // device management password, on whichever tunnelling address the
        // interface gives.
        let Some(interface) = interface else {
            let device = keyring
                .devices
                .iter()
                .find(|device| device.individual_address == tunnel_address)
                .ok_or(KeyringTunnelError::NoInterface(tunnel_address))?;
            let password =
                device.management_password().ok_or(KeyringTunnelError::NoManagementPassword(tunnel_address))?;
            let credentials = SecureCredentials {
                user_id: 1,
                password_hash: derive_ip_user_password_hash(password),
                device_authentication_code: device.authentication().map(derive_ip_device_authentication_code),
            };

            return Ok(Self::new(server, credentials));
        };
        let user_id = interface.user_id.ok_or(KeyringTunnelError::NoUser(tunnel_address))?;
        let password = interface.password().ok_or(KeyringTunnelError::NoPassword(tunnel_address))?;
        let authentication = interface.authentication().or_else(|| {
            let host = interface.host?;
            keyring.devices.iter().find(|device| device.individual_address == host)?.authentication()
        });
        let credentials = SecureCredentials {
            user_id,
            password_hash: derive_ip_user_password_hash(password),
            device_authentication_code: authentication.map(derive_ip_device_authentication_code),
        };

        Ok(Self { tunnel_address: Some(tunnel_address), ..Self::new(server, credentials) })
    }
}

/// Why an ETS keyring does not describe a secure tunnel.
#[cfg(feature = "keyring")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyringTunnelError {
    #[error("the keyring has no tunnelling interface {0}")]
    NoInterface(IndividualAddress),
    #[error("the keyring's tunnelling interface {0} names no user")]
    NoUser(IndividualAddress),
    #[error("the keyring's tunnelling interface {0} has no password")]
    NoPassword(IndividualAddress),
    #[error("the keyring has no device {0}")]
    NoDevice(IndividualAddress),
    #[error("the keyring's device {0} has no device management password")]
    NoManagementPassword(IndividualAddress),
}

pub struct IpSecureTunnelConnector {
    stream: TcpStream,
    server: SocketAddrV4,
    secure: SecureSession,
    /// Started once the session is authenticated.
    tunnel: Option<TunnelSession>,
    /// Payload type carried by the connection inside the secure session.
    kind: ConnectionKind,
    /// Octets received but not yet a whole frame.
    received: Vec<u8>,
    /// Frames to write to the stream.
    outbox: VecDeque<Vec<u8>>,
    inbox: VecDeque<Vec<u8>>,
    completions: VecDeque<core::result::Result<(), SessionError>>,
    opened: Option<ConnectorInfo>,
    fatal: Option<Fatal>,
    closed: bool,
}

/// The first failure, sticky like the UDP connector's.
#[derive(Debug, Clone, Copy)]
enum Fatal {
    Secure(SecureError),
    Tunnel(SessionError),
    StreamClosed,
}

impl IpSecureTunnelConnector {
    /// Connect, authenticate, and open the tunnel.
    pub async fn connect(target: SecureTunnelTarget) -> Result<(Self, ConnectorInfo)> {
        let kind = target.kind();

        Self::open(target, kind).await
    }

    /// The same with a bus monitor tunnel, which cannot send (03/08/04
    /// §2.4); [`CaptureConnection`](super::CaptureConnection) hands it out.
    pub(super) async fn connect_bus_monitor(target: SecureTunnelTarget) -> Result<(Self, ConnectorInfo)> {
        Self::open(target, ConnectionKind::BusMonitor).await
    }

    async fn open(target: SecureTunnelTarget, kind: ConnectionKind) -> Result<(Self, ConnectorInfo)> {
        let stream = TcpStream::connect(target.server).await?;
        stream.set_nodelay(true)?;

        let mut entropy = [0u8; 32];
        getrandom::fill(&mut entropy).expect("OS CSPRNG is available");

        let (secure, effects) = SecureSession::start(Instant::now(), entropy, target.credentials, target.serial);

        let mut connector = Self {
            stream,
            server: target.server,
            secure,
            tunnel: None,
            kind,
            received: Vec::new(),
            outbox: VecDeque::new(),
            inbox: VecDeque::new(),
            completions: VecDeque::new(),
            opened: None,
            fatal: None,
            closed: false,
        };
        connector.secure_effects(effects);

        loop {
            if let Some(fatal) = connector.fatal {
                return Err(connector.map_error(fatal));
            }

            if let Some(info) = connector.opened {
                return Ok((connector, info));
            }

            connector.drive_once().await?;
        }
    }

    /// Execute secure-session effects. Delivered frames belong to the
    /// tunnel; authentication starts it.
    fn secure_effects(&mut self, effects: Vec<SecureEffect>) {
        for effect in effects {
            match effect {
                SecureEffect::Send(frame) => self.outbox.push_back(frame),
                SecureEffect::Deliver(frame) => {
                    if let Some(tunnel) = &mut self.tunnel {
                        let effects = tunnel.handle_packet(&frame, Instant::now());
                        self.tunnel_effects(effects);
                    }
                }
                SecureEffect::Authenticated => {
                    let (tunnel, effects) = TunnelSession::start_kind(Instant::now(), Transport::Tcp, self.kind);
                    self.tunnel = Some(tunnel);
                    self.tunnel_effects(effects);
                }
                SecureEffect::Fatal(error) => self.fatal = self.fatal.or(Some(Fatal::Secure(error))),
            }
        }
    }

    /// Execute tunnel effects; every frame the tunnel sends goes through
    /// the session.
    fn tunnel_effects(&mut self, effects: Vec<TunnelEffect>) {
        for effect in effects {
            match effect {
                TunnelEffect::Send(packet) => {
                    let frames = self.secure.send(&packet, Instant::now());
                    self.secure_effects(frames);
                }
                TunnelEffect::DeliverCemi(cemi) => self.inbox.push_back(cemi),
                TunnelEffect::SendComplete(result) => self.completions.push_back(result),
                TunnelEffect::Opened { assigned_address, max_apdu, medium } => {
                    self.opened = Some(ConnectorInfo::new(assigned_address, max_apdu).with_medium(medium));
                }
                TunnelEffect::Fatal(error) => self.fatal = self.fatal.or(Some(Fatal::Tunnel(error))),
                TunnelEffect::Closed => self.closed = true,
            }
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        [self.secure.next_deadline(), self.tunnel.as_ref().and_then(TunnelSession::next_deadline)]
            .into_iter()
            .flatten()
            .min()
    }

    /// One step: write pending frames, then wait for stream data or the
    /// next timer. Cancel-safe: a frame leaves the outbox only once
    /// written whole, and `read` loses no data when dropped.
    async fn drive_once(&mut self) -> Result<()> {
        self.flush().await?;

        let mut buf = [0u8; 1024];

        let read = match self.next_deadline() {
            Some(deadline) => {
                match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), self.stream.read(&mut buf))
                    .await
                {
                    Ok(read) => Some(read?),
                    Err(_) => None,
                }
            }
            None => Some(self.stream.read(&mut buf).await?),
        };

        let now = Instant::now();

        match read {
            // The server closed its side: every session and connection in
            // the stream is gone (03/08/02 §8.4.3.3).
            Some(0) => self.fatal = self.fatal.or(Some(Fatal::StreamClosed)),
            Some(len) => {
                self.received.extend_from_slice(&buf[..len]);

                while let Some(frame) = self.next_frame()? {
                    let effects = self.secure.handle_frame(&frame, now);
                    self.secure_effects(effects);
                }
            }
            None => {
                let effects = self.secure.poll(now);
                self.secure_effects(effects);

                if let Some(tunnel) = &mut self.tunnel {
                    let effects = tunnel.poll(now);
                    self.tunnel_effects(effects);
                }
            }
        }

        // There is no next step after a failure, and a server that ended the
        // tunnel waits for the answer (03/08/02 §5.5). That it cannot be sent
        // is no news then: the failure is what gets reported.
        if self.fatal.is_some()
            && let Err(error) = self.flush().await
        {
            log::debug!("The end of the connection was not answered: {error}");
        }

        Ok(())
    }

    /// Write what is to be sent. A frame leaves the outbox only once written.
    async fn flush(&mut self) -> Result<()> {
        while let Some(frame) = self.outbox.front() {
            self.stream.write_all(frame).await?;
            self.outbox.pop_front();
        }

        Ok(())
    }

    /// The next whole frame in the received octets. A malformed header
    /// ends the connection (03/08/02 §8.4.3.3).
    fn next_frame(&mut self) -> Result<Option<Vec<u8>>> {
        if self.received.len() < HEADER_LENGTH {
            return Ok(None);
        }

        let total = usize::from(u16::from_be_bytes([self.received[4], self.received[5]]));
        if self.received[..2] != HEADER || total < HEADER_LENGTH {
            return Err(Error::Parse("malformed KNXnet/IP header on the TCP stream"));
        }

        if self.received.len() < total {
            return Ok(None);
        }

        Ok(Some(self.received.drain(..total).collect()))
    }

    fn map_error(&self, fatal: Fatal) -> Error {
        match fatal {
            Fatal::Secure(error) => Error::SecureSession { addr: self.server, error },
            Fatal::StreamClosed => Error::ConnectionClosed(self.server),
            Fatal::Tunnel(SessionError::Refused(status)) => Error::ConnectionRefused { addr: self.server, status },
            Fatal::Tunnel(SessionError::BusMonitorRefused) => Error::BusMonitorRefused,
            Fatal::Tunnel(SessionError::ConnectTimeout) => Error::Timeout,
            Fatal::Tunnel(SessionError::Malformed) => Error::Parse("malformed CONNECT_RESPONSE"),
            Fatal::Tunnel(SessionError::AckTimeout) => Error::AckTimeout,
            Fatal::Tunnel(SessionError::NegativeAck(_)) => Error::NegativeConfirmation,
            Fatal::Tunnel(SessionError::HeartbeatLost) => Error::HeartbeatLost,
            Fatal::Tunnel(SessionError::Disconnected) => Error::Disconnected,
        }
    }
}

impl KnxConnector for IpSecureTunnelConnector {
    async fn send_cemi(&mut self, cemi: &[u8]) -> Result<()> {
        if let Some(fatal) = self.fatal {
            return Err(self.map_error(fatal));
        }

        let tunnel = self.tunnel.as_mut().expect("the connector is returned only with an open tunnel");
        let effects = tunnel.send_cemi(cemi.to_vec(), Instant::now());
        self.tunnel_effects(effects);

        loop {
            if let Some(result) = self.completions.pop_front() {
                // The completion comes as the frame is queued; it is
                // written before the call returns.
                self.flush().await?;

                return result.map_err(|error| self.map_error(Fatal::Tunnel(error)));
            }

            if let Some(fatal) = self.fatal {
                return Err(self.map_error(fatal));
            }

            self.drive_once().await?;
        }
    }

    async fn recv_cemi(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some(cemi) = self.inbox.pop_front() {
                return Ok(cemi);
            }

            if let Some(fatal) = self.fatal {
                return Err(self.map_error(fatal));
            }

            self.drive_once().await?;
        }
    }

    /// Close in the order the client must (03/08/02 §8.4.3.2): the tunnel,
    /// then the session, then the TCP connection.
    async fn close(&mut self) -> Result<()> {
        if self.fatal.is_none()
            && let Some(tunnel) = &mut self.tunnel
        {
            let effects = tunnel.close(Instant::now());
            self.tunnel_effects(effects);

            while !self.closed && self.fatal.is_none() {
                self.drive_once().await?;
            }
        }

        let effects = self.secure.close(Instant::now());
        self.secure_effects(effects);

        self.flush().await?;
        self.stream.shutdown().await?;

        Ok(())
    }
}

#[cfg(all(test, feature = "keyring"))]
mod tests {
    use super::*;
    use crate::security::{Keyring, KeyringDevice};
    use zweidraehte_ets_files::keyring::{
        KeyringInterface, KeyringInterfaceType, derive_ip_device_authentication_code, derive_ip_user_password_hash,
    };

    const SERVER: SocketAddrV4 = SocketAddrV4::new(std::net::Ipv4Addr::new(192, 168, 1, 20), 3671);

    fn keyring() -> Keyring {
        let host = IndividualAddress::new(1, 0, 0);
        Keyring::new("Project".into(), "ETS".into(), "2026-11-08T00:00:00".into())
            .with_interfaces(vec![
                KeyringInterface::new(KeyringInterfaceType::Tunneling, IndividualAddress::new(1, 0, 1))
                    .with_host(host)
                    .with_user_id(2)
                    .with_password("tunnel-secret".into()),
                KeyringInterface::new(KeyringInterfaceType::Tunneling, IndividualAddress::new(1, 0, 2)).with_host(host),
            ])
            .with_devices(vec![KeyringDevice::new(host).with_authentication("trustme".into())])
    }

    #[test]
    fn a_keyring_slot_names_the_user_its_password_and_the_hosts_device_code() {
        let target = SecureTunnelTarget::from_keyring(SERVER, &keyring(), IndividualAddress::new(1, 0, 1))
            .expect("the slot is complete");

        assert_eq!(target.tunnel_address, Some(IndividualAddress::new(1, 0, 1)));
        assert_eq!(target.credentials, SecureCredentials {
            user_id: 2,
            password_hash: derive_ip_user_password_hash("tunnel-secret"),
            device_authentication_code: Some(derive_ip_device_authentication_code("trustme")),
        });

        let incomplete = SecureTunnelTarget::from_keyring(SERVER, &keyring(), IndividualAddress::new(1, 0, 2));
        assert_eq!(incomplete.err(), Some(KeyringTunnelError::NoUser(IndividualAddress::new(1, 0, 2))));

        let missing = SecureTunnelTarget::from_keyring(SERVER, &keyring(), IndividualAddress::new(1, 0, 9));
        assert_eq!(missing.err(), Some(KeyringTunnelError::NoInterface(IndividualAddress::new(1, 0, 9))));
    }

    /// The interface's own address opens the tunnel as its management user,
    /// on whichever address the interface gives; without a management
    /// password it cannot.
    #[test]
    fn the_interfaces_own_address_tunnels_as_its_management_user() {
        let host = IndividualAddress::new(1, 0, 0);
        let with_password = keyring().with_devices(vec![
            KeyringDevice::new(host)
                .with_management_password("admin-secret".into())
                .with_authentication("trustme".into()),
        ]);

        let target = SecureTunnelTarget::from_keyring(SERVER, &with_password, host).expect("the device is complete");
        assert_eq!(target.tunnel_address, None);
        assert_eq!(target.credentials, SecureCredentials {
            user_id: 1,
            password_hash: derive_ip_user_password_hash("admin-secret"),
            device_authentication_code: Some(derive_ip_device_authentication_code("trustme")),
        });

        let without = SecureTunnelTarget::from_keyring(SERVER, &keyring(), host);
        assert_eq!(without.err(), Some(KeyringTunnelError::NoManagementPassword(host)));
    }
}

/// Listening over a secure tunnel, against a server on the loopback interface.
#[cfg(test)]
mod listening_tests {
    use tokio::net::TcpListener;
    use zweidraehte_proto::messages::knxip::substructs::{CRD, CRI, HPAI, TunnelingCRD, TunnelingLayer};
    use zweidraehte_proto::messages::knxip::{
        ConnectRequest, ConnectResponseBuilder, ConnectionStatus, KNXnetIPServiceType, SessionStatusCode,
        TunnelingRequestBuilder, peek_service_type,
    };
    use zweidraehte_proto::util::packets::{ParseBuffer, SerializablePacket, SerializeBuffer};

    use super::session::tests::{DAC, Server, credentials, status};
    use super::*;
    use crate::connector::BusTarget;
    use crate::connector::capture::{CaptureConnection, CaptureMode, Captured};

    const SESSION: u16 = 7;
    const CHANNEL: u8 = 9;

    fn octets(packet: &impl SerializablePacket) -> Vec<u8> {
        let mut octets = vec![0; packet.bytes_len()];
        let mut slice: &mut [u8] = &mut octets;
        slice.serialize(packet);

        octets
    }

    async fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
        let mut frame = vec![0; HEADER_LENGTH];
        stream.read_exact(&mut frame).await.expect("a header");
        frame.resize(usize::from(u16::from_be_bytes([frame[4], frame[5]])), 0);
        stream.read_exact(&mut frame[HEADER_LENGTH..]).await.expect("the rest");

        frame
    }

    /// Serve one tunnel that delivers `frames`, and return its layer. The
    /// stream is cut into pieces that are no frames, as a server may do.
    async fn serve(listener: TcpListener, frames: Vec<Vec<u8>>) -> TunnelingLayer {
        let (mut stream, _) = listener.accept().await.expect("a client");
        let mut server = Server::answer(&read_frame(&mut stream).await);
        stream.write_all(&server.response(SESSION, &DAC)).await.expect("it is sent");

        read_frame(&mut stream).await;
        let success = server.wrap(SESSION, 0, &status(SessionStatusCode::AuthenticationSuccess));
        stream.write_all(&success).await.expect("it is sent");

        let (_, request) = server.unwrap(&read_frame(&mut stream).await);
        let CRI::Tunnel(cri) = { &request[..] }.parse::<ConnectRequest>().expect("a CONNECT_REQUEST").cri else {
            panic!("a tunnel")
        };
        let endpoint = HPAI::Ipv4Tcp { addr: std::net::Ipv4Addr::UNSPECIFIED, port: 0 };
        let crd = CRD::Tunnel(TunnelingCRD::new(IndividualAddress::new(1, 1, 250)));
        let accepted = ConnectResponseBuilder::new(CHANNEL, ConnectionStatus::NoError, endpoint, Some(crd));

        let mut sent = server.wrap(SESSION, 1, &octets(&accepted));
        for (sequence, frame) in (0..).zip(&frames) {
            let request = octets(&TunnelingRequestBuilder::with_payload(CHANNEL, sequence, frame));
            sent.extend(server.wrap(SESSION, 2 + u64::from(sequence), &request));
        }
        for piece in sent.chunks(30) {
            stream.write_all(piece).await.expect("it is sent");
            stream.flush().await.expect("it is sent");
            tokio::task::yield_now().await;
        }

        // The questions about features stay unanswered.
        loop {
            let (_, request) = server.unwrap(&read_frame(&mut stream).await);
            if peek_service_type(&request) == Ok(KNXnetIPServiceType::DisconnectRequest) {
                return cri.knx_layer;
            }
        }
    }

    #[tokio::test]
    async fn both_modes_deliver_what_a_secure_tunnel_carries() {
        let telegram = vec![0x29, 0x00, 0xBC, 0xE0, 0x11, 0x05, 0x0A, 0x03, 0x01, 0x00, 0x81];
        let monitored = [[0xCC], [0x0C], [0xC0]].map(|raw| [&[0x2B, 0x03, 0x03, 0x01, 0x00], &raw[..]].concat());

        for (mode, layer, frames) in [
            (CaptureMode::Telegrams, TunnelingLayer::LinkLayer, vec![telegram.clone(), telegram]),
            (CaptureMode::BusMonitor, TunnelingLayer::BusMonitor, monitored.to_vec()),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("a loopback socket");
            let std::net::SocketAddr::V4(at) = listener.local_addr().expect("a bound socket") else {
                panic!("an IPv4 socket")
            };
            let server = tokio::spawn(serve(listener, frames.clone()));

            let target = BusTarget::IpSecureTunnel(SecureTunnelTarget::new(at, credentials()));
            let mut capture = CaptureConnection::open(&target, mode).await.expect("it opens");
            for frame in frames {
                assert_eq!(capture.recv().await.expect("a frame"), Captured::Frame(frame));
            }

            // The server does not confirm the end, and just goes.
            let _ = capture.close().await;
            assert_eq!(server.await.expect("the server ran"), layer);
        }
    }
}
