//! Sans-io KNX/IP tunneling session state machine (03/08/04).
//!
//! The same machine runs a KNXnet/IP device management connection
//! (03/08/03 §4): it differs in its connection type, its request and
//! acknowledgement services (`DEVICE_CONFIGURATION_REQUEST`/`_ACK` in place
//! of `TUNNELLING_REQUEST`/`_ACK`) and in having no tunnelling features to
//! query; sequence counters, the one-frame window, the retry and the
//! heartbeat are the same (03/08/03 §4.2).
//!
//! Everything protocol-shaped about a tunneling connection lives here:
//! the CONNECT handshake, the MAX_APDU feature query, TunnelingRequest/Ack
//! sequence numbers on both directions, the heartbeat, and disconnects —
//! with no socket, no executor and no clock. The caller (the
//! [`IpTunnelConnector`](crate::connector::IpTunnelConnector)) feeds in
//! received UDP packets and the current time, and executes the returned
//! [`Effect`]s. Timeouts are expressed through [`next_deadline`]
//! (TunnelSession::next_deadline) + [`poll`](TunnelSession::poll): the
//! caller sleeps until the deadline and then polls.
//!
//! Being a pure `input → effects` machine makes the fiddly parts — the
//! ACK retry, the heartbeat retry, duplicate-sequence handling — unit
//! testable without a peer.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::connector::BusMedium;
use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::messages::apdu::limits::MAX_APDU_LENGTH_EXTENDED;
use zweidraehte_proto::messages::knxip::substructs::*;
use zweidraehte_proto::messages::knxip::tunneling_feature_id;
use zweidraehte_proto::messages::knxip::*;
use zweidraehte_proto::util::packets::{ParseBuffer, SerializablePacket, SerializeBuffer};

// ============================================================================
// Timing constants (03/08/02 §5.4, 03/08/04 §2.6)
// ============================================================================

/// CONNECT_REQUEST → CONNECT_RESPONSE timeout (03/08/02: 10 s).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a server that acknowledged a TunnelingFeatureGet has to answer
/// it (03/08/04 §3.2: 3 s). A server without the feature services ignores the
/// request altogether, so only [`ACK_TIMEOUT`] is spent on it.
const FEATURE_TIMEOUT: Duration = Duration::from_secs(3);

/// TunnelingRequest → TunnelingAck timeout (03/08/04 §2.6: 1 s).
const ACK_TIMEOUT: Duration = Duration::from_secs(1);

/// Heartbeat interval (03/08/02 §5.4: 60 s).
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);

/// ConnectionstateResponse timeout per attempt (03/08/02 §5.4: 10 s).
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(10);

/// DisconnectResponse wait before giving up.
const DISCONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Offset of the cEMI payload inside a TunnelingRequest packet:
/// 6-byte KNXnet/IP header + 4-byte connection header.
const CEMI_OFFSET: usize = 10;

// ============================================================================
// Effects
// ============================================================================

/// Actions the I/O driver must perform for the tunnel session.
#[derive(Debug, PartialEq, Eq)]
pub enum Effect {
    /// Send this UDP packet to the tunnel server.
    Send(Vec<u8>),
    /// A cEMI frame arrived from the bus — hand it to the upper layer.
    DeliverCemi(Vec<u8>),
    /// The handshake finished; the tunnel is usable.
    Opened { assigned_address: IndividualAddress, max_apdu: u16, medium: Option<BusMedium> },
    /// One queued [`send_cemi`](TunnelSession::send_cemi) finished
    /// (acknowledged or failed). Completions are FIFO with respect to the
    /// `send_cemi` calls.
    SendComplete(Result<(), SessionError>),
    /// The session died. No further effects will be produced.
    Fatal(SessionError),
    /// A locally requested [`close`](TunnelSession::close) finished.
    Closed,
}

/// Session-level failures. The connector maps these onto [`crate::bus::BusError`],
/// adding context (like the server address) the session doesn't carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    /// CONNECT_RESPONSE carried a non-zero status.
    Refused(ConnectionStatus),
    /// The server offers no bus monitor tunnel (03/08/04 §5.4.3.1).
    BusMonitorRefused,
    /// No CONNECT_RESPONSE within the timeout.
    ConnectTimeout,
    /// The CONNECT_RESPONSE was missing the tunneling CRD.
    Malformed,
    /// No TunnelingAck after the retransmission (03/08/04 §2.6 mandates
    /// tearing the connection down at this point).
    AckTimeout,
    /// The server acknowledged with a non-zero status.
    NegativeAck(ConnectionStatus),
    /// Both heartbeat attempts went unanswered (03/08/02 §5.4).
    HeartbeatLost,
    /// The server sent a DisconnectRequest.
    Disconnected,
}

// ============================================================================
// Session state
// ============================================================================

#[derive(Debug)]
enum State {
    AwaitingConnectResponse {
        deadline: Instant,
    },
    /// Waiting for a TunnelingFeatureResponse.
    AwaitingFeatureResponse {
        deadline: Instant,
        /// The server has the request, and with it the sequence number that
        /// it went out under. One that a server ignored is used again.
        received: bool,
        /// The feature asked for: the maximum APDU length first, then the
        /// host device descriptor that names the bus medium.
        feature: u8,
    },
    Connected,
    Disconnecting {
        deadline: Instant,
    },
    Dead,
}

#[derive(Debug)]
struct AwaitingAck {
    /// The full TunnelingRequest packet, kept for the one retransmission.
    packet: Vec<u8>,
    deadline: Instant,
    retried: bool,
}

#[derive(Debug)]
struct HeartbeatWait {
    deadline: Instant,
    retried: bool,
}

/// How the tunnel reaches its server. On TCP (03/08/04 §2.6.2, 03/08/02
/// §6.5.1) both endpoints are TCP "route back" HPAIs, no TUNNELLING_ACK
/// is sent or awaited, and received sequence counters are not evaluated:
/// the stream already delivers every frame once and in order. KNX IP
/// Secure sessions run only on TCP (03/08/09 §2.2.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

/// KNXnet/IP connection type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionKind {
    /// Link-layer tunnel to the bus, optionally requesting a specific tunnelling
    /// address (03/08/04).
    Tunnel(Option<IndividualAddress>),
    /// Tunnel on the bus monitor layer (03/08/04 §2.2.4): the server
    /// delivers `L_Busmon.ind` and takes no frame to send (§2.4). It asks for
    /// no tunnelling address, which would only be the source of what is sent.
    BusMonitor,
    /// Device management of the server itself: cEMI local management and,
    /// where the server offers it, the cEMI transport layer (03/08/03).
    DeviceManagement,
}

/// The tunneling session state machine. See the module docs.
#[derive(Debug)]
pub struct TunnelSession {
    kind: ConnectionKind,
    transport: Transport,
    state: State,
    data_endpoint: Option<HPAI>,
    channel_id: u8,
    assigned_address: IndividualAddress,
    tunnel_max_apdu: u16,
    /// The bus medium from the host device descriptor, where reported.
    medium: Option<BusMedium>,
    /// Sequence counter for TunnelingRequests we send.
    send_seq: u8,
    /// Expected sequence counter of the next TunnelingRequest from the server.
    recv_seq: u8,
    /// In-flight TunnelingRequest awaiting its ack. The tunneling window is
    /// one frame, so further sends queue behind it.
    awaiting_ack: Option<AwaitingAck>,
    /// cEMI frames waiting for the window to free up.
    send_queue: VecDeque<Vec<u8>>,
    /// When the next ConnectionstateRequest is due (None while a response
    /// is outstanding or before the handshake finishes).
    heartbeat_next: Option<Instant>,
    /// Outstanding ConnectionstateRequest.
    heartbeat_wait: Option<HeartbeatWait>,
}

fn serialize<P: SerializablePacket>(packet: &P) -> Vec<u8> {
    let mut buf = vec![0u8; packet.bytes_len()];
    {
        let mut slice: &mut [u8] = &mut buf;
        slice.serialize(packet);
    }
    buf
}

fn nat_hpai() -> HPAI {
    HPAI::Ipv4Udp { addr: Ipv4Addr::UNSPECIFIED, port: 0 }
}

/// The "route back" HPAI of `transport`: the server answers where the
/// request came from (03/08/02 §8.6.2.2).
fn route_back(transport: Transport) -> HPAI {
    match transport {
        Transport::Udp => nat_hpai(),
        Transport::Tcp => HPAI::Ipv4Tcp { addr: Ipv4Addr::UNSPECIFIED, port: 0 },
    }
}

impl TunnelSession {
    // ========================================================================
    // Lifecycle
    // ========================================================================

    /// Start a new session over UDP: emits the CONNECT_REQUEST (NAT mode,
    /// link-layer tunnel) and arms the connect timeout.
    #[cfg(test)]
    pub fn start(now: Instant) -> (Self, Vec<Effect>) {
        Self::start_with(now, Transport::Udp, None)
    }

    /// Start a new session over `transport`. A requested `address` goes in
    /// an extended CRI (03/08/04 §5.4.3.2): the server opens the tunnel on
    /// that tunnelling address or refuses; without one it picks a free
    /// address the client may use.
    #[cfg(test)]
    pub fn start_with(now: Instant, transport: Transport, address: Option<IndividualAddress>) -> (Self, Vec<Effect>) {
        Self::start_kind(now, transport, ConnectionKind::Tunnel(address))
    }

    /// Start a session of `kind` over `transport`.
    pub fn start_kind(now: Instant, transport: Transport, kind: ConnectionKind) -> (Self, Vec<Effect>) {
        let cri = match kind {
            ConnectionKind::Tunnel(Some(address)) => {
                CRI::Tunnel(TunnelingCRI::new_extended(TunnelingLayer::LinkLayer, address))
            }
            ConnectionKind::Tunnel(None) => CRI::Tunnel(TunnelingCRI::new(TunnelingLayer::LinkLayer)),
            ConnectionKind::BusMonitor => CRI::Tunnel(TunnelingCRI::new(TunnelingLayer::BusMonitor)),
            ConnectionKind::DeviceManagement => CRI::DeviceManagement(DeviceManagementCRI),
        };

        let req = ConnectRequestBuilder::new(route_back(transport), route_back(transport), cri);

        let session = Self {
            kind,
            transport,
            state: State::AwaitingConnectResponse { deadline: now + CONNECT_TIMEOUT },
            data_endpoint: None,
            channel_id: 0,
            assigned_address: IndividualAddress::new(0, 0, 0),
            tunnel_max_apdu: MAX_APDU_LENGTH_EXTENDED,
            medium: None,
            send_seq: 0,
            recv_seq: 0,
            awaiting_ack: None,
            send_queue: VecDeque::new(),
            heartbeat_next: None,
            heartbeat_wait: None,
        };
        (session, vec![Effect::Send(serialize(&req))])
    }

    /// Endpoint advertised by the accepted connection response. The I/O shell
    /// resolves NAT's unspecified components against the control endpoint.
    pub fn data_endpoint(&self) -> Option<HPAI> {
        self.data_endpoint
    }

    /// Ask the server to close the tunnel.
    pub fn close(&mut self, now: Instant) -> Vec<Effect> {
        let req = DisconnectRequestBuilder::new(self.channel_id, route_back(self.transport));
        self.state = State::Disconnecting { deadline: now + DISCONNECT_TIMEOUT };
        self.awaiting_ack = None;
        self.heartbeat_next = None;
        self.heartbeat_wait = None;
        vec![Effect::Send(serialize(&req))]
    }

    // ========================================================================
    // Sending
    // ========================================================================

    /// Queue a cEMI frame for transmission through the tunnel.
    ///
    /// The matching [`Effect::SendComplete`] fires once the server has
    /// acknowledged it (or the send failed) — completions are FIFO.
    pub fn send_cemi(&mut self, cemi: Vec<u8>, now: Instant) -> Vec<Effect> {
        self.send_queue.push_back(cemi);
        self.pump_send_queue(now)
    }

    /// Send the next queued frame if the window is free. On TCP nothing
    /// acknowledges a frame: each is complete once handed to the stream.
    fn pump_send_queue(&mut self, now: Instant) -> Vec<Effect> {
        if self.awaiting_ack.is_some() || !matches!(self.state, State::Connected) {
            return Vec::new();
        }

        if self.transport == Transport::Tcp {
            let mut effects = Vec::new();

            while let Some(cemi) = self.send_queue.pop_front() {
                let packet = self.request_packet(&cemi);
                self.send_seq = self.send_seq.wrapping_add(1);
                effects.push(Effect::Send(packet));
                effects.push(Effect::SendComplete(Ok(())));
            }

            return effects;
        }

        let Some(cemi) = self.send_queue.pop_front() else {
            return Vec::new();
        };

        let packet = self.request_packet(&cemi);
        self.awaiting_ack = Some(AwaitingAck { packet: packet.clone(), deadline: now + ACK_TIMEOUT, retried: false });
        vec![Effect::Send(packet)]
    }

    /// The request carrying `cemi` on this connection's channel, under the
    /// current send sequence number.
    fn request_packet(&self, cemi: &[u8]) -> Vec<u8> {
        match self.kind {
            ConnectionKind::Tunnel(_) | ConnectionKind::BusMonitor => {
                serialize(&TunnelingRequestBuilder::with_payload(self.channel_id, self.send_seq, cemi))
            }
            ConnectionKind::DeviceManagement => {
                serialize(&DeviceConfigurationRequestBuilder::with_payload(self.channel_id, self.send_seq, cemi))
            }
        }
    }

    /// Channel, sequence number and status of an acknowledgement, where
    /// `data` is this connection's acknowledgement service.
    fn parse_ack(&self, data: &[u8]) -> Option<(u8, u8, ConnectionStatus)> {
        let mut slice = data;

        match self.kind {
            ConnectionKind::Tunnel(_) | ConnectionKind::BusMonitor => slice
                .parse::<TunnelingAck>()
                .ok()
                .map(|ack| (ack.communication_channel_id, ack.sequence_counter, ack.status)),
            ConnectionKind::DeviceManagement => slice
                .parse::<DeviceConfigurationAck>()
                .ok()
                .map(|ack| (ack.communication_channel_id, ack.sequence_counter, ack.status)),
        }
    }

    /// The request and acknowledgement services of this connection.
    fn data_services(&self) -> (KNXnetIPServiceType, KNXnetIPServiceType) {
        match self.kind {
            ConnectionKind::Tunnel(_) | ConnectionKind::BusMonitor => {
                (KNXnetIPServiceType::TunnelingRequest, KNXnetIPServiceType::TunnelingAck)
            }
            ConnectionKind::DeviceManagement => {
                (KNXnetIPServiceType::DeviceConfigurationRequest, KNXnetIPServiceType::DeviceConfigurationAck)
            }
        }
    }

    // ========================================================================
    // Timers
    // ========================================================================

    /// The earliest instant at which [`poll`](Self::poll) has work to do.
    pub fn next_deadline(&self) -> Option<Instant> {
        let state_deadline = match self.state {
            State::AwaitingConnectResponse { deadline } => Some(deadline),
            State::AwaitingFeatureResponse { deadline, .. } => Some(deadline),
            State::Disconnecting { deadline } => Some(deadline),
            State::Connected | State::Dead => None,
        };

        [
            state_deadline,
            self.awaiting_ack.as_ref().map(|a| a.deadline),
            self.heartbeat_next,
            self.heartbeat_wait.as_ref().map(|h| h.deadline),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Fire every timer whose deadline has passed.
    pub fn poll(&mut self, now: Instant) -> Vec<Effect> {
        let mut effects = Vec::new();

        match self.state {
            State::AwaitingConnectResponse { deadline } if now >= deadline => {
                self.state = State::Dead;
                effects.push(Effect::Fatal(SessionError::ConnectTimeout));

                return effects;
            }
            State::AwaitingFeatureResponse { deadline, feature, .. } if now >= deadline => {
                // Without the feature service the extended-frame default and
                // an unknown medium stand.
                if feature == tunneling_feature_id::MAX_APDU_LENGTH {
                    log::debug!("TunnelingFeatureGet unanswered; assuming max APDU {}", MAX_APDU_LENGTH_EXTENDED);
                } else {
                    log::debug!("Host device descriptor unanswered; the bus medium stays unknown");
                }

                effects.extend(self.enter_connected(now));

                return effects;
            }
            State::Disconnecting { deadline } if now >= deadline => {
                self.state = State::Dead;
                effects.push(Effect::Closed);

                return effects;
            }
            _ => {}
        }

        // ACK timeout: retransmit once, then the connection is dead
        // (03/08/04 §2.6).
        if let Some(awaiting) = &mut self.awaiting_ack
            && now >= awaiting.deadline
        {
            if !awaiting.retried {
                awaiting.retried = true;
                awaiting.deadline = now + ACK_TIMEOUT;
                effects.push(Effect::Send(awaiting.packet.clone()));
            } else {
                self.awaiting_ack = None;
                self.state = State::Dead;
                effects.push(Effect::SendComplete(Err(SessionError::AckTimeout)));
                effects.push(Effect::Fatal(SessionError::AckTimeout));

                return effects;
            }
        }

        // Heartbeat due?
        if let Some(next) = self.heartbeat_next
            && now >= next
        {
            self.heartbeat_next = None;
            self.heartbeat_wait = Some(HeartbeatWait { deadline: now + HEARTBEAT_TIMEOUT, retried: false });

            let req = ConnectionstateRequestBuilder::new(self.channel_id, route_back(self.transport));
            effects.push(Effect::Send(serialize(&req)));
        }

        // Heartbeat response overdue?
        if let Some(wait) = &mut self.heartbeat_wait
            && now >= wait.deadline
        {
            if !wait.retried {
                wait.retried = true;
                wait.deadline = now + HEARTBEAT_TIMEOUT;

                let req = ConnectionstateRequestBuilder::new(self.channel_id, route_back(self.transport));
                effects.push(Effect::Send(serialize(&req)));
            } else {
                self.heartbeat_wait = None;
                self.state = State::Dead;
                effects.push(Effect::Fatal(SessionError::HeartbeatLost));
            }
        }

        effects
    }

    // ========================================================================
    // Incoming packets
    // ========================================================================

    /// Process one UDP packet received from the server.
    pub fn handle_packet(&mut self, data: &[u8], now: Instant) -> Vec<Effect> {
        let Ok(service_type) = peek_service_type(data) else {
            log::warn!("Unparseable KNX/IP packet ({} bytes)", data.len());

            return Vec::new();
        };

        match self.state {
            State::AwaitingConnectResponse { .. } => self.handle_connect_response(service_type, data, now),
            State::AwaitingFeatureResponse { .. } => self.handle_feature_phase(service_type, data, now),
            State::Connected => self.handle_connected(service_type, data, now),
            State::Disconnecting { .. } => match service_type {
                KNXnetIPServiceType::DisconnectResponse => {
                    let mut packet = data;

                    let Ok(response) = packet.parse::<DisconnectResponse>() else { return Vec::new() };

                    if response.communication_channel_id != self.channel_id
                        || response.status != ConnectionStatus::NoError
                    {
                        return Vec::new();
                    }

                    self.state = State::Dead;
                    vec![Effect::Closed]
                }
                _ => Vec::new(),
            },
            State::Dead => Vec::new(),
        }
    }

    fn handle_connect_response(&mut self, service_type: KNXnetIPServiceType, data: &[u8], now: Instant) -> Vec<Effect> {
        if service_type != KNXnetIPServiceType::ConnectResponse {
            log::debug!("Ignoring {} during connect", service_type);

            return Vec::new();
        }

        let mut slice: &[u8] = data;

        let Ok(response) = slice.parse::<ConnectResponse>() else {
            log::warn!("Malformed CONNECT_RESPONSE");

            return Vec::new();
        };

        if response.status != ConnectionStatus::NoError {
            self.state = State::Dead;

            // Whether a server offers bus monitor mode shows only here:
            // nothing it says about itself tells. The layer is the only option
            // of the request, so a refused option means the same.
            let error = match (self.kind, response.status) {
                (
                    ConnectionKind::BusMonitor,
                    ConnectionStatus::LayerNotSupported | ConnectionStatus::ConnectionOptionsNotSupported,
                ) => SessionError::BusMonitorRefused,
                (_, status) => SessionError::Refused(status),
            };

            return vec![Effect::Fatal(error)];
        }

        // The server answers with the connection type asked for; a tunnel
        // names the address it opened on, a device management connection
        // names none (the server is its own address).
        let assigned = match (self.kind, response.crd) {
            (ConnectionKind::Tunnel(_) | ConnectionKind::BusMonitor, Some(CRD::Tunnel(crd))) => {
                Some(crd.individual_address)
            }
            (ConnectionKind::DeviceManagement, Some(CRD::DeviceManagement(_))) => None,
            _ => {
                self.state = State::Dead;

                return vec![Effect::Fatal(SessionError::Malformed)];
            }
        };

        self.channel_id = response.communication_channel_id;

        // A route-back request gets a route-back data endpoint of the same
        // protocol (03/08/02 §6.5.1.1.3).
        let expected = matches!(
            (self.transport, response.data_endpoint),
            (Transport::Udp, Some(HPAI::Ipv4Udp { .. })) | (Transport::Tcp, Some(HPAI::Ipv4Tcp { .. }))
        );
        if !expected {
            self.state = State::Dead;

            return vec![Effect::Fatal(SessionError::Malformed)];
        }

        self.data_endpoint = response.data_endpoint;

        let Some(assigned) = assigned else {
            // A device management connection has no tunnelling features
            // to ask for: it is open once accepted.
            log::info!("Device management connected: channel_id={}", self.channel_id);

            return self.enter_connected(now);
        };

        self.assigned_address = assigned;
        log::info!("Tunnel connected: channel_id={}, assigned_address={}", self.channel_id, self.assigned_address);

        // A server may give no other service while it monitors the bus
        // (03/08/04 §2.2.4), and a connection that sends nothing has no use
        // for the APDU length.
        if matches!(self.kind, ConnectionKind::BusMonitor) {
            return self.enter_connected(now);
        }

        // Query the tunnel's IP-side max APDU (feature 0x07).
        vec![self.ask_feature(tunneling_feature_id::MAX_APDU_LENGTH, now)]
    }

    /// Ask the server for `feature`, and wait for the answer.
    fn ask_feature(&mut self, feature: u8, now: Instant) -> Effect {
        let request = TunnelingFeatureGetBuilder::new(self.channel_id, self.send_seq, feature);
        self.state = State::AwaitingFeatureResponse { deadline: now + ACK_TIMEOUT, received: false, feature };

        Effect::Send(serialize(&request))
    }

    /// The server has the feature request that is waited for.
    fn feature_request_received(&mut self, now: Instant) {
        if let State::AwaitingFeatureResponse { deadline, received, .. } = &mut self.state
            && !*received
        {
            *received = true;
            *deadline = now + FEATURE_TIMEOUT;
            self.send_seq = self.send_seq.wrapping_add(1);
        }
    }

    fn handle_feature_phase(&mut self, service_type: KNXnetIPServiceType, data: &[u8], now: Instant) -> Vec<Effect> {
        match service_type {
            KNXnetIPServiceType::TunnelingFeatureResponse => {
                let mut effects = match self.accept(service_type, data) {
                    Ok(effects) => effects,
                    Err(effects) => return effects,
                };
                let mut slice: &[u8] = data;

                let Ok(resp) = slice.parse::<TunnelingFeatureResponse>() else { return effects };
                let State::AwaitingFeatureResponse { feature, .. } = self.state else { return effects };

                if resp.feature_identifier != feature {
                    return effects;
                }

                // The acknowledgement of the request can be lost, or arrive
                // after the answer to it.
                self.feature_request_received(now);

                let value = if resp.return_code == 0x00 {
                    resp.value_u16().or_else(|| {
                        log::warn!("TunnelingFeatureResponse value length {}, expected 2", resp.value().len());
                        None
                    })
                } else {
                    log::warn!("TunnelingFeatureResponse error 0x{:02X}", resp.return_code);
                    None
                };

                if feature != tunneling_feature_id::MAX_APDU_LENGTH {
                    self.medium = value.and_then(BusMedium::from_mask_version);
                    effects.extend(self.enter_connected(now));

                    return effects;
                }

                if let Some(max_apdu) = value {
                    self.tunnel_max_apdu = max_apdu;
                }

                // An interface that answers the feature service also names
                // its bus medium, which decides how RF devices are loaded.
                effects.push(self.ask_feature(tunneling_feature_id::HOST_DEVICE_DESCRIPTOR_TYPE_0, now));

                effects
            }
            KNXnetIPServiceType::TunnelingAck => {
                if let Some((channel, sequence_counter, _)) = self.parse_ack(data)
                    && channel == self.channel_id
                    && sequence_counter == self.send_seq
                {
                    self.feature_request_received(now);
                }

                Vec::new()
            }
            // Bus traffic can start before the feature query resolves —
            // process it exactly as when connected (ack + deliver), so
            // nothing is lost and the server's sequence stays aligned.
            KNXnetIPServiceType::TunnelingRequest
            | KNXnetIPServiceType::TunnelingFeatureInfo
            | KNXnetIPServiceType::DisconnectRequest => self.handle_connected(service_type, data, now),
            _ => {
                log::debug!("Ignoring {} during feature query", service_type);
                Vec::new()
            }
        }
    }

    fn enter_connected(&mut self, now: Instant) -> Vec<Effect> {
        self.state = State::Connected;
        self.heartbeat_next = Some(now + HEARTBEAT_INTERVAL);
        log::info!("Tunnel max APDU: {}", self.tunnel_max_apdu);

        let mut effects = vec![Effect::Opened {
            assigned_address: self.assigned_address,
            max_apdu: self.tunnel_max_apdu,
            medium: self.medium,
        }];
        effects.extend(self.pump_send_queue(now));

        effects
    }

    fn handle_connected(&mut self, service_type: KNXnetIPServiceType, data: &[u8], now: Instant) -> Vec<Effect> {
        match service_type {
            request if request == self.data_services().0 => {
                let mut effects = match self.accept(request, data) {
                    Ok(effects) => effects,
                    Err(effects) => return effects,
                };

                if data.len() > CEMI_OFFSET {
                    effects.push(Effect::DeliverCemi(data[CEMI_OFFSET..].to_vec()));
                }

                effects
            }

            // An answer that came after its question was given up, and what
            // the server reports by itself. Neither is used, but both count
            // and are acknowledged as a request is (03/08/04 §3.1). A server
            // sends nothing else before it has the acknowledgement.
            KNXnetIPServiceType::TunnelingFeatureResponse | KNXnetIPServiceType::TunnelingFeatureInfo
                if !matches!(self.kind, ConnectionKind::DeviceManagement) =>
            {
                self.accept(service_type, data).unwrap_or_else(|effects| effects)
            }

            // Received acknowledgements are ignored on TCP (§2.6.2).
            ack if ack == self.data_services().1 && self.transport == Transport::Tcp => Vec::new(),
            ack if ack == self.data_services().1 => {
                let Some((channel, sequence_counter, status)) = self.parse_ack(data) else {
                    return Vec::new();
                };

                if channel != self.channel_id || self.awaiting_ack.is_none() {
                    return Vec::new();
                }

                if sequence_counter != self.send_seq {
                    return Vec::new();
                }

                self.awaiting_ack = None;
                self.send_seq = self.send_seq.wrapping_add(1);

                let result =
                    if status == ConnectionStatus::NoError { Ok(()) } else { Err(SessionError::NegativeAck(status)) };

                let mut effects = vec![Effect::SendComplete(result)];
                effects.extend(self.pump_send_queue(now));

                effects
            }

            KNXnetIPServiceType::ConnectionstateResponse => {
                let mut slice: &[u8] = data;

                if let Ok(resp) = slice.parse::<ConnectionstateResponse>()
                    && resp.communication_channel_id == self.channel_id
                    && self.heartbeat_wait.take().is_some()
                {
                    self.heartbeat_next = Some(now + HEARTBEAT_INTERVAL);
                }

                Vec::new()
            }

            KNXnetIPServiceType::DisconnectRequest => {
                let mut packet = data;

                let Ok(request) = packet.parse::<DisconnectRequest>() else { return Vec::new() };

                if request.communication_channel_id != self.channel_id {
                    return Vec::new();
                }

                log::info!("Server sent DisconnectRequest");

                let resp = DisconnectResponseBuilder::new(self.channel_id, ConnectionStatus::NoError);

                self.state = State::Dead;
                vec![Effect::Send(serialize(&resp)), Effect::Fatal(SessionError::Disconnected)]
            }

            other => {
                log::debug!("Ignoring service type: {}", other);
                Vec::new()
            }
        }
    }

    /// Take in a frame of the server that has a sequence number. Either result
    /// has what acknowledges it; `Err` is for a frame that is not to be
    /// processed: a repeated one, one out of sequence or of another channel.
    fn accept(&mut self, service_type: KNXnetIPServiceType, data: &[u8]) -> Result<Vec<Effect>, Vec<Effect>> {
        // The connection header is the same in all of them (03/08/02 §5.3).
        let Some(&[_, channel, sequence_counter, _]) = data.get(6..CEMI_OFFSET) else { return Err(Vec::new()) };

        if channel != self.channel_id {
            log::warn!("Discarding {service_type} for channel {channel} (ours is {})", self.channel_id);

            return Err(Vec::new());
        }

        if self.transport == Transport::Tcp {
            return Ok(Vec::new());
        }

        // 03/08/04 §2.6: acknowledge the expected sequence number and
        // the one before it (a repeat); silently discard anything else.
        let expected = self.recv_seq;

        if sequence_counter == expected {
            self.recv_seq = self.recv_seq.wrapping_add(1);

            Ok(vec![Effect::Send(self.ack_packet(sequence_counter))])
        } else if sequence_counter == expected.wrapping_sub(1) {
            Err(vec![Effect::Send(self.ack_packet(sequence_counter))])
        } else {
            log::warn!("Discarding {service_type} with seq {sequence_counter} (expected {expected})");
            Err(Vec::new())
        }
    }

    fn ack_packet(&self, sequence_counter: u8) -> Vec<u8> {
        match self.kind {
            ConnectionKind::Tunnel(_) | ConnectionKind::BusMonitor => serialize(&TunnelingAckBuilder {
                communication_channel_id: self.channel_id,
                sequence_counter,
                status: ConnectionStatus::NoError,
            }),
            ConnectionKind::DeviceManagement => serialize(&DeviceConfigurationAckBuilder::new(
                self.channel_id,
                sequence_counter,
                ConnectionStatus::NoError,
            )),
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    const CHANNEL: u8 = 21;

    fn t0() -> Instant {
        Instant::now()
    }

    fn server_connect_response() -> Vec<u8> {
        let crd = CRD::Tunnel(TunnelingCRD::new(IndividualAddress::new(15, 15, 250)));
        serialize(&ConnectResponseBuilder::new(CHANNEL, ConnectionStatus::NoError, nat_hpai(), Some(crd)))
    }

    fn server_feature_response(seq: u8, max_apdu: u16) -> Vec<u8> {
        serialize(&TunnelingFeatureResponseBuilder::with_value(
            CHANNEL,
            seq,
            tunneling_feature_id::MAX_APDU_LENGTH,
            0x00,
            &max_apdu.to_be_bytes(),
        ))
    }

    fn server_tunneling_request(seq: u8, cemi: &[u8]) -> Vec<u8> {
        serialize(&TunnelingRequestBuilder::with_payload(CHANNEL, seq, cemi))
    }

    fn server_ack(seq: u8) -> Vec<u8> {
        serialize(&TunnelingAckBuilder {
            communication_channel_id: CHANNEL,
            sequence_counter: seq,
            status: ConnectionStatus::NoError,
        })
    }

    /// What the client acknowledges the server's frame `seq` with.
    fn client_ack(seq: u8) -> Vec<u8> {
        server_ack(seq)
    }

    /// Drive a session through the full handshake, returning it Connected.
    fn connected_session(now: Instant) -> TunnelSession {
        let (mut session, effects) = TunnelSession::start(now);

        assert!(matches!(effects[..], [Effect::Send(_)]));

        let effects = session.handle_packet(&server_connect_response(), now);
        assert!(matches!(effects[..], [Effect::Send(_)])); // FeatureGet

        let effects = session.handle_packet(&server_feature_response(0, 254), now);
        // The acknowledgement, and the FeatureGet of the medium.
        assert!(matches!(&effects[..], [Effect::Send(ack), Effect::Send(_)] if *ack == client_ack(0)));

        let effects = session.handle_packet(&server_descriptor_response(0x091A), now);
        assert!(matches!(
            &effects[..],
            [Effect::Send(ack), Effect::Opened { max_apdu: 254, medium: Some(BusMedium::Tp1), .. }]
                if *ack == client_ack(1)
        ));
        assert!(matches!(session.state, State::Connected));

        session
    }

    /// A TCP session through its handshake: route-back TCP endpoints and
    /// an extended CRI for 15.15.1.
    fn connected_tcp_session(now: Instant) -> TunnelSession {
        let address = IndividualAddress::new(15, 15, 1);
        let (mut session, effects) = TunnelSession::start_with(now, Transport::Tcp, Some(address));

        let [Effect::Send(request)] = &effects[..] else { panic!("one CONNECT_REQUEST") };

        let request = { &request[..] }.parse::<ConnectRequest>().expect("a CONNECT_REQUEST");
        assert_eq!(request.control_endpoint, route_back(Transport::Tcp));
        assert_eq!(request.data_endpoint, route_back(Transport::Tcp));
        assert!(matches!(request.cri, CRI::Tunnel(cri) if cri.individual_address() == Some(address)));

        let crd = CRD::Tunnel(TunnelingCRD::new(address));
        let response = serialize(&ConnectResponseBuilder::new(
            CHANNEL,
            ConnectionStatus::NoError,
            route_back(Transport::Tcp),
            Some(crd),
        ));
        session.handle_packet(&response, now);
        session.handle_packet(&server_feature_response(0, 254), now);
        let effects = session.handle_packet(&server_descriptor_response(0x57B0), now);
        assert!(matches!(effects[0], Effect::Opened { assigned_address, .. } if assigned_address == address));

        session
    }

    #[test]
    fn on_tcp_frames_are_complete_when_sent_and_nothing_is_acknowledged() {
        let now = t0();
        let mut session = connected_tcp_session(now);
        let effects = session.send_cemi(vec![0x11, 0x00], now);
        assert!(matches!(&effects[..], [Effect::Send(_), Effect::SendComplete(Ok(()))]));

        // A second frame does not wait for anything.
        let effects = session.send_cemi(vec![0x11, 0x01], now);
        assert!(matches!(&effects[..], [Effect::Send(_), Effect::SendComplete(Ok(()))]));

        // Received frames are delivered whatever their sequence counter,
        // without an acknowledgement; acknowledgements are ignored.
        let cemi = [0x29, 0x00, 0xB0, 0x60];
        assert_eq!(session.handle_packet(&server_tunneling_request(9, &cemi), now), [Effect::DeliverCemi(
            cemi.to_vec()
        )]);
        assert_eq!(session.handle_packet(&server_tunneling_request(9, &cemi), now), [Effect::DeliverCemi(
            cemi.to_vec()
        )]);
        assert!(session.handle_packet(&server_ack(2), now).is_empty());
    }

    #[test]
    fn a_bus_monitor_tunnel_opens_without_features_and_acknowledges_what_it_gets() {
        let now = t0();
        let (mut session, effects) = TunnelSession::start_kind(now, Transport::Udp, ConnectionKind::BusMonitor);

        let [Effect::Send(request)] = &effects[..] else { panic!("one CONNECT_REQUEST") };
        let request = { &request[..] }.parse::<ConnectRequest>().expect("a CONNECT_REQUEST");
        let CRI::Tunnel(cri) = request.cri else { panic!("a tunnel") };
        assert_eq!(cri.knx_layer, TunnelingLayer::BusMonitor);
        assert_eq!(cri.individual_address, None);

        // The first thing said after the answer is the acknowledgement.
        let effects = session.handle_packet(&server_connect_response(), now);
        assert!(matches!(effects[..], [Effect::Opened { medium: None, .. }]), "{effects:?}");

        let cemi = [0x2B, 0x03, 0x03, 0x01, 0x00, 0xCC];
        assert_eq!(session.handle_packet(&server_tunneling_request(0, &cemi), now), [
            Effect::Send(client_ack(0)),
            Effect::DeliverCemi(cemi.to_vec())
        ]);
    }

    /// Only the layer that was refused is an answer about bus monitor mode.
    #[test]
    fn a_server_without_bus_monitor_mode_is_told_from_one_that_is_busy() {
        let monitor = ConnectionKind::BusMonitor;

        for (kind, status, error) in [
            (monitor, ConnectionStatus::LayerNotSupported, SessionError::BusMonitorRefused),
            (monitor, ConnectionStatus::NoMoreConnections, SessionError::Refused(ConnectionStatus::NoMoreConnections)),
            (
                ConnectionKind::Tunnel(None),
                ConnectionStatus::LayerNotSupported,
                SessionError::Refused(ConnectionStatus::LayerNotSupported),
            ),
        ] {
            let mut session = TunnelSession::start_kind(t0(), Transport::Udp, kind).0;
            let refusal = serialize(&ConnectResponseBuilder::new(0, status, nat_hpai(), None));
            assert_eq!(session.handle_packet(&refusal, t0()), [Effect::Fatal(error)]);
        }
    }

    /// A refusal is only the channel and the status (03/08/02 §7.8.2). It is
    /// an answer, and not to be waited past.
    #[test]
    fn a_refusal_without_an_endpoint_is_heard() {
        for (kind, status, error) in [
            (ConnectionKind::BusMonitor, 0x29, SessionError::BusMonitorRefused),
            // The layer is the only option that is asked for.
            (ConnectionKind::BusMonitor, 0x23, SessionError::BusMonitorRefused),
            (ConnectionKind::BusMonitor, 0x24, SessionError::Refused(ConnectionStatus::NoMoreConnections)),
            (ConnectionKind::Tunnel(None), 0x24, SessionError::Refused(ConnectionStatus::NoMoreConnections)),
        ] {
            let mut session = TunnelSession::start_kind(t0(), Transport::Udp, kind).0;
            let refusal = [0x06, 0x10, 0x02, 0x06, 0x00, 0x08, 0x00, status];
            assert_eq!(session.handle_packet(&refusal, t0()), [Effect::Fatal(error)]);
        }
    }

    #[test]
    fn a_device_management_connection_opens_without_features_and_uses_its_own_services() {
        let now = t0();
        let (mut session, effects) = TunnelSession::start_kind(now, Transport::Udp, ConnectionKind::DeviceManagement);

        let [Effect::Send(request)] = &effects[..] else { panic!("one CONNECT_REQUEST") };

        let request = { &request[..] }.parse::<ConnectRequest>().expect("a CONNECT_REQUEST");
        assert!(matches!(request.cri, CRI::DeviceManagement(_)));

        // A tunnel's answer is not one to a device management request.
        let mut refused = TunnelSession::start_kind(now, Transport::Udp, ConnectionKind::DeviceManagement).0;
        assert_eq!(refused.handle_packet(&server_connect_response(), now), [Effect::Fatal(SessionError::Malformed)]);

        // The server's answer opens the connection at once: there are no
        // tunnelling features to ask for, and no address is assigned.
        let crd = CRD::DeviceManagement(DeviceManagementCRD);
        let response =
            serialize(&ConnectResponseBuilder::new(CHANNEL, ConnectionStatus::NoError, nat_hpai(), Some(crd)));
        let effects = session.handle_packet(&response, now);
        assert!(
            matches!(effects[..], [Effect::Opened { assigned_address, .. }] if assigned_address == IndividualAddress::new(0, 0, 0))
        );

        // A frame goes out as a DEVICE_CONFIGURATION_REQUEST under sequence
        // number 0, and its DEVICE_CONFIGURATION_ACK completes it.
        let read = [0xFC, 0x00, 0x00, 0x01, 0x39, 0x10, 0x01];

        let [Effect::Send(packet)] = &session.send_cemi(read.to_vec(), now)[..] else { panic!("one request") };

        assert_eq!(peek_service_type(packet), Ok(KNXnetIPServiceType::DeviceConfigurationRequest));
        assert_eq!(&packet[CEMI_OFFSET..], read);

        // A tunnelling acknowledgement does not answer it.
        assert!(session.handle_packet(&server_ack(0), now).is_empty());

        let ack = serialize(&DeviceConfigurationAckBuilder::new(CHANNEL, 0, ConnectionStatus::NoError));
        assert_eq!(session.handle_packet(&ack, now), [Effect::SendComplete(Ok(()))]);

        // The device's confirmation arrives as its own request: it is
        // acknowledged and delivered.
        let confirmation = [0xFB, 0x00, 0x00, 0x01, 0x39, 0x10, 0x01, 0x11];
        let request = serialize(&DeviceConfigurationRequestBuilder::with_payload(CHANNEL, 0, &confirmation));
        let effects = session.handle_packet(&request, now);

        let [Effect::Send(ack), Effect::DeliverCemi(delivered)] = &effects[..] else { panic!("an ack and the frame") };

        assert_eq!(peek_service_type(ack), Ok(KNXnetIPServiceType::DeviceConfigurationAck));
        assert_eq!(delivered, &confirmation);
    }

    fn server_descriptor_response(mask_version: u16) -> Vec<u8> {
        serialize(&TunnelingFeatureResponseBuilder::with_value(
            CHANNEL,
            1,
            tunneling_feature_id::HOST_DEVICE_DESCRIPTOR_TYPE_0,
            0x00,
            &mask_version.to_be_bytes(),
        ))
    }

    #[test]
    fn handshake_with_feature_response() {
        let now = t0();
        let session = connected_session(now);

        assert_eq!(session.assigned_address, IndividualAddress::new(15, 15, 250));
        assert_eq!(session.send_seq, 2); // the two FeatureGets consumed 0 and 1
    }

    #[test]
    fn an_unanswered_medium_query_leaves_the_medium_unknown() {
        let now = t0();
        let (mut session, _) = TunnelSession::start(now);
        session.handle_packet(&server_connect_response(), now);
        session.handle_packet(&server_feature_response(0, 254), now);

        // A response to another feature does not answer the medium query.
        assert_eq!(session.handle_packet(&server_feature_response(1, 128), now), [Effect::Send(client_ack(1))]);

        let effects = session.poll(now + ACK_TIMEOUT + Duration::from_millis(1));

        assert!(matches!(effects[0], Effect::Opened { max_apdu: 254, medium: None, .. }));
        assert_eq!(session.send_seq, 1); // seq 1 was never consumed
    }

    /// A server that has a request, but no answer to it in time. Its sequence
    /// number is gone: a frame under the same one would be a repetition.
    #[test]
    fn a_feature_request_that_was_received_keeps_its_sequence_number() {
        let now = t0();
        let (mut session, _) = TunnelSession::start(now);
        session.handle_packet(&server_connect_response(), now);

        assert!(session.handle_packet(&server_ack(0), now).is_empty());
        assert!(session.poll(now + ACK_TIMEOUT + Duration::from_millis(1)).is_empty(), "it has 3 s to answer");

        let effects = session.poll(now + FEATURE_TIMEOUT + Duration::from_millis(1));
        assert!(matches!(effects[..], [Effect::Opened { .. }]));
        assert_eq!(session.send_seq, 1);

        // The answer that comes after all is acknowledged, as the server
        // holds everything back until it is, and changes nothing.
        let late = session.handle_packet(&server_feature_response(0, 100), now);
        assert_eq!(late, [Effect::Send(client_ack(0))]);
        assert_eq!(session.tunnel_max_apdu, MAX_APDU_LENGTH_EXTENDED);

        let cemi = [0x29, 0x00, 0xBC, 0xE0, 0x11, 0x01, 0x08, 0x01, 0x01, 0x00, 0x80];
        assert_eq!(session.handle_packet(&server_tunneling_request(1, &cemi), now), [
            Effect::Send(client_ack(1)),
            Effect::DeliverCemi(cemi.to_vec())
        ]);
    }

    /// A server repeats an answer when its acknowledgement was lost.
    #[test]
    fn a_repeated_feature_response_is_acknowledged_again_and_asks_nothing() {
        let now = t0();
        let (mut session, _) = TunnelSession::start(now);
        session.handle_packet(&server_connect_response(), now);
        session.handle_packet(&server_feature_response(0, 254), now);

        assert_eq!(session.handle_packet(&server_feature_response(0, 254), now), [Effect::Send(client_ack(0))]);
        assert!(matches!(session.state, State::AwaitingFeatureResponse { received: false, .. }));
    }

    #[test]
    fn disconnect_requires_a_complete_packet_and_our_channel() {
        let now = t0();
        let mut session = connected_session(now);
        let request = serialize(&DisconnectRequestBuilder::new(CHANNEL, nat_hpai()));
        for length in 0..request.len() {
            assert!(session.handle_packet(&request[..length], now).is_empty());
        }
        let foreign = serialize(&DisconnectRequestBuilder::new(CHANNEL + 1, nat_hpai()));
        assert!(session.handle_packet(&foreign, now).is_empty());
        assert!(matches!(session.state, State::Connected));
        assert!(matches!(session.handle_packet(&request, now).last(), Some(Effect::Fatal(SessionError::Disconnected))));

        let mut session = connected_session(now);
        session.close(now);
        let response = serialize(&DisconnectResponseBuilder::new(CHANNEL, ConnectionStatus::NoError));
        for length in 0..response.len() {
            assert!(session.handle_packet(&response[..length], now).is_empty());
        }
        let foreign = serialize(&DisconnectResponseBuilder::new(CHANNEL + 1, ConnectionStatus::NoError));
        assert!(session.handle_packet(&foreign, now).is_empty());
        assert_eq!(session.handle_packet(&response, now), [Effect::Closed]);
    }

    #[test]
    fn handshake_feature_timeout_falls_back() {
        let now = t0();
        let (mut session, _) = TunnelSession::start(now);
        session.handle_packet(&server_connect_response(), now);

        // No feature response — poll past the deadline.
        let effects = session.poll(now + ACK_TIMEOUT + Duration::from_millis(1));

        assert!(matches!(effects[0], Effect::Opened { max_apdu: MAX_APDU_LENGTH_EXTENDED, medium: None, .. }));
        assert_eq!(session.send_seq, 0); // seq 0 was never consumed
    }

    #[test]
    fn connect_refused() {
        let now = t0();
        let (mut session, _) = TunnelSession::start(now);
        let resp = serialize(&ConnectResponseBuilder::new(0, ConnectionStatus::NoMoreConnections, nat_hpai(), None));
        let effects = session.handle_packet(&resp, now);
        assert_eq!(effects, vec![Effect::Fatal(SessionError::Refused(ConnectionStatus::NoMoreConnections))]);
    }

    #[test]
    fn connect_timeout() {
        let now = t0();
        let (mut session, _) = TunnelSession::start(now);
        let effects = session.poll(now + CONNECT_TIMEOUT + Duration::from_millis(1));
        assert_eq!(effects, vec![Effect::Fatal(SessionError::ConnectTimeout)]);
    }

    #[test]
    fn send_acked_and_seq_advances() {
        let now = t0();
        let mut session = connected_session(now);

        let effects = session.send_cemi(vec![0x11, 0x00], now);
        assert!(matches!(effects[..], [Effect::Send(_)]));

        // The two feature requests used sequence numbers 0 and 1.
        let effects = session.handle_packet(&server_ack(2), now);
        assert_eq!(effects, vec![Effect::SendComplete(Ok(()))]);
        assert_eq!(session.send_seq, 3);
    }

    #[test]
    fn send_window_queues_second_frame() {
        let now = t0();
        let mut session = connected_session(now);

        assert!(matches!(session.send_cemi(vec![1], now)[..], [Effect::Send(_)]));

        // Window occupied: second send queues silently.
        assert!(session.send_cemi(vec![2], now).is_empty());

        // Ack for the first frees the window and sends the second.
        let effects = session.handle_packet(&server_ack(2), now);
        assert!(matches!(effects[..], [Effect::SendComplete(Ok(())), Effect::Send(_)]));
    }

    #[test]
    fn ack_timeout_retries_then_dies() {
        let now = t0();
        let mut session = connected_session(now);
        session.send_cemi(vec![1], now);

        // First timeout: retransmit.
        let effects = session.poll(now + ACK_TIMEOUT + Duration::from_millis(1));
        assert!(matches!(effects[..], [Effect::Send(_)]));

        // Second timeout: dead.
        let effects = session.poll(now + 2 * ACK_TIMEOUT + Duration::from_millis(2));
        assert_eq!(effects, vec![
            Effect::SendComplete(Err(SessionError::AckTimeout)),
            Effect::Fatal(SessionError::AckTimeout)
        ]);
    }

    #[test]
    fn incoming_request_acked_and_delivered() {
        let now = t0();
        let mut session = connected_session(now);

        let cemi = [0x29, 0x00, 0xBC, 0xE0, 0x11, 0x01, 0x00, 0x03, 0x01, 0x00, 0x81];
        let effects = session.handle_packet(&server_tunneling_request(2, &cemi), now);
        assert!(matches!(effects[0], Effect::Send(_))); // TunnelingAck
        assert_eq!(effects[1], Effect::DeliverCemi(cemi.to_vec()));

        // A repeat of the same frame: acked again, not delivered again.
        let effects = session.handle_packet(&server_tunneling_request(2, &cemi), now);
        assert!(matches!(effects[..], [Effect::Send(_)]));

        // Far-future sequence: discarded without ack.
        let effects = session.handle_packet(&server_tunneling_request(9, &cemi), now);
        assert!(effects.is_empty());
    }

    #[test]
    fn heartbeat_answered() {
        let now = t0();
        let mut session = connected_session(now);

        let hb_at = now + HEARTBEAT_INTERVAL + Duration::from_millis(1);
        let effects = session.poll(hb_at);
        assert!(matches!(effects[..], [Effect::Send(_)])); // ConnectionstateRequest

        let resp = serialize(&ConnectionstateResponseBuilder::new(CHANNEL, ConnectionStatus::NoError));
        assert!(session.handle_packet(&resp, hb_at).is_empty());

        // Next heartbeat is scheduled one interval later, not immediately.
        assert!(session.next_deadline().expect("heartbeat scheduled") > hb_at + HEARTBEAT_INTERVAL - HEARTBEAT_TIMEOUT);
    }

    #[test]
    fn heartbeat_unanswered_twice_is_fatal() {
        let now = t0();
        let mut session = connected_session(now);

        let hb_at = now + HEARTBEAT_INTERVAL + Duration::from_millis(1);
        assert!(matches!(session.poll(hb_at)[..], [Effect::Send(_)]));

        let retry_at = hb_at + HEARTBEAT_TIMEOUT + Duration::from_millis(1);
        assert!(matches!(session.poll(retry_at)[..], [Effect::Send(_)]));

        let dead_at = retry_at + HEARTBEAT_TIMEOUT + Duration::from_millis(1);
        assert_eq!(session.poll(dead_at), vec![Effect::Fatal(SessionError::HeartbeatLost)]);
    }

    #[test]
    fn server_disconnect_is_fatal() {
        let now = t0();
        let mut session = connected_session(now);
        let req = serialize(&DisconnectRequestBuilder::new(CHANNEL, nat_hpai()));
        let effects = session.handle_packet(&req, now);
        assert!(matches!(effects[0], Effect::Send(_))); // DisconnectResponse
        assert_eq!(effects[1], Effect::Fatal(SessionError::Disconnected));
    }

    #[test]
    fn local_close_completes_on_response() {
        let now = t0();
        let mut session = connected_session(now);
        assert!(matches!(session.close(now)[..], [Effect::Send(_)]));

        let resp = serialize(&DisconnectResponseBuilder::new(CHANNEL, ConnectionStatus::NoError));
        assert_eq!(session.handle_packet(&resp, now), vec![Effect::Closed]);
    }

    #[test]
    fn local_close_completes_on_timeout() {
        let now = t0();
        let mut session = connected_session(now);
        session.close(now);
        let effects = session.poll(now + DISCONNECT_TIMEOUT + Duration::from_millis(1));
        assert_eq!(effects, vec![Effect::Closed]);
    }
}
