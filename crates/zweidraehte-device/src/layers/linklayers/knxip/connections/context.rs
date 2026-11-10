//! Per-connection state types for the KNX/IP connection manager.

use core::net::SocketAddrV4;

use embassy_time::Instant;
use heapless::Deque;

use crate::buffers::{Buffer, DynBufferManager};
use zweidraehte_proto::messages::knxip::substructs::ConnectionType;

use super::super::types::{PendingResponse, ResponseTarget};

// ============================================================================
// Connect Access
// ============================================================================

/// What a CONNECT_REQUEST's user may open (03/08/09 §2.2.1.4.2, 03/08/04
/// §5.4.3.3.2).
///
/// The restrictions exist only for a connection type whose service family
/// is secured in PID_SECURED_SERVICE_FAMILIES, and never for the
/// management user (01h), who has access to every KNXnet/IP resource.
/// Computed once per CONNECT_REQUEST by the dispatcher from the session's
/// user and the IP Secure configuration; plain data, so the handlers need
/// no view of the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ConnectAccess {
    /// A Device Management connection may be opened.
    pub device_management: bool,
    /// Tunnelling is limited to [`tunnel_slots`](Self::tunnel_slots).
    pub tunnel_restricted: bool,
    /// Bit `k` set: tunnel slot `k`, tunnelling address index `k + 1` in
    /// PID_TUNNELLING_USERS, may be used.
    pub tunnel_slots: u32,
}

impl ConnectAccess {
    /// No restriction: a plain connect to an unsecured family, or the
    /// management user.
    pub const OPEN: Self = Self { device_management: true, tunnel_restricted: false, tunnel_slots: u32::MAX };

    /// The access of `user_id` in a secure session, for a device with
    /// `tunnel_slots` tunnelling addresses.
    ///
    /// - DEVICE_MGMT_CONNECTION: "only the management user (01h) has
    ///   access" once the family is secured.
    /// - TUNNEL_CONNECTION: once the family is secured, a user other than
    ///   01h may use exactly the addresses PID_TUNNELLING_USERS links it to.
    ///
    /// The mask holds 32 slots; slots beyond it stay unlinked, so a larger
    /// tunnel capacity fails closed for everyone but the management user.
    pub fn for_user<V: crate::ip::IpSecureStateView>(config: &V, user_id: u8, tunnel_slots: usize) -> Self {
        use zweidraehte_proto::messages::knxip::substructs::ServiceFamily;

        if user_id == super::super::secure::user_id::MANAGEMENT {
            return Self::OPEN;
        }

        let device_management = config.secured_service_family(ServiceFamily::DeviceManagement) == 0;
        let tunnel_restricted = config.secured_service_family(ServiceFamily::Tunneling) != 0;
        let mut linked = 0u32;
        for slot in 0..tunnel_slots.min(32) {
            // Tunnelling address index `slot + 1` (1-based) names slot
            // `slot`; see PID_TUNNELLING_ADDRESSES.
            if config.tunnelling_user_allowed(user_id, (slot + 1) as u8) {
                linked |= 1 << slot;
            }
        }
        Self { device_management, tunnel_restricted, tunnel_slots: if tunnel_restricted { linked } else { u32::MAX } }
    }

    /// Whether tunnel slot `slot` may be used.
    pub fn tunnel_slot_allowed(&self, slot: usize) -> bool {
        !self.tunnel_restricted || (slot < 32 && self.tunnel_slots & (1 << slot) != 0)
    }
}

/// Who sent a connection-oriented frame: the IP Secure session it arrived
/// in (`None` for plain frames) and what that session's user may open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Requester {
    pub session: Option<u16>,
    pub access: ConnectAccess,
}

// ============================================================================
// Connection Transport
// ============================================================================

/// The transport over which a KNX/IP connection was established.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ConnectionTransport {
    /// Connection runs over UDP — responses go to the data endpoint.
    Udp,
    /// Connection runs over TCP — responses go back on the same stream.
    Tcp { tcp_idx: usize },
}

// ============================================================================
// Pending ACK
// ============================================================================

/// Tracks a server->client frame waiting for an ACK (UDP only).
///
/// When the server sends a `DeviceConfigurationRequest` or `TunnelingRequest`
/// to a client, it stores a copy here for potential retransmission. The ACK
/// timeout and retry limits differ by connection type:
///
/// - Tunneling: 1s timeout, 1 retry (spec 03/08/04 §2.6.1)
/// - Device Management: 10s timeout, 3 retries (spec 03/08/03 §2.3.2)
pub struct PendingAck {
    /// The sequence counter we sent — the ACK must echo this value.
    pub sequence_counter: u8,
    /// Serialized frame for retransmission.
    pub buffer: Buffer<'static>,
    /// Where to send the retransmission.
    pub target: ResponseTarget,
    /// When the frame was (last) sent.
    pub sent_at: Instant,
    /// How many times we've already sent this frame (0 = first send).
    pub attempt: u8,
    /// The client acknowledged it with an error status. That counts as a
    /// timeout: the frame is repeated at once (03/08/04 §2.6.1, 03/08/03
    /// §2.3.2).
    pub rejected: bool,
}

impl PendingAck {
    /// Whether the frame needs its repetition (or, with none left, the
    /// connection its end): unacknowledged for `timeout`, or rejected.
    pub fn is_due(&self, now: Instant, timeout: embassy_time::Duration) -> bool {
        self.rejected || now - self.sent_at >= timeout
    }
}

/// Server->client frames a UDP connection can hold back while one waits
/// for its ACK.
// TODO: size from the definition once a device needs a deeper queue; four
// covers an L_Data.con with the frames that follow it on a busy line.
pub const SEND_QUEUE_SIZE: usize = 4;

/// Offset of the sequence counter in a connection-oriented KNXnet/IP
/// frame: the 6-octet header, then the connection header's structure
/// length and channel id (03/08/02 §5.3).
const SEQUENCE_COUNTER_OFFSET: usize = 8;

// ============================================================================
// Connection Context
// ============================================================================

/// Per-connection state tracked by the connection manager.
///
/// Exposed to [`ConnectionTypeHandler`](super::ConnectionTypeHandler)
/// implementations so they can read/update sequence counters and access
/// endpoint information.
pub struct ConnectionContext {
    pub channel_id: u8,
    pub connection_type: ConnectionType,
    pub control_endpoint: SocketAddrV4,
    pub data_endpoint: SocketAddrV4,
    pub recv_sequence_counter: u8,
    pub send_sequence_counter: u8,
    pub last_activity: Instant,
    pub socket_idx: usize,
    /// Which transport this connection uses.
    pub transport: ConnectionTransport,
    /// Server->client frame awaiting an ACK. `None` when no frame is
    /// in flight or when the connection uses TCP (which has no ACKs).
    pub pending_ack: Option<PendingAck>,
    /// Server->client frames waiting for `pending_ack` to clear, in order.
    /// Their sequence counters are set when they are sent.
    pub send_queue: Deque<Buffer<'static>, SEND_QUEUE_SIZE>,
    /// The IP Secure session this connection was created in, if any.
    ///
    /// Per 03/08/09 §2.2.3.4, connections created within a secure
    /// session only accept frames arriving through that same session;
    /// CONNECTIONSTATE_REQUEST / DISCONNECT_REQUEST referencing the
    /// channel from outside it are answered with `E_CONNECTION_ID`,
    /// and data frames are discarded. Always `None` on non-secure
    /// builds.
    pub secure_session_id: Option<u16>,
}

impl ConnectionContext {
    /// Build a [`ResponseTarget`] for sending data frames to the client.
    ///
    /// For UDP, routes to the data endpoint on the originating socket.
    /// For TCP, routes back on the TCP connection.
    pub fn response_target(&self) -> ResponseTarget {
        match self.transport {
            ConnectionTransport::Udp => {
                ResponseTarget::Udp { destination: self.data_endpoint, socket_idx: self.socket_idx }
            }
            ConnectionTransport::Tcp { tcp_idx } => ResponseTarget::Tcp { tcp_idx },
        }
    }

    /// Send a server->client data frame (TUNNELLING_REQUEST,
    /// DEVICE_CONFIGURATION_REQUEST), built with any sequence counter.
    ///
    /// Over UDP the sender waits for each frame's ACK before the next
    /// (03/08/04 §2.6.1, 03/08/03 §2.3.2): the client acknowledges only
    /// the sequence counter it expects, and a second frame in flight would
    /// leave the first one without its repetition. A frame sent while
    /// another waits is queued, and [`send_queued`](Self::send_queued) sends
    /// it once the ACK arrives. Returns the frame to send now, if any.
    pub fn send_data_frame(
        &mut self,
        frame: Buffer<'static>,
        buffer_manager: &DynBufferManager<'static>,
    ) -> Option<PendingResponse> {
        if self.pending_ack.is_some() {
            if self.send_queue.push_back(frame).is_err() {
                warn!("Channel {}: send queue full, dropping a frame for the client", self.channel_id);
            }

            return None;
        }

        self.transmit(frame, buffer_manager)
    }

    /// Send the next queued frame once nothing waits for an ACK.
    pub fn send_queued(&mut self, buffer_manager: &DynBufferManager<'static>) -> Option<PendingResponse> {
        if self.pending_ack.is_some() {
            return None;
        }

        let frame = self.send_queue.pop_front()?;
        self.transmit(frame, buffer_manager)
    }

    /// Record the client's ACK for `sequence_counter`. An error status
    /// keeps the frame for its repetition.
    pub fn acknowledge(&mut self, sequence_counter: u8, accepted: bool) {
        let Some(pending) = &mut self.pending_ack else {
            trace!("Channel {}: ACK seq={} with no frame pending", self.channel_id, sequence_counter);

            return;
        };

        if sequence_counter != pending.sequence_counter {
            warn!(
                "Channel {}: ACK seq={} doesn't match pending seq {}",
                self.channel_id, sequence_counter, pending.sequence_counter
            );
        } else if accepted {
            trace!("Channel {}: seq={} acknowledged", self.channel_id, sequence_counter);
            self.pending_ack = None;
        } else {
            warn!("Channel {}: seq={} acknowledged with an error, repeating", self.channel_id, sequence_counter);
            pending.rejected = true;
        }
    }

    fn transmit(
        &mut self,
        mut frame: Buffer<'static>,
        buffer_manager: &DynBufferManager<'static>,
    ) -> Option<PendingResponse> {
        let Some(counter) = frame.get_mut(SEQUENCE_COUNTER_OFFSET) else {
            warn!("Channel {}: dropping a frame without a connection header", self.channel_id);

            return None;
        };

        let sequence_counter = self.send_sequence_counter;
        *counter = sequence_counter;
        self.send_sequence_counter = sequence_counter.wrapping_add(1);
        let target = self.response_target();

        // Over UDP, keep a copy for the repetition. Without a buffer for it
        // the frame is sent unguarded rather than not at all.
        if matches!(self.transport, ConnectionTransport::Udp) {
            match buffer_manager.try_alloc_from_slice(&frame) {
                Some(buffer) => {
                    self.pending_ack = Some(PendingAck {
                        sequence_counter,
                        buffer,
                        target,
                        sent_at: Instant::now(),
                        attempt: 0,
                        rejected: false,
                    })
                }
                None => warn!("Channel {}: no buffer to keep seq={} for repetition", self.channel_id, sequence_counter),
            }
        }

        Some(PendingResponse { buffer: frame, target })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layers::linklayers::knxip::test_support::leaked_buffer_manager;
    use embassy_time::Duration;

    fn connection(transport: ConnectionTransport) -> ConnectionContext {
        let endpoint = SocketAddrV4::new(core::net::Ipv4Addr::LOCALHOST, 3671);
        ConnectionContext {
            channel_id: 7,
            connection_type: ConnectionType::Tunnel,
            control_endpoint: endpoint,
            data_endpoint: endpoint,
            recv_sequence_counter: 0,
            send_sequence_counter: 0,
            last_activity: Instant::now(),
            socket_idx: 0,
            transport,
            pending_ack: None,
            send_queue: Deque::new(),
            secure_session_id: None,
        }
    }

    /// A TUNNELLING_REQUEST carrying `payload`, with a placeholder
    /// sequence counter.
    fn frame(buffers: &DynBufferManager<'static>, payload: u8) -> Buffer<'static> {
        buffers
            .try_alloc_from_slice(&[0x06, 0x10, 0x04, 0x20, 0x00, 0x0b, 0x04, 0x07, 0xff, 0x00, payload])
            .expect("test pool has room")
    }

    fn sent(response: Option<PendingResponse>) -> (u8, u8) {
        let response = response.expect("a frame to send now");
        (response.buffer[SEQUENCE_COUNTER_OFFSET], response.buffer[10])
    }

    #[test]
    fn udp_sends_the_next_frame_only_after_the_ack_of_the_last() {
        let buffers = leaked_buffer_manager::<16, 32>();
        let mut conn = connection(ConnectionTransport::Udp);

        // An L_Data.con followed at once by two frames: only the first
        // leaves; the others wait in order.
        assert_eq!(sent(conn.send_data_frame(frame(buffers, 1), buffers)), (0, 1));
        assert!(conn.send_data_frame(frame(buffers, 2), buffers).is_none());
        assert!(conn.send_data_frame(frame(buffers, 3), buffers).is_none());
        assert!(conn.send_queued(buffers).is_none(), "still waiting for seq 0");

        // A stale ACK changes nothing; the right one releases the next frame.
        conn.acknowledge(5, true);

        assert!(conn.send_queued(buffers).is_none());

        conn.acknowledge(0, true);

        assert_eq!(sent(conn.send_queued(buffers)), (1, 2));
        assert_eq!(conn.pending_ack.as_ref().map(|p| p.sequence_counter), Some(1));

        conn.acknowledge(1, true);

        assert_eq!(sent(conn.send_queued(buffers)), (2, 3));

        conn.acknowledge(2, true);

        assert!(conn.send_queued(buffers).is_none());
        assert!(conn.pending_ack.is_none());
    }

    #[test]
    fn an_error_ack_keeps_the_frame_for_its_repetition() {
        let buffers = leaked_buffer_manager::<4, 32>();
        let mut conn = connection(ConnectionTransport::Udp);
        assert_eq!(sent(conn.send_data_frame(frame(buffers, 1), buffers)), (0, 1));

        let now = Instant::now();

        let pending = conn.pending_ack.as_ref().expect("frame kept for repetition");
        assert!(!pending.is_due(now, Duration::from_secs(1)));

        conn.acknowledge(0, false);
        let pending = conn.pending_ack.as_ref().expect("a rejected frame stays pending");
        assert!(pending.is_due(now, Duration::from_secs(1)), "an error status counts as a timeout");
        assert_eq!((pending.buffer[SEQUENCE_COUNTER_OFFSET], pending.buffer[10]), (0, 1), "repeated as sent");
    }

    #[test]
    fn tcp_sends_every_frame_at_once() {
        let buffers = leaked_buffer_manager::<4, 32>();
        let mut conn = connection(ConnectionTransport::Tcp { tcp_idx: 0 });

        for payload in 0..3 {
            assert_eq!(sent(conn.send_data_frame(frame(buffers, payload), buffers)), (payload, payload));
        }

        assert!(conn.pending_ack.is_none() && conn.send_queue.is_empty());
    }
}
