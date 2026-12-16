//! Frame routing, response dispatch, retry queue, and TCP channel
//! tracking for KNX/IP. All entries here are `impl KnxNetIp` methods
//! that the runtime event loop calls into.

use crate::ip::IpSecureStateView;
use core::net::SocketAddrV4;

use crate::buffers::{Buffer, DynBufferManager};
use crate::layers::linklayers::knxip::context::IpAdditionalIndividualAddressContext;
use core::future::{pending, poll_fn};
use embassy_sync::{
    blocking_mutex::raw::NoopRawMutex,
    channel::{Channel, DynamicSender, TrySendError},
};
use embassy_time::{Duration, Instant};
use zweidraehte_proto::encoding::cemi::CemiMessageCode;
use zweidraehte_proto::messages::{
    buffers::MessageBuffer,
    builder::{ConfirmationExt, IndicationMessage, RequestMessage},
    knx::{CemiFormat, KnxMessageBuffer, ServiceType},
    knxip::*,
};

use crate::layers::linklayers::address_check::DeviceAddressChecker;

use super::{
    KnxNetIpContext, PacketOrigin, PendingResponse, ResponseTarget, ServerContext, ServerError, SubnetConnection,
    SubnetEvent, SubnetFrame, connections,
    features::{self, RemoteConfigFeature, RoutingFeature, TcpFeature},
    secure::{self, IpSecureFeature, SecureEnv, SecureFrameOutcome},
    services,
};

use super::features::LocalTunnelFrames as _;
use super::runtime::KnxNetIp;

type AddressAndTunnelSnapshot<const N: usize> = (
    [zweidraehte_proto::address::IndividualAddress; N],
    usize,
    Option<(u16, heapless::Vec<substructs::TunnelingSlotInfo, N>)>,
);

// ============================================================================
// Retry Queue
// ============================================================================

/// Where a frame for the KNX subnetwork came from, and so where its
/// L_Data.con goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrameOrigin {
    /// The device's own network layer.
    Stack,
    /// The tunnelling client on this channel (03/08/04 §2.2.1).
    Tunnel(u8),
}

/// A request that is pending retry after being rate-limited.
pub(super) struct PendingRequest {
    /// The message to retry.
    pub(super) message: RequestMessage<Buffer<'static>>,
    /// Who sent it, to confirm it to.
    pub(super) origin: FrameOrigin,
    /// When to retry sending this message.
    pub(super) retry_after: Instant,
    /// Number of times this message has been retried.
    pub(super) retry_count: u8,
}

/// Maximum number of messages that can be queued for retry.
pub(super) const MAX_RETRY_QUEUE_SIZE: usize = 16;

/// Maximum number of retry attempts before giving up.
pub(super) const MAX_RETRY_ATTEMPTS: u8 = 5;

// ============================================================================
// Dispatch & Response Methods
// ============================================================================

impl<
    'res,
    T: zweidraehte_platform::IpTransport,
    F: features::FeatureSet,
    CTX: KnxNetIpContext,
    SUB: SubnetConnection<'res>,
    const MAX_SOCKETS: usize,
    const MAX_TCP_STREAMS: usize,
    const MAX_CHANNELS: usize,
    const TUNNEL_CAPACITY: usize,
    const MAX_CONNECTIONS: usize,
    const TCP_BUF_SZ: usize,
>
    KnxNetIp<
        'res,
        T,
        F,
        CTX,
        SUB,
        MAX_SOCKETS,
        MAX_TCP_STREAMS,
        MAX_CHANNELS,
        TUNNEL_CAPACITY,
        MAX_CONNECTIONS,
        TCP_BUF_SZ,
    >
where
    <F::Tunneling as features::TunnelingFeature>::Tunnel:
        connections::TunnelingConnectedHandler<&'res CTX, TUNNEL_CAPACITY>,
    connections::CompositeHandlers<'res, CTX, <F::Tunneling as features::TunnelingFeature>::Tunnel>:
        connections::ConnectionHandlers<TUNNEL_CAPACITY>,
{
    /// Snapshot the additional individual addresses and tunneling slot
    /// info needed to build a [`ServerContext`].
    ///
    /// Returns owned storage so the caller can borrow disjoint slices
    /// from it while still mutably borrowing other `self` fields (e.g.
    /// `self.routing`).
    pub(super) fn address_and_tunnel_snapshot(&self) -> AddressAndTunnelSnapshot<TUNNEL_CAPACITY> {
        let mut addr_buf = [zweidraehte_proto::address::IndividualAddress::default(); TUNNEL_CAPACITY];
        let addr_count =
            IpAdditionalIndividualAddressContext::write_additional_individual_addresses(self.context, &mut addr_buf);
        let tunnel_slots = self.connection_manager.tunneling_slot_info();
        (addr_buf, addr_count, tunnel_slots)
    }

    /// Assemble the read-only environment for the IP Secure handlers.
    ///
    /// Borrows through the `'res` context reference (not `&self`), so
    /// the caller can keep mutating link-layer state (e.g. `mc_timer`)
    /// while the environment is alive.
    pub(super) fn secure_env(&self) -> SecureEnv<'res, CTX> {
        SecureEnv {
            config: self.context.ip_secure_view(),
            serial_number: self.context.knx_serial_number(),
            now: Instant::now(),
        }
    }

    /// 03/08/09 §2.2.4.2 durability: if the multicast timer flagged a
    /// pending watermark persist, write it to the independent watermark
    /// store — synchronously, straight through the storage handle on the
    /// context. A failed save is logged by the store and not retried.
    /// Call it before any frame carrying a timer value beyond the
    /// watermark leaves the device, and once per runtime loop for
    /// receive-side advances. Compiles to nothing without the `ip-secure`
    /// feature.
    pub(super) fn drain_mc_persist(&mut self) {
        #[cfg(feature = "ip-secure")]
        if let Some(value) = <F::IpSecure as IpSecureFeature>::mc_take_persist_value(&mut self.mc_timer) {
            self.context.save_mc_timer(value);
        }
    }

    /// Retry the frames the routing rate limit held back, oldest first.
    ///
    /// The medium keeps the order frames were sent in: only the oldest
    /// waiting frame is retried, and the ones behind it wait until it is
    /// sent or given up.
    ///
    /// Only the routing server supports outgoing requests (`on_request`).
    /// When routing is disabled (`NoRouting`), `supports_requests()` returns
    /// false and `on_request()` returns `Err(Unsupported)`, so retries are
    /// no-ops that the compiler eliminates.
    pub(super) async fn process_retry_queue(&mut self, response_channel: &Channel<NoopRawMutex, PendingResponse, 16>) {
        if !F::Routing::supports_requests() {
            // No server supports outgoing requests — drain any stale entries.
            // (Should be empty, but defensive.)
            self.retry_queue.clear();

            return;
        }

        let now = Instant::now();

        while self.retry_queue.front().is_some_and(|pending| now >= pending.retry_after) {
            let mut pending = self.retry_queue.pop_front().expect("the queue has a front");

            debug!("Retrying message (attempt {}/{})", pending.retry_count + 1, MAX_RETRY_ATTEMPTS);

            let (addr_buf, addr_count, tunnel_slots) = self.address_and_tunnel_snapshot();
            let tunnel_ref = tunnel_slots.as_ref().map(|(len, v)| (*len, v.as_slice()));

            // Retries are outgoing routing frames, not replies to an
            // incoming UDP packet, so no source socket is meaningful here.
            let context = ServerContext::new(self.context, &addr_buf[..addr_count], tunnel_ref, 0);

            match F::Routing::on_request(&mut self.routing, &pending.message, &context).await {
                Ok(responses) => {
                    for response in responses {
                        response_channel.send(response).await;
                    }

                    self.frame_sent(pending.message, pending.origin, true, response_channel).await;
                }
                Err(ServerError::Busy(wait_time)) => {
                    pending.retry_count += 1;

                    if pending.retry_count < MAX_RETRY_ATTEMPTS {
                        pending.retry_after = Instant::now() + Duration::from_millis(wait_time as u64);
                        debug!(
                            "Still busy, requeuing (attempt {}/{}, wait {}ms)",
                            pending.retry_count, MAX_RETRY_ATTEMPTS, wait_time
                        );

                        // It goes back to the front, keeping its place, and
                        // everything behind it keeps waiting.
                        if self.retry_queue.push_front(pending).is_err() {
                            error!("Retry queue full after pop_front, dropping message");
                        }

                        return;
                    }

                    warn!("Max retry attempts reached, giving up on message");
                    self.frame_sent(pending.message, pending.origin, false, response_channel).await;
                }
                Err(e) => {
                    error!("Server error during retry: {:?}", e);
                    self.frame_sent(pending.message, pending.origin, false, response_channel).await;
                }
            }
        }
    }

    /// Get the next retry time, if any messages are queued.
    pub(super) fn get_next_retry_time(&self) -> Option<Instant> {
        self.retry_queue.front().map(|pending| pending.retry_after)
    }

    // ========================================================================
    // The KNX subnetwork of a standalone KNX IP device
    // ========================================================================
    //
    // A KNX IP device without a TP1 side has the IP network as its KNX
    // medium: its own stack, every tunnelling connection (each with an
    // individual address of its own, 03/08/04 §2.2.2) and, with routing,
    // the routing multicast group are devices on one line. A frame any of
    // them sends reaches all others it is addressed to, and the sender gets
    // its confirmation once the frame is sent:
    //
    //   stack  -> medium; tunnels it addresses           ; L_Data.con to NL
    //   tunnel -> medium; stack and other tunnels it addresses ; L_Data.con
    //             to the tunnel (§2.5)
    //   routing group -> stack and tunnels it addresses
    //
    // In composite (IP Interface) mode the TP1 bus is the medium and the
    // bridge loop sends there instead.

    /// Deliver a frame a tunnelling client sent (03/08/04 §2.4).
    pub(super) async fn deliver_tunnel_frame(
        &mut self,
        frame: connections::TunnelFrame,
        response_channel: &Channel<NoopRawMutex, PendingResponse, 16>,
    ) {
        let connections::TunnelFrame { channel_id, cemi } = frame;
        let cemi_msg: KnxMessageBuffer<Buffer<'static>, CemiFormat> = KnxMessageBuffer::from_cemi(cemi);

        let Ok(message) = cemi_msg.try_into_internal() else {
            warn!("Tunnel: dropping malformed cEMI frame (channel {})", channel_id);

            return;
        };

        // In composite mode the bridge loop owns the line: the TP1 bus, the
        // device's own stack, and the tunnelling addresses. It reports the
        // frame back as `SubnetEvent::TunnelFrameSent` once it is sent.
        if let Some(bridge) = self.subnet_link.frame_sender() {
            bridge.send(SubnetFrame { channel_id, frame: RequestMessage::request(message) }).await;

            return;
        }

        // The device's own stack is on the line, too. It gets the frame in
        // `frame_sent`, once the frame is on the medium, like every other
        // member of the line.
        self.send_on_medium(RequestMessage::request(message), FrameOrigin::Tunnel(channel_id), response_channel).await;
    }

    /// Show a frame a tunnelling client sent to the device's own stack, when
    /// it is addressed to it, by the rule the routing receive path applies;
    /// reserved and LTE formats it does not interpret.
    ///
    /// This runs when the frame left on the medium. A routing frame the rate limit holds back
    /// waits in the retry queue, and a stack that got its copy at once could
    /// answer before the frame is confirmed, or even sent.
    ///
    /// Only a standalone device delivers here: in composite mode the bridge
    /// loop owns the line and delivers to the stack itself.
    fn deliver_to_own_stack(&mut self, message: &KnxMessageBuffer<Buffer<'static>>, channel_id: u8) {
        if self.subnet_link.frame_sender().is_some() {
            return;
        }

        let buffer_manager = self.context.buffer_manager();
        let Some(local) = (message.ctrl2_field().extended_frame_format() == 0
            && DeviceAddressChecker::new(self.context).accepts_destination(message.get_dest_addr()))
        .then(|| frame_copy(message, ServiceType::L_Data_Ind, buffer_manager))
        .flatten() else {
            return;
        };

        // The local copy is queued, not sent: awaiting room in the network
        // layer's channel here would stop this task reading its sockets and
        // its request channel. The router can be waiting on that very
        // request channel to hand this task a frame, and the two would then
        // wait on each other for good. The runtime's select hands queued
        // frames on whenever the network layer has room.
        //
        // A full queue means the stack has stalled. The frame is dropped
        // rather than waited for, for the same reason: a stalled task is
        // worse than a lost frame, which a connection-oriented sender
        // repeats.
        if self.local_tunnel_frames.push_back(IndicationMessage::indication(local)).is_err() {
            warn!("Tunnel: local stack is not taking frames, dropping one (channel {})", channel_id);
        }
    }

    /// Wait until the network layer has room for the oldest tunnelled frame
    /// addressed to the device's own stack; pends while none is queued.
    ///
    /// The frame stays queued: [`forward_local_tunnel_frame`] sends it once
    /// this completes. Waiting holds no frame, so a select that takes
    /// another branch first loses nothing.
    ///
    /// [`forward_local_tunnel_frame`]: Self::forward_local_tunnel_frame
    pub(super) async fn local_tunnel_frame_ready(
        local_tunnel_frames: &<F::Tunneling as features::TunnelingFeature>::LocalFrames,
        ind_tx: DynamicSender<'_, IndicationMessage<Buffer<'static>>>,
    ) {
        if local_tunnel_frames.is_empty() {
            return pending().await;
        }
        poll_fn(|cx| ind_tx.poll_ready_to_send(cx)).await;
    }

    /// Send the oldest queued local tunnel frame, after
    /// [`local_tunnel_frame_ready`](Self::local_tunnel_frame_ready) found
    /// room for it. Another task that shares the channel can take that room
    /// first; the frame then goes back to the front of the queue to wait
    /// for the next.
    pub(super) fn forward_local_tunnel_frame(&mut self) {
        let Some(frame) = self.local_tunnel_frames.pop_front() else { return };

        if let Err(TrySendError::Full(frame)) = self.ind_tx.try_send(frame) {
            // The frame just left this slot, so it has room.
            let _ = self.local_tunnel_frames.push_front(frame);
        }
    }

    /// Send a frame on the KNX medium of a standalone device: the routing
    /// group, if the device routes. Rate-limited frames wait in the retry
    /// queue (03/08/05 §2.3.5).
    pub(super) async fn send_on_medium(
        &mut self,
        message: RequestMessage<Buffer<'static>>,
        origin: FrameOrigin,
        response_channel: &Channel<NoopRawMutex, PendingResponse, 16>,
    ) {
        // Without routing the tunnelling clients are the only other devices
        // on the line: delivering to them is the transmission. Without
        // either, there is nowhere to send to.
        if !F::Routing::supports_requests() {
            let sent = <F::Tunneling as features::TunnelingFeature>::ENABLED;
            self.frame_sent(message, origin, sent, response_channel).await;

            return;
        }

        // A frame may not overtake the ones the rate limit holds back: it
        // waits behind them, and `process_retry_queue` sends it in turn.
        if !self.retry_queue.is_empty() {
            let pending = PendingRequest { message, origin, retry_after: Instant::now(), retry_count: 0 };
            self.queue_for_retry(pending, response_channel).await;

            return;
        }

        let (addr_buf, addr_count, tunnel_slots) = self.address_and_tunnel_snapshot();
        let tunnel_ref = tunnel_slots.as_ref().map(|(len, v)| (*len, v.as_slice()));

        // An outgoing routing frame, not a reply to an incoming UDP packet:
        // socket_idx is unused.
        let context = ServerContext::new(self.context, &addr_buf[..addr_count], tunnel_ref, 0);

        match F::Routing::on_request(&mut self.routing, &message, &context).await {
            Ok(responses) => {
                for response in responses {
                    response_channel.send(response).await;
                }

                self.frame_sent(message, origin, true, response_channel).await;
            }
            Err(ServerError::Busy(wait_time)) => {
                let retry_after = Instant::now() + Duration::from_millis(wait_time as u64);
                let pending = PendingRequest { message, origin, retry_after, retry_count: 0 };
                debug!("Queueing message for retry in {}ms", wait_time);
                self.queue_for_retry(pending, response_channel).await;
            }
            Err(e) => {
                error!("Server error sending request: {:?}", e);
                self.frame_sent(message, origin, false, response_channel).await;
            }
        }
    }

    /// Put a frame at the back of the retry queue, or give it up when the
    /// queue is full.
    async fn queue_for_retry(
        &mut self,
        pending: PendingRequest,
        response_channel: &Channel<NoopRawMutex, PendingResponse, 16>,
    ) {
        if let Err(pending) = self.retry_queue.push_back(pending) {
            warn!("Retry queue full ({} messages), cannot queue message", MAX_RETRY_QUEUE_SIZE);
            self.frame_sent(pending.message, pending.origin, false, response_channel).await;
        }
    }

    /// A frame left on the medium (`sent`) or was given up: show it to the
    /// tunnelling clients it addresses and confirm it to its sender.
    async fn frame_sent(
        &mut self,
        message: RequestMessage<Buffer<'static>>,
        origin: FrameOrigin,
        sent: bool,
        response_channel: &Channel<NoopRawMutex, PendingResponse, 16>,
    ) {
        let buffer_manager = self.context.buffer_manager();

        if sent && let Some(cemi) = frame_as_cemi(&message, ServiceType::L_Data_Ind, buffer_manager) {
            let forwarded = match origin {
                FrameOrigin::Stack => self.connection_manager.forward_bus_indication(&cemi, buffer_manager),
                FrameOrigin::Tunnel(channel_id) => {
                    self.connection_manager.forward_bus_indication_excluding(&cemi, channel_id, buffer_manager)
                }
            };

            for response in forwarded {
                response_channel.send(response).await;
            }
        }

        let inner = message.into_inner();

        // The stack's answer to this frame comes back through this task's
        // request channel, so it cannot overtake the L_Data.con queued below.
        if sent && let FrameOrigin::Tunnel(channel_id) = origin {
            self.deliver_to_own_stack(&inner, channel_id);
        }

        let confirmation = if sent { inner.confirm().build() } else { inner.error().build() };

        match origin {
            FrameOrigin::Stack => self.conf_tx.send(confirmation).await,
            // The tunnelling client gets the L_Data.con of its frame
            // (03/08/04 §2.2.1), with the confirm flag of the transmission.
            FrameOrigin::Tunnel(channel_id) => {
                let Some(cemi) = frame_as_cemi(&confirmation, ServiceType::L_Data_Con, buffer_manager) else {
                    warn!("Tunnel: no buffer for L_Data.con (channel {})", channel_id);

                    return;
                };

                if let Some(response) = self.connection_manager.send_to_tunnel(channel_id, &cemi, buffer_manager) {
                    response_channel.send(response).await;
                }
            }
        }
    }

    /// Show a frame received from the routing group to the tunnelling
    /// clients it addresses. `cemi` is the routed cEMI L_Data.ind.
    async fn forward_routed_frame(
        &mut self,
        cemi: &[u8],
        response_channel: &Channel<NoopRawMutex, PendingResponse, 16>,
    ) {
        if cemi.first().copied() != Some(u8::from(CemiMessageCode::LDataInd)) {
            return;
        }

        for response in self.connection_manager.forward_bus_indication(cemi, self.context.buffer_manager()) {
            response_channel.send(response).await;
        }
    }

    /// Handle what the composite bridge loop reports from the TP1 bus.
    pub(super) async fn on_subnet_event(
        &mut self,
        event: SubnetEvent,
        response_channel: &Channel<NoopRawMutex, PendingResponse, 16>,
    ) {
        match event {
            SubnetEvent::Indication(cemi) => {
                for response in self.connection_manager.forward_bus_indication(&cemi, self.context.buffer_manager()) {
                    response_channel.send(response).await;
                }
            }
            SubnetEvent::TunnelFrameSent { channel_id, frame, sent } => {
                self.frame_sent(frame, FrameOrigin::Tunnel(channel_id), sent, response_channel).await;
            }
        }
    }

    /// Dispatch a received KNX/IP frame to the connection manager or
    /// connectionless services based on the service type category.
    ///
    /// Shared between UDP and TCP receive paths. The `origin` identifies
    /// the transport and peer so that responses are routed correctly and
    /// TCP connections can be tracked.
    pub(super) async fn dispatch_frame(
        &mut self,
        buffer: &[u8],
        origin: PacketOrigin,
        response_channel: &Channel<NoopRawMutex, PendingResponse, 16>,
    ) {
        let source = origin.peer_addr();
        let socket_idx = match origin {
            PacketOrigin::Udp { socket_idx, .. } => socket_idx,
            PacketOrigin::Tcp { .. } => 0,
        };

        // ================================================================
        // IP Secure pre-stage: session handshake frames are consumed
        // here; SECURE_WRAPPER frames are authenticated and decrypted,
        // and the plaintext inner frame continues through the normal
        // dispatch below with the session identity attached. UDP-side
        // secure routing frames (TIMER_NOTIFY, multicast wrappers with
        // session id 0000h) divert to the multicast timer sync instead
        // of the session machinery. The whole block folds away for
        // `NoIpSecure`.
        // ================================================================
        let mut secure_inner: Option<Buffer<'static>> = None;
        let mut secure_session: Option<(u16, u8)> = None;
        let mut secure_multicast = false;
        if <F::IpSecure as IpSecureFeature>::ENABLED
            && let Ok(secure_service) = peek_service_type(buffer)
            && secure::secure_service_types::is_secure(u16::from(secure_service))
        {
            let env = self.secure_env();
            // §2.2.1.4.5: secure routing traffic only counts when it
            // arrives on the routing endpoint (the UDP socket joined to
            // the routing multicast group).
            let on_routing_socket = matches!(
                origin,
                PacketOrigin::Udp { socket_idx, .. } if self.routing_socket_indices.contains(&socket_idx)
            );

            if secure_service == KNXnetIPServiceType::TimerNotify {
                // §2.2.2.4.1: TIMER_NOTIFY lives on the routing
                // multicast endpoint; arrivals anywhere else (TCP, other
                // sockets) are dropped. Never forwarded to services.
                if on_routing_socket {
                    <F::IpSecure as IpSecureFeature>::handle_timer_notify(&mut self.mc_timer, buffer, &env);
                }
                return;
            }

            if secure_service == KNXnetIPServiceType::SecureWrapper && on_routing_socket {
                // Multicast wrapper (backbone key, session id 0000h).
                // Decryption scratch comes from the buffer pool, not the
                // stack, so the non-secure future stays small.
                let Some(mut scratch) = self.context.buffer_manager().try_alloc() else {
                    warn!("No buffer for IP Secure frame processing, dropped");
                    return;
                };
                scratch.set_len(scratch.capacity());
                match <F::IpSecure as IpSecureFeature>::handle_multicast_wrapper(
                    &mut self.mc_timer,
                    buffer,
                    &env,
                    &mut scratch[..],
                ) {
                    Some(len) => {
                        scratch.set_len(len);
                        secure_multicast = true;
                        secure_inner = Some(scratch);
                    }
                    None => return,
                }
            } else {
                // Unicast session path (TCP). UDP arrivals carry
                // `tcp_idx = None` and are discarded inside (§2.2.3.3).
                let tcp_idx = match origin {
                    PacketOrigin::Tcp { tcp_idx, .. } => Some(tcp_idx),
                    PacketOrigin::Udp { .. } => None,
                };
                let Some(mut scratch) = self.context.buffer_manager().try_alloc() else {
                    warn!("No buffer for IP Secure frame processing, dropped");
                    return;
                };
                scratch.set_len(scratch.capacity());

                let mut handshake_responses = secure::SecureResponses::new();
                let outcome = <F::IpSecure as IpSecureFeature>::handle_secure_frame(
                    &mut self.secure_sessions,
                    buffer,
                    tcp_idx,
                    &env,
                    &mut scratch[..],
                    &mut handshake_responses,
                );
                for frame in &handshake_responses {
                    if let Some(buf) = self.context.buffer_manager().try_alloc_from_slice(frame) {
                        response_channel.send(PendingResponse { buffer: buf, target: origin.reply_target() }).await;
                    }
                }
                match outcome {
                    SecureFrameOutcome::Handled { closed_session } => {
                        if let Some(session_id) = closed_session {
                            let tcp_events = self.connection_manager.close_secure_session_connections(session_id);
                            self.apply_tcp_channel_events(&tcp_events);
                        }
                        return;
                    }
                    SecureFrameOutcome::Inner { len, session_id, user_id } => {
                        scratch.set_len(len);
                        secure_session = Some((session_id, user_id));
                        secure_inner = Some(scratch);
                    }
                }
            }
        }
        let buffer: &[u8] = match &secure_inner {
            Some(inner) => &inner[..],
            None => buffer,
        };

        match peek_service_type(buffer) {
            Ok(service_type) => {
                debug!("  Service type: {:?}", service_type);

                // Enforce traffic type constraints: certain service types
                // must only arrive via unicast or multicast.
                {
                    use zweidraehte_proto::messages::knxip::TrafficRule;
                    let rule = service_type.traffic_rule();

                    match &origin {
                        // UDP: check destination IP to distinguish unicast
                        // from multicast. Skip if the platform doesn't
                        // report destination (None).
                        PacketOrigin::Udp { destination: Some(dest), .. } => {
                            let is_multicast = dest.octets()[0] & 0xF0 == 0xE0;

                            let allowed = match rule {
                                TrafficRule::UnicastOnly => !is_multicast,
                                TrafficRule::MulticastOnly => is_multicast,
                                TrafficRule::Any => true,
                            };
                            if !allowed {
                                warn!(
                                    "Dropping {:?} from {}: expected {} but destination was {}",
                                    service_type,
                                    source,
                                    if is_multicast { "unicast" } else { "multicast" },
                                    dest,
                                );
                                return;
                            }
                        }

                        // TCP is inherently unicast — reject multicast-only
                        // service types.
                        PacketOrigin::Tcp { .. } => {
                            if rule == TrafficRule::MulticastOnly {
                                warn!(
                                    "Dropping {:?} from {} on TCP: multicast-only service type",
                                    service_type, source,
                                );
                                return;
                            }
                        }

                        // UDP without destination info — can't enforce.
                        PacketOrigin::Udp { destination: None, .. } => {}
                    }
                }

                // §2.2.1.4.5: a multicast SECURE_WRAPPER may only carry
                // KNXnet/IP Routing Service Family messages — anything
                // else wrapped with the backbone key is discarded.
                if secure_multicast && !multicast_wrapper_inner_allowed(service_type) {
                    warn!(
                        "Dropping {:?} from {}: not a routing service inside a multicast wrapper",
                        service_type, source
                    );
                    return;
                }

                // Secured-service-family enforcement (03/08/09
                // §2.2.1.4): once a family is marked secured in
                // PID_SECURED_SERVICE_FAMILIES, its services are only
                // accepted through an authenticated SECURE_WRAPPER —
                // plain arrivals are discarded. Discovery stays plain.
                if <F::IpSecure as IpSecureFeature>::ENABLED
                    && secure_session.is_none()
                    && !secure_multicast
                    && let Some(config) = self.context.ip_secure_view()
                    && let Some(family) = secured_family_of(service_type, buffer)
                    && config.secured_service_family(family) != 0
                {
                    warn!("Dropping plain {:?} from {}: service family is secured", service_type, source);

                    return;
                }

                match service_type.category() {
                    // Connection lifecycle and connection-oriented data go
                    // to the connection manager.
                    ServiceCategory::ConnectionLifecycle | ServiceCategory::ConnectionData => {
                        // What the session's user may open (03/08/09
                        // §2.2.1.4.2). Plain frames reach this point only
                        // for an unsecured family, which is open to all.
                        let access = match (secure_session, self.context.ip_secure_view()) {
                            (Some((_, user_id)), Some(config)) => {
                                connections::ConnectAccess::for_user(config, user_id, TUNNEL_CAPACITY)
                            }
                            _ => connections::ConnectAccess::OPEN,
                        };

                        match self
                            .connection_manager
                            .on_indication(
                                service_type,
                                buffer,
                                origin,
                                self.context.buffer_manager(),
                                connections::Requester {
                                    session: secure_session.map(|(session_id, _)| session_id),
                                    access,
                                },
                            )
                            .await
                        {
                            Ok(result) => {
                                for response in result.responses {
                                    response_channel.send(response).await;
                                }

                                self.apply_tcp_channel_events(&result.tcp_events);

                                if let Some(frame) = result.tunnel_frame {
                                    self.deliver_tunnel_frame(frame, response_channel).await;
                                }
                            }
                            Err(e) => {
                                debug!("Connection manager error for {:?}: {:?}", service_type, e);
                            }
                        }
                    }

                    // Connectionless messages go directly to services.
                    ServiceCategory::Connectionless => {
                        let tcp_idx = match origin {
                            PacketOrigin::Tcp { tcp_idx, .. } => Some(tcp_idx),
                            PacketOrigin::Udp { .. } => None,
                        };

                        self.dispatch_to_services(service_type, buffer, source, socket_idx, tcp_idx, response_channel)
                            .await;
                    }
                }
            }
            Err(e) => {
                warn!("Failed to parse KNX/IP service type from {}: {:?}", source, e);
            }
        }
    }

    /// Route a connectionless service type to the matching typed service.
    ///
    /// Dispatches directly to typed service fields instead of iterating a
    /// `Vec<ServerInstance>`. When a feature is disabled, its `handles()`
    /// returns `false` and `on_indication()` is a no-op that LLVM eliminates.
    async fn dispatch_to_services(
        &mut self,
        service_type: KNXnetIPServiceType,
        buffer: &[u8],
        source: SocketAddrV4,
        socket_idx: usize,
        tcp_idx: Option<usize>,
        response_channel: &Channel<NoopRawMutex, PendingResponse, 16>,
    ) {
        let (addr_buf, addr_count, tunnel_slots) = self.address_and_tunnel_snapshot();
        let additional_addresses = &addr_buf[..addr_count];
        let tunnel_ref = tunnel_slots.as_ref().map(|(len, v)| (*len, v.as_slice()));

        // Helper closure to build server context — captures immutable fields
        // that are disjoint from the mutable server fields.
        // `socket_idx` is captured so that responses are routed back on the
        // same UDP socket the request arrived on.
        let make_ctx = || {
            ServerContext::new(self.context, additional_addresses, tunnel_ref, socket_idx)
                // Responses must mirror the request's transport; see
                // `ServerContext::response_target`.
                .with_tcp_origin(tcp_idx)
        };

        // Discovery server (always present)
        {
            use services::KnxNetIpServer;

            let discovery_service_types = [
                KNXnetIPServiceType::SearchRequest,
                KNXnetIPServiceType::SearchRequestExtended,
                KNXnetIPServiceType::DescriptionRequest,
            ];

            // A discovery/description request is in scope when it arrives on
            // a UDP discovery socket, or over TCP: the control endpoint
            // accepts both transports (03/08/02 §2.2), and DESCRIPTION_REQUEST
            // in particular is expected to work over the client's own TCP
            // connection (§7.6). TCP arrivals carry no meaningful UDP socket
            // index, so the socket check does not apply to them.
            let in_discovery_scope = tcp_idx.is_some() || self.discovery_socket_indices.contains(&socket_idx);

            if discovery_service_types.contains(&service_type) && in_discovery_scope {
                let context = make_ctx();

                match self.discovery.on_indication(service_type, buffer, source, &context).await {
                    Ok(responses) => {
                        for response in responses {
                            response_channel.send(response).await;
                        }
                    }
                    Err(e) => {
                        error!("Discovery error handling {:?}: {:?}", service_type, e);
                    }
                }
            }
        }

        // Routing server (compiles to nothing when NoRouting)
        if F::Routing::handles(service_type, socket_idx, &self.routing_socket_indices) {
            let context = make_ctx();

            match F::Routing::on_indication(&mut self.routing, service_type, buffer, source, &context).await {
                Ok(responses) => {
                    for response in responses {
                        response_channel.send(response).await;
                    }

                    // The routing server passes on only what the device
                    // itself is addressed by; the tunnelling clients are
                    // devices on the same line with addresses of their own.
                    if matches!(
                        service_type,
                        KNXnetIPServiceType::RoutingIndication | KNXnetIPServiceType::RoutingSystemBroadcast
                    ) && let Some(cemi) = buffer.get(KNXNETIP_HEADER_SIZE..)
                    {
                        self.forward_routed_frame(cemi, response_channel).await;
                    }
                }
                Err(e) => {
                    error!("Routing error handling {:?}: {:?}", service_type, e);
                }
            }
        }

        // Remote config server (compiles to nothing when NoRemoteConfig)
        if F::RemoteConfig::handles(service_type, socket_idx, &self.remote_config_socket_indices) {
            let context = make_ctx();

            match F::RemoteConfig::on_indication(&mut self.remote_config, service_type, buffer, source, &context).await
            {
                Ok(responses) => {
                    for response in responses {
                        response_channel.send(response).await;
                    }
                }
                Err(e) => {
                    error!("Remote config error handling {:?}: {:?}", service_type, e);
                }
            }
        }
    }

    /// Apply TCP channel tracking events to the TCP manager. For
    /// `NoTcp` builds the dispatch methods fold to no-ops.
    pub(super) fn apply_tcp_channel_events(&mut self, events: &[connections::TcpChannelEvent]) {
        use connections::TcpChannelEvent;
        for event in events {
            match event {
                TcpChannelEvent::Added { tcp_idx, channel_id } => {
                    <F::Tcp as TcpFeature>::add_channel(&mut self.tcp_manager, *tcp_idx, *channel_id);
                }
                TcpChannelEvent::Removed { tcp_idx, channel_id } => {
                    <F::Tcp as TcpFeature>::remove_channel(&mut self.tcp_manager, *tcp_idx, *channel_id);
                }
            }
        }
    }

    /// Send a pending response over the appropriate transport (UDP or TCP).
    ///
    /// On TCP write failure, the connection is closed and all KNX/IP
    /// channels on that TCP connection are torn down.
    pub(super) async fn send_response(&mut self, response: PendingResponse) {
        let data = &response.buffer[..];

        match response.target {
            ResponseTarget::Udp { destination, socket_idx } => {
                // Secure routing interception point (§2.2.1.4.5): with
                // the Routing family secured, *all* sent Routing.ind
                // frames must ride a multicast SECURE_WRAPPER — and
                // none may go out plain, so a failed wrap (key missing,
                // mc_timer not yet authentic) drops the frame instead
                // of falling back. System broadcast frames stay plain
                // by design (see `secured_family_of`).
                let mut wrapped: Option<Buffer<'static>> = None;
                if <F::IpSecure as IpSecureFeature>::ENABLED
                    && peek_service_type(data) == Ok(KNXnetIPServiceType::RoutingIndication)
                    && let Some(config) = self.context.ip_secure_view()
                    && config.secured_service_family(substructs::ServiceFamily::Routing) != 0
                {
                    let env = self.secure_env();
                    let Some(mut out) = self.context.buffer_manager().try_alloc() else {
                        warn!("No buffer to wrap secure routing frame, dropped");
                        return;
                    };
                    out.set_len(out.capacity());
                    let Some(len) = <F::IpSecure as IpSecureFeature>::wrap_multicast_outgoing(
                        &mut self.mc_timer,
                        data,
                        &env,
                        &mut out[..],
                    ) else {
                        debug!("Routing frame not wrappable (secure routing not ready), dropped");
                        return;
                    };
                    // §2.2.4.2: the wrap may have advanced the
                    // persistence watermark; the frame is in `out` but
                    // not yet on the wire — make the watermark durable
                    // before the send below.
                    self.drain_mc_persist();
                    out.set_len(len);
                    wrapped = Some(out);
                }
                let data = wrapped.as_ref().map(|b| &b[..]).unwrap_or(data);

                debug!("Sending {} byte response to {} on socket {}", data.len(), destination, socket_idx);
                let _ = self.udp_manager.send_to(socket_idx, data, destination).await;
            }
            ResponseTarget::Tcp { tcp_idx } => {
                // IP Secure interception point: every plain frame leaving on
                // a TCP stream that owns an authenticated session is wrapped
                // here, regardless of which subsystem produced it (connect
                // responses, tunneling indications, devmgmt frames, ACK
                // retransmits — a retransmit deliberately gets a fresh
                // wrapper sequence number). Frames already in the secure
                // family (handshake replies, wrapped status, timeout
                // notifications) pass through untouched.
                let mut wrapped: Option<Buffer<'static>> = None;
                if <F::IpSecure as IpSecureFeature>::ENABLED
                    && peek_service_type(data).is_ok_and(|st| !secure::secure_service_types::is_secure(u16::from(st)))
                    && <F::IpSecure as IpSecureFeature>::session_for_tcp(&self.secure_sessions, tcp_idx).is_some()
                {
                    let serial = self.context.knx_serial_number();
                    let Some(mut out) = self.context.buffer_manager().try_alloc() else {
                        warn!("No buffer to wrap secure response on TCP {}, dropped", tcp_idx);
                        return;
                    };
                    out.set_len(out.capacity());
                    let Some(len) = <F::IpSecure as IpSecureFeature>::wrap_outgoing(
                        &mut self.secure_sessions,
                        tcp_idx,
                        data,
                        &serial,
                        &mut out[..],
                    ) else {
                        warn!("Failed to wrap secure response on TCP {}, dropped", tcp_idx);
                        return;
                    };
                    out.set_len(len);
                    wrapped = Some(out);
                }
                let data = wrapped.as_ref().map(|b| &b[..]).unwrap_or(data);

                debug!("Sending {} byte response on TCP connection {}", data.len(), tcp_idx);
                if <F::Tcp as TcpFeature>::write_to(&mut self.tcp_manager, tcp_idx, data).await.is_err() {
                    warn!("TCP write failed on connection {}, closing", tcp_idx);
                    let _ = <F::Tcp as TcpFeature>::close(&mut self.tcp_manager, tcp_idx);
                    self.connection_manager.on_tcp_closed(tcp_idx);
                    let _ = <F::IpSecure as IpSecureFeature>::on_tcp_closed(&mut self.secure_sessions, tcp_idx);
                }
            }
        }
    }
}

// ============================================================================
// Secured-service-family mapping
// ============================================================================

/// Which securable service family (PID_SECURED_SERVICE_FAMILIES entry)
/// a service type belongs to, for plain-frame rejection. `None` means
/// the service is never gated: discovery and the Core lifecycle
/// services stay reachable in plain (connection-session binding handles
/// cross-context CONNECTIONSTATE/DISCONNECT references separately).
///
/// CONNECT_REQUEST is classified by its CRI connection type, because a
/// single Core service opens connections of different families.
///
/// Within the Routing family, only ROUTING_INDICATION is gated —
/// §2.2.1.4.5 phrases the secure/plain exclusion exclusively in terms
/// of `Routing.ind`:
/// - ROUTING_SYSTEM_BROADCAST stays plain even with routing secured.
///   03/02/06 §4.3.5.3.1 redefines only "broadcast frames" as wrapped
///   `Routing.ind` under routing security and leaves IP System
///   Broadcast Frames untouched; the §4.3.5.3.5.2 re-keying procedure
///   (21-octet `A_DomainAddressSerialNumber_Write` carrying a *new*
///   backbone key) depends on receiving them plain. Their sensitive
///   payloads are protected one layer up by KNX Data Secure.
/// - ROUTING_BUSY / ROUTING_LOST_MESSAGE are advisory flow-control
///   frames carrying no KNX data; the spec does not extend the
///   exclusion to them, and dropping plain ones would break congestion
///   control with routers that emit them unwrapped.
fn secured_family_of(service_type: KNXnetIPServiceType, frame: &[u8]) -> Option<substructs::ServiceFamily> {
    use KNXnetIPServiceType::*;
    use zweidraehte_proto::util::packets::ParseBuffer;

    match service_type {
        DeviceConfigurationRequest | DeviceConfigurationAck => Some(substructs::ServiceFamily::DeviceManagement),
        TunnelingRequest
        | TunnelingAck
        | TunnelingFeatureGet
        | TunnelingFeatureResponse
        | TunnelingFeatureSet
        | TunnelingFeatureInfo => Some(substructs::ServiceFamily::Tunneling),
        RoutingIndication => Some(substructs::ServiceFamily::Routing),
        ConnectRequest => {
            let mut buf = frame;
            match buf.parse::<zweidraehte_proto::messages::knxip::ConnectRequest>().ok()?.cri.connection_type() {
                substructs::ConnectionType::DeviceManagement => Some(substructs::ServiceFamily::DeviceManagement),
                substructs::ConnectionType::Tunnel => Some(substructs::ServiceFamily::Tunneling),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Which services may arrive inside a *multicast* SECURE_WRAPPER
/// (backbone key, session id 0000h). §2.2.1.4.5 restricts multicast
/// wrappers to the KNXnet/IP Routing Service Family; system broadcast
/// is excluded because it always travels plain (see
/// [`secured_family_of`]).
fn multicast_wrapper_inner_allowed(service_type: KNXnetIPServiceType) -> bool {
    use KNXnetIPServiceType::*;
    matches!(service_type, RoutingIndication | RoutingBusy | RoutingLostMessage)
}

// ============================================================================
// Frame copies
// ============================================================================

/// A copy of an internal-format frame as `service_type`, from the pool.
/// `None` when the pool is empty: a copy is never worth blocking for.
fn frame_copy(
    message: &KnxMessageBuffer<Buffer<'static>>,
    service_type: ServiceType,
    buffer_manager: &DynBufferManager<'static>,
) -> Option<KnxMessageBuffer<Buffer<'static>>> {
    let mut buffer = buffer_manager.try_alloc()?;
    buffer.push_slice(message.buf());

    Some(KnxMessageBuffer::new(buffer, service_type))
}

/// The cEMI encoding of an internal-format frame as `service_type`
/// (L_Data.ind for a frame shown to a tunnelling client, L_Data.con for a
/// confirmation), in a buffer of its own.
fn frame_as_cemi(
    message: &KnxMessageBuffer<Buffer<'static>>,
    service_type: ServiceType,
    buffer_manager: &DynBufferManager<'static>,
) -> Option<Buffer<'static>> {
    Some(frame_copy(message, service_type, buffer_manager)?.into_cemi().into_inner())
}
