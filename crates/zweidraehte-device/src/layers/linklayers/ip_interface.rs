//! Composite link layer for KNX IP Interface devices.
//!
//! An IP Interface bridges KNX/IP tunneling connections to a TP1 bus.
//! Clients (ETS, visualization tools) connect via KNX/IP Tunneling;
//! the interface forwards cEMI frames bidirectionally to/from the bus.
//!
//! # Architecture
//!
//! ```text
//!                     Network Layer
//!                          │
//!                ind_tx / conf_tx / req_rx
//!                          │
//!           ┌──────────────┴──────────────┐
//!           │    IpInterfaceLinkLayer      │
//!           │       (bridge loop)          │
//!           │                              │
//!           │  tpuart_ind  ←── TPUART RX   │
//!           │  tpuart_conf ←── TPUART      │
//!           │  tpuart_req  ──→ TPUART TX   │
//!           │                              │
//!           │  subnet_frame ←── KNX/IP     │
//!           │  subnet_event ──→ KNX/IP     │
//!           │  knxip_ind    ←── KNX/IP     │
//!           └──────────────────────────────┘
//! ```
//!
//! Three concurrent tasks via `embassy_futures::join::join3`:
//!
//! 1. **TPUART** — drives UART RX/TX, sends indications and confirmations
//!    via internal channels
//! 2. **KNX/IP** — handles UDP/TCP, tunneling, discovery; receives
//!    [`SubnetEvent`]s and hands tunnelled frames over via [`SubnetLink`]
//! 3. **Bridge loop** — routes frames between TPUART, KNX/IP, and the
//!    real network layer channels
//!
//! To a tunnelling client the interface is a KNX line (03/08/04 §2.2.2,
//! §2.5): the TP1 bus, the device's own stack, and the other tunnelling
//! connections, each with an individual address of its own. The bridge
//! loop delivers a frame to everyone on that line it addresses, and
//! confirms it to its sender once it is sent. See [`Bridge`].

use core::future::pending;

use embassy_futures::join::join3;
use embassy_futures::select::{Either, Either4, select, select4};
use embassy_sync::{
    blocking_mutex::raw::NoopRawMutex,
    channel::{Channel, DynamicSender, Receiver},
};
use heapless::Deque;

use crate::buffers::{Buffer, DynBufferManager};
use crate::{
    context::CemiTransportLayerEndpoints,
    context::{
        AddressTableContext, BufferManagerContext, IndividualAddressContext, IpAdditionalIndividualAddressContext,
    },
    layers::{Inbox, LinkLayerBuilder, LinkLayerBuilderBase, LinkLayerCapabilities},
};
use zweidraehte_proto::address::IndividualAddress;
use zweidraehte_proto::messages::{
    buffers::MessageBuffer,
    builder::{ConfirmationExt, ConfirmationMessage, IndicationMessage, RequestMessage},
    knx::{Confirm, DestinationAddress, KnxMessageBuffer, ServiceType},
};

use super::{
    address_check::extract_header_fields,
    knxip::connections::TunnelOccupancy,
    knxip::{
        FrameOrigin, KnxNetIpBuilder, KnxNetIpContext, KnxNetIpResources, SubnetEvent, SubnetFrame, SubnetLink,
        features,
    },
    tpuart::{AddressChecker, DeviceAddressChecker, TpUartLinkLayer},
};

// ============================================================================
// IpInterfaceAddressChecker
// ============================================================================

/// Address checker for IP Interface devices.
///
/// Extends [`DeviceAddressChecker`] in two ways:
///
/// - ACKs frames addressed to additional individual addresses assigned
///   to tunneling connections — so the TPUART transceiver acknowledges
///   bus frames destined for any tunneling endpoint, not just the
///   device's primary IA. The list is read live from
///   [`IpAdditionalIndividualAddressContext`], so writes to
///   `PID_ADDITIONAL_INDIVIDUAL_ADDRESSES` take effect on the next
///   bus frame without a restart.
/// - While at least one tunneling connection is open, ACKs *every*
///   group frame regardless of the device's own group-address table.
///   A pure IP interface usually has no GA table of its own; without
///   this over-ACK the TP1 sender retransmits 3× and gives up on every
///   group frame the tunnel client wants to receive.
///
/// The tunnel extensions deliberately do not inherit the local S-mode EFF
/// restriction. TP1 (03/02/02) §2.11 leaves protocol-field correctness to the
/// external cEMI client; §2.4.1 permits non-selective ACK of unknown formats.
/// This keeps LTE (group-addressed EFF 4..=7) and opaque external traffic
/// available to clients. It does not enable local LTE handling: the network
/// layer rejects every nonzero EFF before dispatching to the device's services.
pub struct IpInterfaceAddressChecker<'a, CTX> {
    context: &'a CTX,
    tunnel_occupancy: &'a TunnelOccupancy,
}

impl<'a, CTX> IpInterfaceAddressChecker<'a, CTX>
where
    CTX: IndividualAddressContext + AddressTableContext + IpAdditionalIndividualAddressContext,
{
    /// Borrow one concrete provider for primary, additional and group addresses.
    pub fn new(context: &'a CTX, tunnel_occupancy: &'a TunnelOccupancy) -> Self {
        Self { context, tunnel_occupancy }
    }
}

impl<CTX> AddressChecker for IpInterfaceAddressChecker<'_, CTX>
where
    CTX: IndividualAddressContext + AddressTableContext + IpAdditionalIndividualAddressContext,
{
    fn should_ack(&self, header: &[u8; 6]) -> bool {
        // A local rejection can mean an unsupported EFF as well as a foreign
        // destination. Either may still belong to the external cEMI client;
        // do not turn the local checker's format policy into a tunnel filter.
        if DeviceAddressChecker::new(self.context).should_ack(header) {
            return true;
        }

        let (dst_hi, dst_lo, is_group_address) = extract_header_fields(header);

        if is_group_address {
            // Over-ACK group frames whenever any tunnel is open — the
            // tunnel client is the "interested party" the bus sender
            // wouldn't otherwise hear from.
            self.tunnel_occupancy.any_open()
        } else {
            // Individually-addressed frames the inner checker didn't
            // match: ACK if the destination is one of our additional
            // tunneling IAs.
            let dst = IndividualAddress::from_bytes(&[dst_hi, dst_lo]);
            self.context.contains_additional_individual_address(dst)
        }
    }
}

// ============================================================================
// NeverInbox
// ============================================================================

/// An [`Inbox`] that never yields a message.
///
/// Used for the KNX/IP server in composite mode — the device's own
/// outbound frames go through TPUART via the bridge loop, not through
/// the KNX/IP server. This is a zero-cost abstraction that pends forever.
pub struct NeverInbox;

impl<M> Inbox<M> for NeverInbox {
    async fn next(&mut self) -> M {
        pending::<M>().await
    }

    fn try_next(&mut self) -> Option<M> {
        None
    }
}

// ============================================================================
// IpInterfaceLinkLayerBuilder
// ============================================================================

/// Builder for the composite IP Interface link layer.
///
/// Wraps a TPUART builder (for bus access) and a KNX/IP builder (for
/// tunneling, discovery, device management) behind a single
/// [`LinkLayerBuilder`] implementation.
///
/// Parameterised by `D: KnxNetIpDefinition` — the same definition the
/// inner `KnxNetIpBuilder<D>` uses. Numeric sizing flows through plain
/// const generics with defaults projected from `D::*`, exactly like
/// `KnxNetIpBuilder`.
pub struct IpInterfaceLinkLayerBuilder<
    W,
    R,
    D: super::knxip::KnxNetIpDefinition,
    const MAX_SOCKETS: usize = { <D as super::knxip::KnxNetIpDefinition>::MAX_UDP_SOCKETS },
    const MAX_TCP_STREAMS: usize = { <D as super::knxip::KnxNetIpDefinition>::MAX_TCP_STREAMS },
    const MAX_CHANNELS: usize = { <D as super::knxip::KnxNetIpDefinition>::MAX_TCP_CHANNELS },
    const TUNNEL_CAPACITY: usize = { <D as super::knxip::KnxNetIpDefinition>::TUNNEL_CAPACITY },
    const MAX_CONNECTIONS: usize = { <D as super::knxip::KnxNetIpDefinition>::MAX_CONNECTIONS },
    const TCP_BUF_SZ: usize = { <D as super::knxip::KnxNetIpDefinition>::TCP_SCRATCH_BUF_SIZE },
> {
    tpuart_tx: W,
    tpuart_rx: R,
    knxip_builder:
        KnxNetIpBuilder<D, MAX_SOCKETS, MAX_TCP_STREAMS, MAX_CHANNELS, TUNNEL_CAPACITY, MAX_CONNECTIONS, TCP_BUF_SZ>,
}

impl<
    W,
    R,
    D: super::knxip::KnxNetIpDefinition,
    const MS: usize,
    const MTS: usize,
    const MC: usize,
    const TC: usize,
    const MX: usize,
    const TBS: usize,
> IpInterfaceLinkLayerBuilder<W, R, D, MS, MTS, MC, TC, MX, TBS>
{
    pub fn new(tpuart_tx: W, tpuart_rx: R, knxip_builder: KnxNetIpBuilder<D, MS, MTS, MC, TC, MX, TBS>) -> Self {
        Self { tpuart_tx, tpuart_rx, knxip_builder }
    }
}

/// Resources for the composite IP Interface link layer.
///
/// Parameterised by the same definition used for the inner
/// `KnxNetIpBuilder<D>` so that
/// [`KnxNetIpResources`] can carry feature-specific storage (e.g. the
/// tunnel-occupancy counter).
pub struct IpInterfaceResources<D: super::knxip::KnxNetIpDefinition> {
    pub knxip: KnxNetIpResources<D::Features>,
    // TPUART resources are a ZST (TpUartResources), no storage needed.
}

impl<D: super::knxip::KnxNetIpDefinition> IpInterfaceResources<D> {
    pub fn new() -> Self {
        Self { knxip: KnxNetIpResources::new() }
    }
}

impl<D: super::knxip::KnxNetIpDefinition> Default for IpInterfaceResources<D> {
    fn default() -> Self {
        Self::new()
    }
}

// -- LinkLayerBuilderBase -----------------------------------------------------

impl<
    W: Send + 'static,
    R: Send + 'static,
    D: super::knxip::KnxNetIpDefinition + 'static,
    const MS: usize,
    const MTS: usize,
    const MC: usize,
    const TC: usize,
    const MX: usize,
    const TBS: usize,
> LinkLayerBuilderBase for IpInterfaceLinkLayerBuilder<W, R, D, MS, MTS, MC, TC, MX, TBS>
{
    /// The KNX/IP side passes whole KNXnet/IP frames through pool buffers,
    /// as the plain KNX/IP builder does (see its `WIRE_FRAME_OVERHEAD`).
    const WIRE_FRAME_OVERHEAD: usize = zweidraehte_proto::messages::knxip::KNXNETIP_HEADER_SIZE
        + zweidraehte_proto::messages::knxip::CONNECTION_HEADER_SIZE
        + if <<D::Features as features::FeatureSet>::IpSecure as super::knxip::secure::IpSecureFeature>::ENABLED {
            super::knxip::secure::SECURE_WRAPPER_OVERHEAD
        } else {
            0
        };

    /// The device's domain is its KNX/IP routing domain.
    const ANSWERS_DOMAIN_ADDRESS_SERIAL_NUMBER_READ: bool = false;

    type Resources = IpInterfaceResources<D>;
    type LLEndpoints<'a> = CemiTransportLayerEndpoints<'a>;

    fn create_resources(&self) -> Self::Resources {
        IpInterfaceResources::new()
    }
}

impl<
    W: Send + 'static,
    R: Send + 'static,
    D: super::knxip::KnxNetIpDefinition + 'static,
    const MS: usize,
    const MTS: usize,
    const MC: usize,
    const TC: usize,
    const MX: usize,
    const TBS: usize,
> LinkLayerCapabilities for IpInterfaceLinkLayerBuilder<W, R, D, MS, MTS, MC, TC, MX, TBS>
{
    const KNXNETIP_DEVICE_CAPABILITIES: u16 = <D::Features as features::FeatureSet>::KNXNETIP_DEVICE_CAPABILITIES;
}

// -- LinkLayerBuilder ---------------------------------------------------------
//
// Context must provide everything that both TPUART and KNX/IP need:
// `KnxNetIpContext` includes the live address table used by both link layers.

impl<
    CTX,
    W,
    R,
    D,
    const MS: usize,
    const MTS: usize,
    const MC: usize,
    const TC: usize,
    const MX: usize,
    const TBS: usize,
> LinkLayerBuilder<CTX> for IpInterfaceLinkLayerBuilder<W, R, D, MS, MTS, MC, TC, MX, TBS>
where
    CTX: KnxNetIpContext,
    W: embedded_io_async::Write + Send + 'static,
    R: embedded_io_async::Read + Send + 'static,
    D: super::knxip::KnxNetIpDefinition + 'static,
    for<'x> <<D::Features as features::FeatureSet>::Tunneling as features::TunnelingFeature>::Tunnel:
        super::knxip::connections::TunnelingConnectedHandler<&'x CTX, TC>,
    // The composite mode only makes sense when tunneling is enabled, so
    // the resource type must be the real occupancy counter (not `()`).
    <D::Features as features::FeatureSet>::Tunneling:
        features::TunnelingFeature<Resources = super::knxip::connections::TunnelOccupancy>,
{
    async fn build_and_run<'a>(
        self,
        resources: &'a mut Self::Resources,
        context: &'a CTX,
        ll_endpoints: CemiTransportLayerEndpoints<'a>,
        ind_tx: DynamicSender<'a, IndicationMessage<Buffer<'static>>>,
        conf_tx: DynamicSender<'a, ConfirmationMessage<Buffer<'static>>>,
        req_rx: impl Inbox<RequestMessage<Buffer<'static>>> + 'a,
    ) -> ! {
        // ==============================================================
        // Build address checker — reads additional IAs live from
        // the context, no snapshot.
        // ==============================================================
        let address_checker = IpInterfaceAddressChecker::new(context, resources.knxip.tunneling_resources());

        // ==============================================================
        // Internal channels
        // ==============================================================

        // TPUART → bridge: bus frame indications
        let tpuart_ind_channel: Channel<NoopRawMutex, IndicationMessage<Buffer<'static>>, 4> = Channel::new();

        // TPUART → bridge: confirmations of the frame the bridge has in
        // flight, to route to its sender
        let tpuart_conf_channel: Channel<NoopRawMutex, ConfirmationMessage<Buffer<'static>>, 1> = Channel::new();

        // Bridge → TPUART: one frame at a time (see `Bridge::in_flight`)
        let tpuart_req_channel: Channel<NoopRawMutex, RequestMessage<Buffer<'static>>, 1> = Channel::new();

        // Bridge → KNX/IP: subnetwork frames and tunnelled frames' outcomes
        let subnet_event_channel: Channel<NoopRawMutex, SubnetEvent, 8> = Channel::new();

        // KNX/IP → bridge: frames the tunnelling clients send
        let subnet_frame_channel: Channel<NoopRawMutex, SubnetFrame, 4> = Channel::new();

        // KNX/IP indication channel (device management indications that
        // must reach the device's own stack — currently unused since device
        // management `Responses` go directly to the UDP/TCP response channel,
        // not through `ind_tx`). Capacity 1 is sufficient.
        let knxip_ind_channel: Channel<NoopRawMutex, IndicationMessage<Buffer<'static>>, 1> = Channel::new();

        // Discard channel for KNX/IP confirmations — the KNX/IP server in
        // composite mode never receives stack requests, so it never sends
        // confirmations. Capacity 1 to avoid panic on accidental send.
        let knxip_conf_channel: Channel<NoopRawMutex, ConfirmationMessage<Buffer<'static>>, 1> = Channel::new();

        // ==============================================================
        // Build TPUART link layer
        // ==============================================================
        let mut tpuart = TpUartLinkLayer::with_address_checker(
            self.tpuart_tx,
            self.tpuart_rx,
            context,
            tpuart_ind_channel.sender().into(),
            tpuart_conf_channel.sender().into(),
            address_checker,
        );

        // ==============================================================
        // Build KNX/IP server with bus bridge
        // ==============================================================
        let bus_bridge = SubnetLink {
            subnet_event_rx: subnet_event_channel.receiver().into(),
            subnet_frame_tx: subnet_frame_channel.sender().into(),
        };

        let mut knxip = self.knxip_builder.build(
            &resources.knxip,
            context,
            ll_endpoints,
            knxip_ind_channel.sender().into(),
            knxip_conf_channel.sender().into(),
            bus_bridge,
        );

        let bridge = Bridge::new(
            context,
            ind_tx,
            conf_tx,
            tpuart_req_channel.sender().into(),
            subnet_event_channel.sender().into(),
        );

        // ==============================================================
        // Run all three tasks concurrently
        // ==============================================================
        join3(
            // Task 1: TPUART — drives UART RX/TX
            tpuart.run(tpuart_req_channel.receiver()),
            // Task 2: KNX/IP — handles UDP/TCP, tunneling, discovery
            knxip.run(NeverInbox),
            // Task 3: Bridge loop — routes frames between the three
            bridge.run(
                req_rx,
                tpuart_ind_channel.receiver(),
                tpuart_conf_channel.receiver(),
                subnet_frame_channel.receiver(),
                knxip_ind_channel.receiver(),
            ),
        )
        .await;

        // `join3` cannot return because every task is divergent. Keep the
        // function divergent even if that contract changes later, without
        // burning CPU in an empty loop.
        core::future::pending::<!>().await
    }
}

// ============================================================================
// Bridge Loop
// ============================================================================

/// Room for frames waiting for the TPUART. The network layer has at most
/// four requests unconfirmed; the tunnelling clients get the rest.
const BRIDGE_QUEUE_SIZE: usize = 8;

/// Queue slots a tunnelled frame may never take, so that the bridge can
/// always accept the stack's requests. It must: the stack's router waits on
/// its request channel without taking indications, so a bridge that stopped
/// reading requests could wedge both on a full indication channel.
const STACK_RESERVE: usize = 4;

/// Central routing for the IP Interface composite link layer.
///
/// The line a tunnelling client sees has three kinds of members: the TP1
/// bus, the device's own stack, and the tunnelling connections. Each frame
/// goes to the members it addresses and is confirmed to its sender:
///
/// | From | Goes to | L_Data.con |
/// |------|---------|------------|
/// | TP1 bus | stack; tunnels it addresses | — |
/// | stack | TP1; tunnels it addresses | from the TPUART |
/// | tunnel | TP1; stack if addressed; other tunnels it addresses | from the TPUART |
///
/// A frame individually addressed to the device itself or to a tunnelling
/// address stays off TP1 and is confirmed at once: nobody on the bus would
/// acknowledge it, so the TPUART would only repeat it and confirm it
/// negatively. The bus side ACKs those addresses for frames from TP1
/// instead (see [`IpInterfaceAddressChecker`]).
///
/// The TPUART transmits one frame at a time, and replaces a waiting frame
/// with a newer one, confirming the displaced one first. Its confirmations
/// therefore do not follow request order once two frames wait. The bridge
/// hands it one frame at a time and queues the rest, so each confirmation
/// belongs to the frame in flight.
struct Bridge<'a, CTX> {
    context: &'a CTX,
    /// The device's own network layer.
    ind_tx: DynamicSender<'a, IndicationMessage<Buffer<'static>>>,
    conf_tx: DynamicSender<'a, ConfirmationMessage<Buffer<'static>>>,
    tpuart_req_tx: DynamicSender<'a, RequestMessage<Buffer<'static>>>,
    /// The KNX/IP runtime's view of the line, in order. Sent without
    /// waiting: the runtime may itself be waiting to hand the bridge a
    /// tunnelled frame, and an event lost to a full channel costs a client
    /// one frame, not the whole interface.
    subnet_event_tx: DynamicSender<'a, SubnetEvent>,
    /// Frames for TP1, in the order they arrived.
    queue: Deque<(FrameOrigin, RequestMessage<Buffer<'static>>), BRIDGE_QUEUE_SIZE>,
    /// The sender of the frame the TPUART has, if any.
    in_flight: Option<FrameOrigin>,
}

impl<'a, CTX> Bridge<'a, CTX>
where
    CTX: IndividualAddressContext + AddressTableContext + IpAdditionalIndividualAddressContext + BufferManagerContext,
{
    fn new(
        context: &'a CTX,
        ind_tx: DynamicSender<'a, IndicationMessage<Buffer<'static>>>,
        conf_tx: DynamicSender<'a, ConfirmationMessage<Buffer<'static>>>,
        tpuart_req_tx: DynamicSender<'a, RequestMessage<Buffer<'static>>>,
        subnet_event_tx: DynamicSender<'a, SubnetEvent>,
    ) -> Self {
        Self { context, ind_tx, conf_tx, tpuart_req_tx, subnet_event_tx, queue: Deque::new(), in_flight: None }
    }

    async fn run(
        mut self,
        mut req_rx: impl Inbox<RequestMessage<Buffer<'static>>> + 'a,
        tpuart_ind_rx: Receiver<'a, NoopRawMutex, IndicationMessage<Buffer<'static>>, 4>,
        tpuart_conf_rx: Receiver<'a, NoopRawMutex, ConfirmationMessage<Buffer<'static>>, 1>,
        subnet_frame_rx: Receiver<'a, NoopRawMutex, SubnetFrame, 4>,
        knxip_ind_rx: Receiver<'a, NoopRawMutex, IndicationMessage<Buffer<'static>>, 1>,
    ) -> ! {
        loop {
            self.start_next().await;

            // Leave tunnelled frames in their channel, holding the KNX/IP
            // runtime back, rather than crowd out the stack's requests.
            let tunnel_room = self.queue.capacity() - self.queue.len() > STACK_RESERVE;
            let tunnel_frame = async { if tunnel_room { subnet_frame_rx.receive().await } else { pending().await } };
            let knxip_events = select(tunnel_frame, knxip_ind_rx.receive());

            match select4(req_rx.next(), tpuart_ind_rx.receive(), tpuart_conf_rx.receive(), knxip_events).await {
                Either4::First(request) => self.stack_frame(request).await,
                Either4::Second(indication) => self.bus_frame(indication).await,
                Either4::Third(confirmation) => self.confirmed(confirmation).await,
                Either4::Fourth(Either::First(frame)) => self.tunnel_frame(frame).await,
                // KNX/IP device management indication for the device's stack.
                Either4::Fourth(Either::Second(indication)) => self.ind_tx.send(indication).await,
            }
        }
    }

    /// Hand the TPUART the next frame once it has confirmed the last.
    async fn start_next(&mut self) {
        if self.in_flight.is_none()
            && let Some((origin, frame)) = self.queue.pop_front()
        {
            self.in_flight = Some(origin);
            self.tpuart_req_tx.send(frame).await;
        }
    }

    /// A frame from TP1 reaches the stack and the tunnels it addresses.
    async fn bus_frame(&mut self, indication: IndicationMessage<Buffer<'static>>) {
        self.show_to_tunnels(&indication);
        self.ind_tx.send(indication).await;
    }

    /// A frame of the device's own stack.
    async fn stack_frame(&mut self, request: RequestMessage<Buffer<'static>>) {
        if request.service_type() != ServiceType::L_Data_Req {
            self.conf_tx.send(request.into_inner().error().build()).await;

            return;
        }

        if self.stays_on_ip_side(&request) {
            self.show_to_tunnels(&request);
            self.conf_tx.send(request.into_inner().confirm().build()).await;

            return;
        }

        // The network layer limits its unconfirmed requests to fewer than
        // the reserve, so this fails only if that limit changes.
        if let Err((_, request)) = self.queue.push_back((FrameOrigin::Stack, request)) {
            warn!("IP Interface: bus queue full, refusing the stack's frame");
            self.conf_tx.send(request.into_inner().error().build()).await;
        }
    }

    /// A frame a tunnelling client sent (03/08/04 §2.4).
    async fn tunnel_frame(&mut self, SubnetFrame { channel_id, frame }: SubnetFrame) {
        // The device's own stack gets the frame when it is addressed to it,
        // by the rule its TPUART ACKs bus frames with; reserved and LTE
        // formats it does not interpret.
        let local = (frame.ctrl2_field().extended_frame_format() == 0
            && DeviceAddressChecker::new(self.context).accepts_destination(frame.get_dest_addr()))
        .then(|| copy_frame(&frame, ServiceType::L_Data_Ind, self.context.buffer_manager()))
        .flatten();

        // Confirm first, so the client has its L_Data.con before any
        // response of the local stack.
        if self.stays_on_ip_side(&frame) {
            self.report_tunnel_frame(channel_id, frame, true);
        } else if let Err((_, frame)) = self.queue.push_back((FrameOrigin::Tunnel(channel_id), frame)) {
            // `run` only takes a tunnelled frame when there is room.
            self.report_tunnel_frame(channel_id, frame, false);
        }

        if let Some(local) = local {
            self.ind_tx.send(IndicationMessage::indication(local)).await;
        }
    }

    /// The TPUART finished the frame in flight: confirm it to its sender
    /// and, once sent, show it to the tunnels it addresses.
    async fn confirmed(&mut self, confirmation: ConfirmationMessage<Buffer<'static>>) {
        let sent = confirmation.ctrl_field().c() == Confirm::NoError;

        match self.in_flight.take() {
            Some(FrameOrigin::Stack) => {
                if sent {
                    self.show_to_tunnels(&confirmation);
                }

                self.conf_tx.send(confirmation).await;
            }
            Some(FrameOrigin::Tunnel(channel_id)) => {
                // The runtime confirms the frame and shows it to the other
                // tunnels itself, from the request.
                let mut frame = confirmation.into_inner();
                frame.set_service_type(ServiceType::L_Data_Req);
                self.report_tunnel_frame(channel_id, RequestMessage::request(frame), sent);
            }
            None => warn!("IP Interface: TPUART confirmation without a frame in flight, dropping"),
        }
    }

    /// Whether a frame is individually addressed to the device itself or to
    /// a tunnelling address, so that TP1 has no receiver for it.
    fn stays_on_ip_side(&self, frame: &KnxMessageBuffer<Buffer<'static>>) -> bool {
        match frame.get_dest_addr() {
            DestinationAddress::Individual(address) => {
                address == self.context.individual_address()
                    || self.context.contains_additional_individual_address(address)
            }
            _ => false,
        }
    }

    /// Offer a frame on the line to the tunnelling clients it addresses.
    /// The KNX/IP runtime filters by address.
    fn show_to_tunnels(&self, frame: &KnxMessageBuffer<Buffer<'static>>) {
        let Some(cemi) = internal_to_cemi(frame, self.context.buffer_manager()) else {
            warn!("IP Interface: no buffer to show a frame to the tunnels, dropping");

            return;
        };

        if self.subnet_event_tx.try_send(SubnetEvent::Indication(cemi)).is_err() {
            warn!("IP Interface: KNX/IP busy, a frame does not reach the tunnels");
        }
    }

    fn report_tunnel_frame(&self, channel_id: u8, frame: RequestMessage<Buffer<'static>>, sent: bool) {
        if self.subnet_event_tx.try_send(SubnetEvent::TunnelFrameSent { channel_id, frame, sent }).is_err() {
            warn!("IP Interface: KNX/IP busy, tunnel channel {} misses its L_Data.con", channel_id);
        }
    }
}

// ============================================================================
// Message Conversion Helpers
// ============================================================================

/// A copy of an internal-format frame as `service_type`, from the pool.
/// `None` when the pool is empty: a copy is never worth stalling the bus for.
fn copy_frame(
    frame: &KnxMessageBuffer<Buffer<'static>>,
    service_type: ServiceType,
    buffer_manager: &DynBufferManager<'static>,
) -> Option<KnxMessageBuffer<Buffer<'static>>> {
    let mut buffer = buffer_manager.try_alloc()?;
    buffer.push_slice(frame.buf());

    Some(KnxMessageBuffer::new(buffer, service_type))
}

/// The cEMI L_Data.ind of an internal-format frame, for the tunnels, in a
/// buffer of its own: the frame itself goes on to the stack or its sender.
fn internal_to_cemi(
    frame: &KnxMessageBuffer<Buffer<'static>>,
    buffer_manager: &DynBufferManager<'static>,
) -> Option<Buffer<'static>> {
    Some(copy_frame(frame, ServiceType::L_Data_Ind, buffer_manager)?.into_cemi().into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffers::BufferManager;
    use crate::layers::linklayers::address_check::tests::TestAddressContext;
    use crate::objects::tables::Table;
    use core::cell::RefCell;
    use embassy_futures::block_on;
    use embassy_sync::channel::TryReceiveError;
    use zweidraehte_proto::encoding::cemi::CemiLData;
    use zweidraehte_proto::util::packets::ParseBuffer;

    #[test]
    fn bridge_conversion_preserves_external_frame_formats() {
        let pool = Box::leak(Box::new([[0u8; 64]; 2]));
        let buffers = Box::leak(Box::new(unsafe { BufferManager::new(pool) }));
        let buffers = buffers.dyn_buffer_manager();

        // Exercise ordinary frames, LTE, and reserved EFF/AT combinations.
        // The external interface preserves them; local acceptance is separate.
        for address_type in [0x00, 0x80] {
            for eff in 0..16 {
                let mut buffer = buffers.try_alloc().expect("two buffers per iteration");
                let frame = [0x3c, 0x11, 0x01, 0x12, 0x04, address_type | 0x60 | eff, 0x00, 0x80];
                buffer.push_slice(&frame);

                let indication = KnxMessageBuffer::new(buffer, ServiceType::L_Data_Ind);

                let cemi = internal_to_cemi(&indication, &buffers).expect("second buffer available");
                let mut bytes = cemi.as_ref();
                let parsed = bytes.parse::<CemiLData<_>>().expect("generated cEMI");

                assert_eq!(parsed.data()[1], frame[5], "cEMI must retain AT, hop count and EFF");
                assert_eq!(&parsed.data()[2..6], &frame[1..5]);
                assert_eq!(&parsed.data()[7..], &frame[6..]);
            }
        }
    }

    // ========================================================================
    // Bridge
    // ========================================================================

    /// The interface is 1.1.1; its tunnelling connections are 1.1.250 and
    /// 1.1.251. Its address table holds 1/1/3.
    struct InterfaceContext {
        addresses: TestAddressContext,
        buffers: &'static DynBufferManager<'static>,
    }

    impl InterfaceContext {
        fn new() -> Self {
            let addresses = TestAddressContext::new(IndividualAddress::new(1, 1, 1));
            addresses.additional.set([IndividualAddress::new(1, 1, 250), IndividualAddress::new(1, 1, 251)]);
            *addresses.table.borrow_mut() = Table::with_data(&[0, 1, 0x09, 0x03], 0);

            Self { addresses, buffers: super::super::knxip::test_support::leaked_buffer_manager::<16, 64>() }
        }
    }

    impl IndividualAddressContext for InterfaceContext {
        fn individual_address(&self) -> IndividualAddress {
            self.addresses.individual_address()
        }
    }

    impl AddressTableContext for InterfaceContext {
        type ADT = <TestAddressContext as AddressTableContext>::ADT;

        fn address_table(&self) -> &RefCell<Self::ADT> {
            self.addresses.address_table()
        }
    }

    impl IpAdditionalIndividualAddressContext for InterfaceContext {
        fn write_additional_individual_addresses(&self, buf: &mut [IndividualAddress]) -> usize {
            self.addresses.write_additional_individual_addresses(buf)
        }

        fn contains_additional_individual_address(&self, addr: IndividualAddress) -> bool {
            self.addresses.contains_additional_individual_address(addr)
        }
    }

    impl BufferManagerContext for InterfaceContext {
        fn buffer_manager(&self) -> &DynBufferManager<'static> {
            self.buffers
        }
    }

    /// The channels around a bridge: the stack's indication and
    /// confirmation channels, the TPUART's request channel and the KNX/IP
    /// runtime's event channel.
    struct Line {
        context: InterfaceContext,
        ind: Channel<NoopRawMutex, IndicationMessage<Buffer<'static>>, 4>,
        conf: Channel<NoopRawMutex, ConfirmationMessage<Buffer<'static>>, 4>,
        tpuart: Channel<NoopRawMutex, RequestMessage<Buffer<'static>>, 1>,
        events: Channel<NoopRawMutex, SubnetEvent, 8>,
    }

    impl Line {
        fn new() -> Self {
            Self {
                context: InterfaceContext::new(),
                ind: Channel::new(),
                conf: Channel::new(),
                tpuart: Channel::new(),
                events: Channel::new(),
            }
        }

        fn bridge(&self) -> Bridge<'_, InterfaceContext> {
            Bridge::new(
                &self.context,
                self.ind.dyn_sender(),
                self.conf.dyn_sender(),
                self.tpuart.dyn_sender(),
                self.events.dyn_sender(),
            )
        }

        /// An L_Data.req from 1.1.250 to `destination`, group or individual.
        fn frame(&self, destination: [u8; 2], group: bool) -> RequestMessage<Buffer<'static>> {
            let mut buffer = self.context.buffers.try_alloc().expect("test pool has room");

            let ctrl2 = if group { 0xe0 } else { 0x60 };

            buffer.push_slice(&[0xbc, 0x11, 0xfa, destination[0], destination[1], ctrl2, 0x00, 0x80]);
            RequestMessage::request(KnxMessageBuffer::new(buffer, ServiceType::L_Data_Req))
        }

        /// What the TPUART was handed, confirmed with `confirm`.
        fn transmit(&self, confirm: Confirm) -> ConfirmationMessage<Buffer<'static>> {
            let frame = self.tpuart.try_receive().expect("a frame for the TPUART");
            let mut confirmation = KnxMessageBuffer::new(frame.into_inner().into_inner(), ServiceType::L_Data_Con);
            confirmation.ctrl_field_mut().set_c(confirm);
            ConfirmationMessage::confirmation(confirmation)
        }

        fn tunnel_outcome(&self) -> (u8, Vec<u8>, bool) {
            match self.events.try_receive().expect("an event for KNX/IP") {
                SubnetEvent::TunnelFrameSent { channel_id, frame, sent } => {
                    assert_eq!(frame.service_type(), ServiceType::L_Data_Req);
                    (channel_id, frame.buf().to_vec(), sent)
                }
                SubnetEvent::Indication(_) => panic!("expected a tunnelled frame's outcome"),
            }
        }

        /// The destination of the next frame shown to the tunnels.
        fn shown_to_tunnels(&self) -> [u8; 2] {
            match self.events.try_receive().expect("an event for KNX/IP") {
                SubnetEvent::Indication(cemi) => {
                    let mut bytes = cemi.as_ref();
                    let parsed = bytes.parse::<CemiLData<_>>().expect("generated cEMI");
                    [parsed.data()[4], parsed.data()[5]]
                }
                SubnetEvent::TunnelFrameSent { .. } => panic!("expected a frame shown to the tunnels"),
            }
        }
    }

    #[test]
    fn tunnelled_frame_for_the_interface_stays_off_tp1_and_reaches_its_stack() {
        let line = Line::new();
        let mut bridge = line.bridge();
        let frame = line.frame([0x11, 0x01], false);
        let bytes = frame.buf().to_vec();

        block_on(bridge.tunnel_frame(SubnetFrame { channel_id: 7, frame }));
        block_on(bridge.start_next());

        // Nobody on TP1 would acknowledge 1.1.1: the frame is confirmed at
        // once, and the stack gets it as an indication.
        assert_eq!(line.tunnel_outcome(), (7, bytes.clone(), true));
        assert_eq!(line.tpuart.try_receive().err(), Some(TryReceiveError::Empty));

        let indication = line.ind.try_receive().expect("the stack gets the frame");

        assert_eq!(indication.service_type(), ServiceType::L_Data_Ind);
        assert_eq!(&indication.buf()[..], &bytes[..]);
    }

    #[test]
    fn tunnelled_frame_for_another_tunnel_is_confirmed_without_tp1() {
        let line = Line::new();
        let mut bridge = line.bridge();
        let frame = line.frame([0x11, 0xfb], false);
        let bytes = frame.buf().to_vec();

        block_on(bridge.tunnel_frame(SubnetFrame { channel_id: 7, frame }));
        block_on(bridge.start_next());

        // The runtime shows the confirmed frame to the other tunnel.
        assert_eq!(line.tunnel_outcome(), (7, bytes, true));
        assert!(line.tpuart.try_receive().is_err());
        assert!(line.ind.try_receive().is_err(), "1.1.251 is not the interface");
    }

    #[test]
    fn tunnelled_group_frame_goes_on_tp1_and_is_confirmed_by_the_tpuart() {
        let line = Line::new();
        let mut bridge = line.bridge();
        let frame = line.frame([0x09, 0x03], true);
        let bytes = frame.buf().to_vec();

        block_on(bridge.tunnel_frame(SubnetFrame { channel_id: 7, frame }));

        // 1/1/3 is in the interface's own address table.
        assert_eq!(&line.ind.try_receive().expect("the stack gets the frame").buf()[..], &bytes[..]);
        assert!(line.events.try_receive().is_err(), "no confirmation before TP1 confirms");

        block_on(bridge.start_next());

        // TP1 gets the frame unchanged; only the confirm flag differs.
        let confirmation = line.transmit(Confirm::Err);
        assert_eq!(&confirmation.buf()[1..], &bytes[1..]);

        block_on(bridge.confirmed(confirmation));

        let (channel_id, frame, sent) = line.tunnel_outcome();

        assert_eq!((channel_id, &frame[1..], sent), (7, &bytes[1..], false));
    }

    #[test]
    fn tpuart_gets_one_frame_at_a_time_and_each_confirmation_reaches_its_sender() {
        let line = Line::new();
        let mut bridge = line.bridge();

        // Three frames for TP1 while the TPUART is busy: the stack's to
        // 1/1/4, a tunnel's to 1.1.5, the stack's to 1/1/5.
        block_on(bridge.stack_frame(line.frame([0x09, 0x04], true)));
        block_on(bridge.tunnel_frame(SubnetFrame { channel_id: 3, frame: line.frame([0x11, 0x05], false) }));
        block_on(bridge.stack_frame(line.frame([0x09, 0x05], true)));

        block_on(bridge.start_next());
        block_on(bridge.start_next());

        let first = line.transmit(Confirm::NoError);

        assert!(line.tpuart.try_receive().is_err(), "the TPUART has only one frame");

        block_on(bridge.confirmed(first));

        // The stack's frame went on TP1, so the tunnels see it.
        assert_eq!(line.shown_to_tunnels(), [0x09, 0x04]);

        let confirmation = line.conf.try_receive().expect("the stack's confirmation");
        assert_eq!(confirmation.ctrl_field().c(), Confirm::NoError);

        block_on(bridge.start_next());
        block_on(bridge.confirmed(line.transmit(Confirm::NoError)));

        let (channel_id, frame, sent) = line.tunnel_outcome();

        assert_eq!((channel_id, &frame[3..5], sent), (3, &[0x11, 0x05][..], true));
        assert!(line.conf.try_receive().is_err());

        block_on(bridge.start_next());
        block_on(bridge.confirmed(line.transmit(Confirm::Err)));

        let confirmation = line.conf.try_receive().expect("the stack's confirmation");
        assert_eq!(confirmation.ctrl_field().c(), Confirm::Err);
        assert!(line.events.try_receive().is_err(), "a frame not sent is not shown");
    }

    #[test]
    fn stack_frame_for_a_tunnel_reaches_it_without_tp1() {
        let line = Line::new();
        let mut bridge = line.bridge();

        block_on(bridge.stack_frame(line.frame([0x11, 0xfa], false)));
        block_on(bridge.start_next());

        assert!(line.tpuart.try_receive().is_err());
        assert_eq!(line.shown_to_tunnels(), [0x11, 0xfa]);

        let confirmation = line.conf.try_receive().expect("the stack's confirmation");

        assert_eq!(confirmation.service_type(), ServiceType::L_Data_Con);
        assert_eq!(confirmation.ctrl_field().c(), Confirm::NoError);
    }

    #[test]
    fn bus_frame_reaches_the_stack_and_the_tunnels() {
        let line = Line::new();
        let mut bridge = line.bridge();
        let mut frame = line.frame([0x11, 0xfa], false).into_inner();
        frame.set_service_type(ServiceType::L_Data_Ind);

        block_on(bridge.bus_frame(IndicationMessage::indication(frame)));

        assert_eq!(line.shown_to_tunnels(), [0x11, 0xfa]);
        assert!(line.ind.try_receive().is_ok());
    }
}
