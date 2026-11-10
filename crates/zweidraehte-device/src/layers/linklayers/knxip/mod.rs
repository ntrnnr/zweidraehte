use core::net::{Ipv4Addr, SocketAddrV4};

use embassy_sync::{
    blocking_mutex::raw::NoopRawMutex,
    channel::{Channel, DynamicReceiver, DynamicSender},
};

use crate::buffers::Buffer;
use crate::{
    context::{
        AddressTableContext, ApduLengthContext, BufferManagerContext, IndividualAddressContext, PropertyServiceContext,
    },
    layers::linklayers::knxip::context::{
        DeviceInfoContext, IpAdditionalIndividualAddressContext, IpConfigWriteContext, IpDiagnosticsContext,
        IpSecureConfigContext, RemoteRestartContext, RoutingMulticastRebindContext,
    },
};
use zweidraehte_proto::messages::builder::RequestMessage;

pub(crate) mod connections; // Connection-oriented state machines
pub mod context; // IP-specific context traits
pub mod definition; // KnxNetIpDefinition trait — link-layer bill of materials
pub mod features; // Compile-time feature selection
#[cfg(feature = "ip-secure")]
pub(crate) mod multicast_handler; // Secure routing timer sync state machine (§2.2.2.3.2)
pub mod secure; // IP Secure feature slot, session pool, per-session state
pub(crate) mod services;
#[cfg(feature = "ip-secure")]
pub(crate) mod session_handler; // IP Secure session state machine (§2.2.3.5.2) // Connectionless service handlers

#[cfg(test)]
pub(crate) mod test_support;

mod builder;
mod dispatch; // Frame routing and response sending
pub(crate) mod runtime; // Event loop
mod transport; // UDP/TCP socket management
pub(crate) mod types; // Shared protocol types (ServerError, PendingResponse, etc.)

pub use builder::KnxNetIpBuilder;
pub use definition::KnxNetIpDefinition;
#[cfg(feature = "ip-interface")]
pub(crate) use dispatch::FrameOrigin;
pub use runtime::KnxNetIp;
pub use types::{PacketOrigin, PendingResponse, ResponseTarget, ServerContext, ServerError};

/// Context bounds for the concrete provider retained by [`KnxNetIp`].
///
/// Associated property and security providers preserve the device's types.
/// Runtime values such as addresses and keys are still queried live.
pub trait KnxNetIpContext:
    BufferManagerContext
    + ApduLengthContext
    + PropertyServiceContext
    + DeviceInfoContext
    + IpDiagnosticsContext
    + IpConfigWriteContext
    + RemoteRestartContext
    + IpAdditionalIndividualAddressContext
    + IndividualAddressContext
    + AddressTableContext
    + RoutingMulticastRebindContext
    + IpSecureConfigContext
{
}

impl<T> KnxNetIpContext for T where
    T: BufferManagerContext
        + ApduLengthContext
        + PropertyServiceContext
        + DeviceInfoContext
        + IpDiagnosticsContext
        + IpConfigWriteContext
        + RemoteRestartContext
        + IpAdditionalIndividualAddressContext
        + IndividualAddressContext
        + AddressTableContext
        + RoutingMulticastRebindContext
        + IpSecureConfigContext
{
}

/// UDP endpoint for KNX/IP socket deduplication.
///
/// Used during builder setup to collect and deduplicate the UDP sockets
/// needed by all enabled features. TCP is handled separately by
/// `TcpManager` and does not use this type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointType {
    socket_addr: SocketAddrV4,
}

impl EndpointType {
    pub const fn new(address: Ipv4Addr, port: u16) -> Self {
        Self { socket_addr: SocketAddrV4::new(address, port) }
    }

    /// Endpoint listening on all interfaces (0.0.0.0).
    pub const fn new_any(port: u16) -> Self {
        Self::new(Ipv4Addr::new(0, 0, 0, 0), port)
    }

    pub const fn address(&self) -> Ipv4Addr {
        *self.socket_addr.ip()
    }

    pub const fn port(&self) -> u16 {
        self.socket_addr.port()
    }

    /// Whether this is a broadcast address (255.255.255.255).
    pub const fn is_broadcast(&self) -> bool {
        let octets = self.socket_addr.ip().octets();
        octets[0] == 255 && octets[1] == 255 && octets[2] == 255 && octets[3] == 255
    }

    /// Whether this is a multicast address (224.0.0.0/4).
    pub const fn is_multicast(&self) -> bool {
        let octets = self.socket_addr.ip().octets();
        (octets[0] & 0xF0) == 0xE0
    }
}

impl Default for EndpointType {
    fn default() -> Self {
        Self::new(Ipv4Addr::new(0, 0, 0, 0), 0)
    }
}

/// Static resources for the KNX/IP link layer.
///
/// Externally-owned storage that must outlive the [`KnxNetIp`] runtime.
/// Holds the response channel through which services queue outbound
/// messages, plus per-feature storage like the tunnel-occupancy counter
/// (size zero for `NoTunneling`).
pub struct KnxNetIpResources<F: features::FeatureSet = features::DefaultFeatures> {
    /// Response channel for queuing outbound messages.
    response_channel: Channel<NoopRawMutex, PendingResponse, 16>,
    /// Per-feature storage for the tunneling slot. `()` when tunneling is
    /// disabled; [`connections::TunnelOccupancy`] when enabled.
    tunneling: <F::Tunneling as features::TunnelingFeature>::Resources,
}

impl<F: features::FeatureSet> Default for KnxNetIpResources<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: features::FeatureSet> KnxNetIpResources<F> {
    /// Create a new resource container.
    pub fn new() -> Self {
        Self { response_channel: Channel::new(), tunneling: Default::default() }
    }

    /// Get a reference to the response channel.
    pub(super) fn response_channel(&self) -> &Channel<NoopRawMutex, PendingResponse, 16> {
        &self.response_channel
    }

    /// Get a reference to the tunneling feature's per-resource storage.
    pub(super) fn tunneling_resources(&self) -> &<F::Tunneling as features::TunnelingFeature>::Resources {
        &self.tunneling
    }
}

// ============================================================================
// Subnet Link (IP Interface composite mode)
// ============================================================================

/// What the composite bridge loop reports to the KNX/IP runtime, in the
/// order it happened on the KNX subnetwork.
///
/// One channel carries both, so that a tunnelling client gets the
/// L_Data.con of its frame before the L_Data.ind of any response to it.
pub enum SubnetEvent {
    /// A frame on the subnetwork, as a cEMI L_Data.ind, for the tunnelling
    /// clients it addresses: received from the bus, or sent by the
    /// device's own stack.
    Indication(Buffer<'static>),
    /// A frame a tunnelling client sent has left (`sent`) or was given up.
    /// The runtime shows it to the other tunnelling clients and confirms
    /// it to its sender (03/08/04 §2.2.1).
    TunnelFrameSent { channel_id: u8, frame: RequestMessage<Buffer<'static>>, sent: bool },
}

/// A frame a tunnelling client sent, for the composite bridge loop.
pub struct SubnetFrame {
    /// The tunnelling connection to confirm the frame to.
    pub channel_id: u8,
    /// The frame, in internal format.
    pub frame: RequestMessage<Buffer<'static>>,
}

/// KNX/IP server's link to the KNX subnetwork for IP Interface composite mode.
///
/// When a KNX/IP server runs as part of a composite IP Interface link
/// layer, it needs bidirectional communication with the subnetwork:
///
/// - **`subnet_event_rx`**: subnetwork frames and confirmations of
///   tunnelled frames from the bridge loop.
/// - **`subnet_frame_tx`**: frames the tunnelling clients send, for the
///   bridge loop to deliver; a standalone device delivers them itself
///   instead (see `KnxNetIp::deliver_tunnel_frame`).
pub struct SubnetLink<'a> {
    pub subnet_event_rx: DynamicReceiver<'a, SubnetEvent>,
    pub subnet_frame_tx: DynamicSender<'a, SubnetFrame>,
}

/// Compile-time choice of where tunnel frames enter the KNX stack.
///
/// Channel endpoints still erase their capacity and mutex type deliberately.
/// The presence of a physical subnet is fixed by the link-layer builder.
pub trait SubnetConnection<'a> {
    /// Wait for an event from the subnet; a standalone IP device never produces one.
    async fn receive_event(&mut self) -> SubnetEvent;

    /// The bridge loop's endpoint for tunnelled frames. `None` for a
    /// standalone device: the IP side is its KNX medium, and the KNX/IP
    /// runtime itself delivers tunnelled frames (see
    /// `KnxNetIp::deliver_tunnel_frame`).
    fn frame_sender(&self) -> Option<DynamicSender<'a, SubnetFrame>>;
}

/// Standalone KNX/IP device with no physical subnet bridge.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoSubnetLink;

impl<'a> SubnetConnection<'a> for NoSubnetLink {
    async fn receive_event(&mut self) -> SubnetEvent {
        core::future::pending().await
    }

    fn frame_sender(&self) -> Option<DynamicSender<'a, SubnetFrame>> {
        None
    }
}

impl<'a> SubnetConnection<'a> for SubnetLink<'a> {
    async fn receive_event(&mut self) -> SubnetEvent {
        self.subnet_event_rx.receive().await
    }

    fn frame_sender(&self) -> Option<DynamicSender<'a, SubnetFrame>> {
        Some(self.subnet_frame_tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffers::BufferManager;
    use embassy_futures::{block_on, poll_once};

    #[test]
    fn only_the_bridge_takes_tunnel_frames_and_reports_subnet_events() {
        let pool = Box::leak(Box::new([[0u8; 64]; 1]));
        let buffers = Box::leak(Box::new(unsafe { BufferManager::new(pool) }));
        let buffers = buffers.dyn_buffer_manager();

        let frames: Channel<NoopRawMutex, SubnetFrame, 1> = Channel::new();
        let events: Channel<NoopRawMutex, SubnetEvent, 1> = Channel::new();
        let mut standalone = NoSubnetLink;

        let mut bridge = SubnetLink { subnet_event_rx: events.dyn_receiver(), subnet_frame_tx: frames.dyn_sender() };

        // A standalone IP device delivers tunnelled frames itself.
        assert!(standalone.frame_sender().is_none());
        assert!(bridge.frame_sender().is_some());

        assert!(poll_once(standalone.receive_event()).is_pending());
        assert!(poll_once(bridge.receive_event()).is_pending());
        assert!(events.try_send(SubnetEvent::Indication(block_on(buffers.alloc()))).is_ok());
        assert!(poll_once(standalone.receive_event()).is_pending());
        assert!(poll_once(bridge.receive_event()).is_ready());
    }
}
